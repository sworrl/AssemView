use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::Threading::{
    OpenProcess, CREATE_NO_WINDOW, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use crate::disasm::disassemble_window;
use crate::model::{
    CaptureMode, CpuSnapshot, DecodedInsn, EngineCommand, Registers, SharedViewState, StackSlot,
    SyntaxMode, TraceEntry,
};
use crate::recording::{default_recording_path, RecordHeader, RecordedFrame, TraceWriter};
use crate::win::debugger::{run_debugger_loop, DebugFrame, DebugTarget, StepControl};
use crate::win::etw::EtwSession;
use crate::win::memory::{read_process_memory, KernelSymbolCache, SymbolCache};
use crate::win::process::{pick_busiest_thread, ProcessTracker};
use crate::win::{is_elevated, SafeHandle};

#[derive(Debug, Clone)]
pub enum InitialTarget {
    Auto,
    Pid(u32),
    ProcessName(String),
    Launch {
        path: String,
        args: Vec<String>,
        single_step: bool,
    },
    Demo {
        single_step: bool,
    },
    SystemEtw,
}

pub struct EngineHandle {
    pub state: Arc<Mutex<SharedViewState>>,
    pub tx: Sender<EngineCommand>,
    worker: Option<JoinHandle<()>>,
}

impl EngineHandle {
    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn shutdown(&mut self) {
        let _ = self.tx.send(EngineCommand::Shutdown);
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum ActiveBackend {
    Idle,
    LiveSample {
        pid: u32,
        process_name: String,
        proc_handle: SafeHandle,
        sym_cache: SymbolCache,
        prev_thread_ticks: HashMap<u32, u64>,
        prev_stack: Vec<StackSlot>,
        last_tid: Option<u32>,
    },
    SingleStep {
        control: Arc<StepControl>,
        thread: Option<JoinHandle<()>>,
    },
    SystemEtw {
        session: EtwSession,
        sym_cache: SymbolCache,
        kernel_cache: KernelSymbolCache,
        proc_handles: HashMap<u32, SafeHandle>,
        proc_names: HashMap<u32, String>,
    },
}

impl ActiveBackend {
    fn stop(&mut self) {
        let old = std::mem::replace(self, ActiveBackend::Idle);
        match old {
            ActiveBackend::SingleStep { control, thread } => {
                control.stop.store(true, Ordering::Relaxed);
                control.notify_all();
                if let Some(t) = thread {
                    let _ = t.join();
                }
            }
            ActiveBackend::SystemEtw { mut session, .. } => {
                session.stop();
            }
            _ => {}
        }
    }
}

pub fn spawn_engine(initial: InitialTarget, syntax: SyntaxMode, rate_hz: f32) -> EngineHandle {
    let logical_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8);
    let admin = is_elevated();
    let state = Arc::new(Mutex::new(SharedViewState::new(
        syntax,
        rate_hz.clamp(0.5, 60.0),
        admin,
        logical_cores,
    )));
    let (tx, rx) = mpsc::channel();
    let state_clone = Arc::clone(&state);

    let worker = std::thread::Builder::new()
        .name("assemview-engine".to_string())
        .spawn(move || engine_loop(state_clone, rx, initial, logical_cores))
        .expect("spawn engine thread");

    EngineHandle {
        state,
        tx,
        worker: Some(worker),
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn engine_loop(
    state: Arc<Mutex<SharedViewState>>,
    rx: Receiver<EngineCommand>,
    initial: InitialTarget,
    logical_cores: usize,
) {
    let mut tracker = ProcessTracker::new(logical_cores);
    let mut backend = ActiveBackend::Idle;
    let mut demo_child: Option<Child> = None;
    let mut paused = false;
    let mut step_once_live = false;
    let mut seq_counter: u64 = 0;
    let mut sample_window_start = Instant::now();
    let mut sample_window_count = 0u32;
    let recorder: Arc<Mutex<Option<TraceWriter>>> = Arc::new(Mutex::new(None));

    // Initial process list
    let procs = tracker.enumerate_processes();
    {
        let mut st = state.lock().unwrap();
        st.processes = procs.clone();
    }

    // Apply initial target
    match initial {
        InitialTarget::Auto => {
            if let Some(best) = tracker.find_best_target() {
                start_live_sample(best.pid, best.name, &mut backend, &state);
            } else {
                start_demo(
                    false,
                    &mut backend,
                    &mut demo_child,
                    &state,
                    &mut tracker,
                    &recorder,
                );
            }
        }
        InitialTarget::Pid(pid) => {
            let pname = procs
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("PID {pid}"));
            start_live_sample(pid, pname, &mut backend, &state);
        }
        InitialTarget::ProcessName(query) => {
            let q = query.to_ascii_lowercase();
            if let Some(found) = procs
                .iter()
                .find(|p| p.name.to_ascii_lowercase().contains(&q) && p.accessible)
            {
                start_live_sample(found.pid, found.name.clone(), &mut backend, &state);
            } else {
                set_error(
                    &state,
                    format!("No accessible process matching \"{query}\" was found."),
                );
            }
        }
        InitialTarget::Launch {
            path,
            args,
            single_step,
        } => {
            start_launch(
                path,
                args,
                single_step,
                paused,
                &mut backend,
                &mut demo_child,
                &state,
                &mut tracker,
                &recorder,
            );
        }
        InitialTarget::Demo { single_step } => {
            start_demo(
                single_step,
                &mut backend,
                &mut demo_child,
                &state,
                &mut tracker,
                &recorder,
            );
        }
        InitialTarget::SystemEtw => {
            start_etw(logical_cores, &mut backend, &state, &mut tracker);
        }
    }

    let mut last_tick = Instant::now();
    let mut last_proc_refresh = Instant::now();

    loop {
        // Drain pending commands
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
                EngineCommand::Shutdown => {
                    if let Some(mut w) = recorder.lock().unwrap().take() {
                        w.flush();
                    }
                    backend.stop();
                    kill_child(&mut demo_child);
                    return;
                }
                EngineCommand::StartRecording(opt_path) => {
                    let (target_proc, target_pid, mode_badge, syntax, cores) = {
                        let st = state.lock().unwrap();
                        (
                            st.snapshot.process_name.clone(),
                            st.snapshot.pid,
                            st.snapshot.mode.badge().to_string(),
                            st.syntax,
                            st.logical_cores,
                        )
                    };
                    let out_path = opt_path
                        .map(std::path::PathBuf::from)
                        .unwrap_or_else(|| default_recording_path(&target_proc));
                    let header = RecordHeader {
                        format_version: 1,
                        app_version: env!("CARGO_PKG_VERSION").to_string(),
                        created_ms: now_ms(),
                        target_process: target_proc,
                        target_pid,
                        capture_mode: mode_badge,
                        syntax,
                        logical_cores: cores,
                    };
                    match TraceWriter::create(&out_path, &header) {
                        Ok(writer) => {
                            let path_str = writer.path.to_string_lossy().into_owned();
                            *recorder.lock().unwrap() = Some(writer);
                            let mut st = state.lock().unwrap();
                            st.recording_path = Some(path_str.clone());
                            st.recording_frames = 0;
                            st.recording_started_ms = Some(now_ms());
                            st.snapshot.error_message = None;
                            st.snapshot.status_message =
                                Some(format!("Recording trace to {path_str}"));
                            st.version += 1;
                        }
                        Err(e) => set_error(&state, e),
                    }
                }
                EngineCommand::StopRecording => {
                    let mut saved_info = None;
                    if let Some(mut w) = recorder.lock().unwrap().take() {
                        w.flush();
                        saved_info =
                            Some((w.path.to_string_lossy().into_owned(), w.frames_written()));
                    }
                    let mut st = state.lock().unwrap();
                    st.recording_path = None;
                    st.recording_started_ms = None;
                    if let Some((path_str, count)) = saved_info {
                        st.recording_frames = count;
                        st.snapshot.status_message =
                            Some(format!("Saved {count} frames to {path_str}"));
                    }
                    st.version += 1;
                }
                EngineCommand::RefreshProcesses => {
                    let list = tracker.enumerate_processes();
                    let mut st = state.lock().unwrap();
                    st.processes = list;
                    st.version += 1;
                }
                EngineCommand::ClearStream => {
                    let mut st = state.lock().unwrap();
                    st.stream.clear();
                    st.version += 1;
                }
                EngineCommand::TogglePause => {
                    paused = !paused;
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.paused = paused;
                        control.notify_all();
                    }
                    let mut st = state.lock().unwrap();
                    st.snapshot.paused = paused;
                    st.version += 1;
                }
                EngineCommand::StepOnce => match &backend {
                    ActiveBackend::SingleStep { control, .. } => {
                        let mut cs = control.state.lock().unwrap();
                        cs.paused = true;
                        cs.step_pending += 1;
                        paused = true;
                        control.notify_all();
                        let mut st = state.lock().unwrap();
                        st.snapshot.paused = true;
                        st.version += 1;
                    }
                    ActiveBackend::LiveSample { .. } | ActiveBackend::SystemEtw { .. } => {
                        paused = true;
                        step_once_live = true;
                    }
                    ActiveBackend::Idle => {}
                },
                EngineCommand::SetRateHz(hz) => {
                    let clamped = hz.clamp(0.5, 60.0);
                    {
                        let mut st = state.lock().unwrap();
                        st.rate_hz = clamped;
                    }
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.rate_hz = clamped;
                        control.notify_all();
                    }
                }
                EngineCommand::SetSyntax(syn) => {
                    {
                        let mut st = state.lock().unwrap();
                        st.syntax = syn;
                        st.version += 1;
                    }
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.syntax = syn;
                    }
                }
                EngineCommand::AttachSample(pid, name) => {
                    kill_child(&mut demo_child);
                    paused = false;
                    start_live_sample(pid, name, &mut backend, &state);
                }
                EngineCommand::AttachStep(pid, name) => {
                    kill_child(&mut demo_child);
                    paused = false;
                    start_attach_step(pid, name, paused, &mut backend, &state, &recorder);
                }
                EngineCommand::LaunchProgram {
                    path,
                    args,
                    single_step,
                } => {
                    kill_child(&mut demo_child);
                    paused = false;
                    start_launch(
                        path,
                        args,
                        single_step,
                        paused,
                        &mut backend,
                        &mut demo_child,
                        &state,
                        &mut tracker,
                        &recorder,
                    );
                }
                EngineCommand::LaunchDemo { single_step } => {
                    kill_child(&mut demo_child);
                    paused = false;
                    start_demo(
                        single_step,
                        &mut backend,
                        &mut demo_child,
                        &state,
                        &mut tracker,
                        &recorder,
                    );
                }
                EngineCommand::StartSystemEtw => {
                    kill_child(&mut demo_child);
                    paused = false;
                    start_etw(logical_cores, &mut backend, &state, &mut tracker);
                }
            }
        }

        let rate_hz = state.lock().unwrap().rate_hz;
        let interval = Duration::from_secs_f32((1.0 / rate_hz.max(0.5)).clamp(0.015, 2.0));

        if (!paused || step_once_live) && last_tick.elapsed() >= interval {
            last_tick = Instant::now();
            step_once_live = false;
            let syntax = state.lock().unwrap().syntax;

            match &mut backend {
                ActiveBackend::LiveSample {
                    pid,
                    process_name,
                    proc_handle,
                    sym_cache,
                    prev_thread_ticks,
                    prev_stack,
                    last_tid,
                } => {
                    let tid_opt = pick_busiest_thread(*pid, prev_thread_ticks).or(*last_tid);
                    if let Some(tid) = tid_opt {
                        *last_tid = Some(tid);
                        match crate::win::sampler::sample_thread(
                            proc_handle.0,
                            *pid,
                            tid,
                            syntax,
                            sym_cache,
                            prev_stack,
                        ) {
                            Ok(sample) => {
                                *prev_stack = sample.stack.clone();
                                sample_window_count += 1;
                                let sps = update_sps(
                                    &mut sample_window_start,
                                    &mut sample_window_count,
                                    &state,
                                );
                                publish_snapshot(
                                    &state,
                                    &recorder,
                                    &mut seq_counter,
                                    CaptureMode::LiveSample {
                                        pid: *pid,
                                        process_name: process_name.clone(),
                                    },
                                    paused,
                                    *pid,
                                    tid,
                                    process_name.clone(),
                                    None,
                                    sample.regs,
                                    sample.disasm,
                                    sample.branch_arcs,
                                    sample.stack,
                                    sample.current_symbol,
                                    Vec::new(),
                                    sps,
                                    None,
                                );
                            }
                            Err(err) => {
                                set_error(&state, err);
                            }
                        }
                    } else {
                        set_error(
                            &state,
                            format!("Process {process_name} (PID {pid}) has no active threads or exited."),
                        );
                    }
                }
                ActiveBackend::SystemEtw {
                    session,
                    sym_cache,
                    kernel_cache,
                    proc_handles,
                    proc_names,
                } => {
                    let ev_opt = session
                        .shared
                        .recent
                        .lock()
                        .ok()
                        .and_then(|mut q| q.pop_back());
                    let core_hits: Vec<u64> = session
                        .shared
                        .core_hits
                        .iter()
                        .map(|a| a.load(Ordering::Relaxed))
                        .collect();

                    if let Some(ev) = ev_opt {
                        sample_window_count += 1;
                        let sps =
                            update_sps(&mut sample_window_start, &mut sample_window_count, &state);
                        let is_kernel = ev.rip >= 0xFFFF_8000_0000_0000;
                        let pname = if is_kernel {
                            "Windows Kernel".to_string()
                        } else {
                            proc_names
                                .get(&ev.pid)
                                .cloned()
                                .unwrap_or_else(|| format!("PID {}", ev.pid))
                        };

                        let (disasm, arcs, sym) = if is_kernel {
                            let mut buf = [0u8; 96];
                            let (sym, len) = kernel_cache.resolve_and_read(ev.rip, &mut buf);
                            if len > 0 {
                                let (d, a) = disassemble_window(
                                    &buf[..len],
                                    ev.rip,
                                    ev.rip,
                                    syntax,
                                    &mut |addr| {
                                        let mut dummy = [];
                                        kernel_cache.resolve_and_read(addr, &mut dummy).0
                                    },
                                );
                                (d, a, sym)
                            } else {
                                (Vec::new(), Vec::new(), sym)
                            }
                        } else {
                            let handle_opt = proc_handles.entry(ev.pid).or_insert_with(|| {
                                let h = unsafe {
                                    OpenProcess(
                                        PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                                        0,
                                        ev.pid,
                                    )
                                };
                                SafeHandle(h)
                            });
                            if !handle_opt.0.is_null() {
                                let pre = ev.rip.min(64);
                                let base = ev.rip - pre;
                                let mut buf = [0u8; 192];
                                let rlen = read_process_memory(handle_opt.0, base, &mut buf);
                                let (ab, al) = if rlen <= pre as usize {
                                    let r2 =
                                        read_process_memory(handle_opt.0, ev.rip, &mut buf[..128]);
                                    (ev.rip, r2)
                                } else {
                                    (base, rlen)
                                };
                                let sym = sym_cache.resolve(handle_opt.0, ev.pid, ev.rip);
                                let (d, a) = disassemble_window(
                                    &buf[..al],
                                    ab,
                                    ev.rip,
                                    syntax,
                                    &mut |addr| sym_cache.resolve(handle_opt.0, ev.pid, addr),
                                );
                                (d, a, sym)
                            } else {
                                (Vec::new(), Vec::new(), None)
                            }
                        };

                        let mut synth_regs = Registers::default();
                        synth_regs.rip = ev.rip;
                        publish_snapshot(
                            &state,
                            &recorder,
                            &mut seq_counter,
                            CaptureMode::SystemEtw,
                            paused,
                            ev.pid,
                            ev.tid,
                            pname,
                            Some(ev.core),
                            synth_regs,
                            disasm,
                            arcs,
                            Vec::new(),
                            sym,
                            core_hits,
                            sps,
                            Some(format!(
                                "Hardware PMU sampled {} events across {} logical cores",
                                session.shared.total_events.load(Ordering::Relaxed),
                                logical_cores
                            )),
                        );
                    } else {
                        let mut st = state.lock().unwrap();
                        st.snapshot.core_hits = core_hits;
                        st.version += 1;
                    }
                }
                ActiveBackend::SingleStep { .. } | ActiveBackend::Idle => {}
            }
        }

        if last_proc_refresh.elapsed() >= Duration::from_millis(2500) {
            last_proc_refresh = Instant::now();
            let list = tracker.enumerate_processes();
            let mut st = state.lock().unwrap();
            st.processes = list;
            st.version += 1;
        }

        std::thread::sleep(Duration::from_millis(8));
    }
}

fn update_sps(
    window_start: &mut Instant,
    count: &mut u32,
    state: &Arc<Mutex<SharedViewState>>,
) -> f32 {
    let elapsed = window_start.elapsed().as_secs_f32();
    if elapsed >= 0.5 {
        let rate = (*count as f32) / elapsed;
        *count = 0;
        *window_start = Instant::now();
        rate
    } else {
        state.lock().unwrap().snapshot.samples_per_sec
    }
}

#[allow(clippy::too_many_arguments)]
fn publish_snapshot(
    state: &Arc<Mutex<SharedViewState>>,
    recorder: &Arc<Mutex<Option<TraceWriter>>>,
    seq_counter: &mut u64,
    mode: CaptureMode,
    paused: bool,
    pid: u32,
    tid: u32,
    process_name: String,
    core: Option<u16>,
    regs: Registers,
    disasm: Vec<DecodedInsn>,
    branch_arcs: Vec<crate::model::BranchArc>,
    stack: Vec<StackSlot>,
    current_symbol: Option<String>,
    core_hits: Vec<u64>,
    samples_per_sec: f32,
    status_message: Option<String>,
) {
    let ts_ms = now_ms();
    let mut recorded_count: Option<u64> = None;
    if let Ok(mut rec_guard) = recorder.lock() {
        if let Some(writer) = rec_guard.as_mut() {
            let rf = RecordedFrame {
                index: 0,
                timestamp_ms: ts_ms,
                pid,
                tid,
                process_name: process_name.clone(),
                core,
                current_symbol: current_symbol.clone(),
                regs: Some(regs.clone()),
                disasm: disasm.clone(),
                branch_arcs: branch_arcs.clone(),
                stack: stack.clone(),
            };
            if let Ok(cnt) = writer.write_frame(&rf) {
                recorded_count = Some(cnt);
            }
        }
    }

    let mut st = state.lock().unwrap();
    let prev_regs = st.snapshot.regs.clone();
    let total_samples = st.snapshot.total_samples.saturating_add(1);
    if let Some(cnt) = recorded_count {
        st.recording_frames = cnt;
    }

    if let Some(rip_insn) = disasm.iter().find(|i| i.is_rip).or_else(|| disasm.first()) {
        let can_coalesce = st
            .stream
            .back()
            .map(|last| last.pid == pid && last.insn.address == rip_insn.address)
            .unwrap_or(false);
        if can_coalesce {
            if let Some(last) = st.stream.back_mut() {
                last.repeat_count = last.repeat_count.saturating_add(1);
                last.core = core;
            }
        } else {
            *seq_counter = seq_counter.saturating_add(1);
            if st.stream.len() >= 2000 {
                st.stream.pop_front();
            }
            st.stream.push_back(TraceEntry {
                seq: *seq_counter,
                core,
                pid,
                process_name: process_name.clone(),
                tid,
                symbol: current_symbol.clone(),
                insn: rip_insn.clone(),
                repeat_count: 1,
            });
        }
    }

    st.snapshot = CpuSnapshot {
        mode,
        paused,
        timestamp_ms: ts_ms,
        pid,
        tid,
        process_name,
        core,
        current_symbol,
        regs: Some(regs),
        prev_regs,
        disasm,
        branch_arcs,
        stack,
        core_hits,
        samples_per_sec,
        total_samples,
        status_message,
        error_message: None,
    };
    st.version += 1;
}

fn set_error(state: &Arc<Mutex<SharedViewState>>, msg: String) {
    let mut st = state.lock().unwrap();
    st.snapshot.error_message = Some(msg);
    st.version += 1;
}

fn set_status(state: &Arc<Mutex<SharedViewState>>, msg: String) {
    let mut st = state.lock().unwrap();
    st.snapshot.status_message = Some(msg);
    st.snapshot.error_message = None;
    st.version += 1;
}

fn start_live_sample(
    pid: u32,
    process_name: String,
    backend: &mut ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
) {
    backend.stop();
    let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if handle.is_null() {
        set_error(
            state,
            format!(
                "Cannot open {process_name} (PID {pid}) for memory read. Try another process or run as Admin."
            ),
        );
        return;
    }

    {
        let mut st = state.lock().unwrap();
        st.snapshot.mode = CaptureMode::LiveSample {
            pid,
            process_name: process_name.clone(),
        };
        st.snapshot.pid = pid;
        st.snapshot.process_name = process_name.clone();
        st.snapshot.error_message = None;
        st.snapshot.status_message = Some(format!("Sampling {process_name} (PID {pid})"));
        st.snapshot.paused = false;
        st.version += 1;
    }

    *backend = ActiveBackend::LiveSample {
        pid,
        process_name,
        proc_handle: SafeHandle(handle),
        sym_cache: SymbolCache::new(),
        prev_thread_ticks: HashMap::new(),
        prev_stack: Vec::new(),
        last_tid: None,
    };
}

fn start_attach_step(
    pid: u32,
    process_name: String,
    paused: bool,
    backend: &mut ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    recorder: &Arc<Mutex<Option<TraceWriter>>>,
) {
    backend.stop();
    spawn_debugger_backend(
        DebugTarget::AttachPid { pid, process_name },
        paused,
        backend,
        state,
        recorder,
    );
}

#[allow(clippy::too_many_arguments)]
fn start_launch(
    path: String,
    args: Vec<String>,
    single_step: bool,
    paused: bool,
    backend: &mut ActiveBackend,
    demo_child: &mut Option<Child>,
    state: &Arc<Mutex<SharedViewState>>,
    _tracker: &mut ProcessTracker,
    recorder: &Arc<Mutex<Option<TraceWriter>>>,
) {
    backend.stop();
    if single_step {
        spawn_debugger_backend(
            DebugTarget::LaunchExe { path, args },
            paused,
            backend,
            state,
            recorder,
        );
    } else {
        let mut cmd = Command::new(&path);
        cmd.args(&args);
        if args.iter().any(|a| a == "--internal-demo-worker") {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        match cmd.spawn() {
            Ok(child) => {
                let pid = child.id();
                let pname = std::path::Path::new(&path)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("target.exe")
                    .to_string();
                *demo_child = Some(child);
                std::thread::sleep(Duration::from_millis(80));
                start_live_sample(pid, pname, backend, state);
            }
            Err(e) => {
                set_error(state, format!("Failed to launch {path}: {e}"));
            }
        }
    }
}

fn start_demo(
    single_step: bool,
    backend: &mut ActiveBackend,
    demo_child: &mut Option<Child>,
    state: &Arc<Mutex<SharedViewState>>,
    tracker: &mut ProcessTracker,
    recorder: &Arc<Mutex<Option<TraceWriter>>>,
) {
    let Ok(exe) = std::env::current_exe() else {
        set_error(
            state,
            "Could not determine current_exe for built-in demo.".to_string(),
        );
        return;
    };
    start_launch(
        exe.to_string_lossy().into_owned(),
        vec!["--internal-demo-worker".to_string()],
        single_step,
        false,
        backend,
        demo_child,
        state,
        tracker,
        recorder,
    );
}

fn start_etw(
    logical_cores: usize,
    backend: &mut ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    tracker: &mut ProcessTracker,
) {
    backend.stop();
    match EtwSession::start(logical_cores) {
        Ok(session) => {
            let procs = tracker.enumerate_processes();
            let proc_names: HashMap<u32, String> =
                procs.into_iter().map(|p| (p.pid, p.name)).collect();
            {
                let mut st = state.lock().unwrap();
                st.snapshot.mode = CaptureMode::SystemEtw;
                st.snapshot.error_message = None;
                st.snapshot.status_message = Some(format!(
                    "ETW all-cores hardware sampler active ({logical_cores} logical cores)"
                ));
                st.snapshot.paused = false;
                st.version += 1;
            }
            *backend = ActiveBackend::SystemEtw {
                session,
                sym_cache: SymbolCache::new(),
                kernel_cache: KernelSymbolCache::new(),
                proc_handles: HashMap::new(),
                proc_names,
            };
        }
        Err(err) => {
            set_error(state, err);
        }
    }
}

fn spawn_debugger_backend(
    target: DebugTarget,
    paused: bool,
    backend: &mut ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    recorder: &Arc<Mutex<Option<TraceWriter>>>,
) {
    let (rate_hz, syntax) = {
        let st = state.lock().unwrap();
        (st.rate_hz, st.syntax)
    };
    let control = StepControl::new(paused, rate_hz, syntax);
    let ctrl_thread = Arc::clone(&control);
    let state_frames = Arc::clone(state);
    let state_status = Arc::clone(state);
    let rec_frames = Arc::clone(recorder);

    let thread = std::thread::Builder::new()
        .name("win32-debugger".to_string())
        .spawn(move || {
            let mut seq: u64 = 0;
            run_debugger_loop(
                target,
                ctrl_thread,
                move |frame: DebugFrame| {
                    let is_paused = state_frames.lock().unwrap().snapshot.paused;
                    publish_snapshot(
                        &state_frames,
                        &rec_frames,
                        &mut seq,
                        frame.mode,
                        is_paused,
                        frame.pid,
                        frame.tid,
                        frame.process_name,
                        None,
                        frame.regs,
                        frame.disasm,
                        frame.branch_arcs,
                        frame.stack,
                        frame.current_symbol,
                        Vec::new(),
                        rate_hz,
                        frame.status_message,
                    );
                },
                move |status, err| {
                    if let Some(e) = err {
                        set_error(&state_status, e);
                    } else if let Some(s) = status {
                        set_status(&state_status, s);
                    }
                },
            );
        })
        .ok();

    *backend = ActiveBackend::SingleStep { control, thread };
}

fn kill_child(child_slot: &mut Option<Child>) {
    if let Some(mut child) = child_slot.take() {
        let _ = child.kill();
        let _ = child.wait();
    }
}

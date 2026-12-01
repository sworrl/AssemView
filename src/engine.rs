use std::collections::HashMap;
use std::os::windows::process::CommandExt;
use std::process::{Child, Command};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::Threading::{
    OpenProcess, CREATE_NO_WINDOW, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::commands::{help_summary, parse_command, AddrExpr, ParsedCommand};
use crate::disasm::disassemble_window;
use crate::model::{
    CaptureMode, CpuSnapshot, DecodedInsn, EngineCommand, MemoryDump, MemoryTarget, Registers,
    SharedViewState, StackSlot, SyntaxMode, TraceEntry,
};
use crate::recording::{default_recording_path, RecordHeader, RecordedFrame, TraceWriter};
use crate::win::debugger::{run_debugger_loop, DebugFrame, DebugTarget, StepControl};
use crate::win::etw::EtwSession;
use crate::win::hotkey::{GlobalHotkeyHandle, HotkeyTrigger};
use crate::win::memory::{
    dump_memory_region, enumerate_memory_regions, read_process_memory, search_process_memory,
    write_process_bytes_with_protect, KernelSymbolCache, SymbolCache,
};
use crate::win::process::{pick_busiest_thread, ProcessTracker};
use crate::win::sampler::reg_value_by_name;
use crate::win::snapshot::{capture_full_snapshot, ProcessFreezeGuard};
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
    pub hotkey_trigger: Arc<HotkeyTrigger>,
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
        prev_mem: Option<MemoryDump>,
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
    let hotkey_trigger = HotkeyTrigger::new();
    let hk_clone = Arc::clone(&hotkey_trigger);

    let worker = std::thread::Builder::new()
        .name("assemview-engine".to_string())
        .spawn(move || engine_loop(state_clone, rx, initial, logical_cores, hk_clone))
        .expect("spawn engine thread");

    EngineHandle {
        state,
        tx,
        hotkey_trigger,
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
    hotkey_trigger: Arc<HotkeyTrigger>,
) {
    let mut tracker = ProcessTracker::new(logical_cores);
    let mut backend = ActiveBackend::Idle;
    let mut demo_child: Option<Child> = None;
    let mut hotkey_handle: Option<GlobalHotkeyHandle> = None;
    let mut active_freeze: Option<(u32, ProcessFreezeGuard)> = None;
    let mut paused = false;
    let mut step_once_live = false;
    let mut seq_counter: u64 = 0;
    let mut sample_window_start = Instant::now();
    let mut sample_window_count = 0u32;
    let recorder: Arc<Mutex<Option<TraceWriter>>> = Arc::new(Mutex::new(None));
    let mut disasm_override_addr: Option<u64> = None;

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
                    thaw_target(&mut active_freeze, &state);
                    if let Some(mut hk) = hotkey_handle.take() {
                        hk.stop();
                    }
                    if let Some(mut w) = recorder.lock().unwrap().take() {
                        w.flush();
                    }
                    backend.stop();
                    kill_child(&mut demo_child);
                    return;
                }
                EngineCommand::ToggleHotkey(enable) => {
                    if enable {
                        if hotkey_handle.is_none() {
                            match GlobalHotkeyHandle::start(Arc::clone(&hotkey_trigger)) {
                                Ok(h) => {
                                    hotkey_handle = Some(h);
                                    state.lock().unwrap().hotkey_enabled = true;
                                    push_cmd_log(
                                        &state,
                                        "Global pop-up hotkey Ctrl+Alt+A enabled.".to_string(),
                                    );
                                }
                                Err(e) => {
                                    state.lock().unwrap().hotkey_enabled = false;
                                    set_error(&state, e);
                                }
                            }
                        }
                    } else {
                        if let Some(mut hk) = hotkey_handle.take() {
                            hk.stop();
                        }
                        state.lock().unwrap().hotkey_enabled = false;
                        push_cmd_log(&state, "Global pop-up hotkey disabled.".to_string());
                    }
                }
                EngineCommand::SetMemoryTarget(tgt) => {
                    {
                        let mut st = state.lock().unwrap();
                        st.memory_target = tgt.clone();
                        st.version += 1;
                    }
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.memory_target = tgt;
                        cs.refresh_view_req = true;
                        control.notify_all();
                    } else if paused {
                        step_once_live = true;
                    }
                }
                EngineCommand::DisasmAt(opt_addr) => {
                    disasm_override_addr = opt_addr;
                    {
                        let mut st = state.lock().unwrap();
                        st.snapshot.disasm_override_addr = opt_addr;
                        st.version += 1;
                    }
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.disasm_override_addr = opt_addr;
                        cs.refresh_view_req = true;
                        control.notify_all();
                    } else if paused {
                        step_once_live = true;
                    }
                }
                EngineCommand::RunFree => {
                    paused = false;
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.paused = false;
                        cs.run_free = true;
                        control.notify_all();
                        let mut st = state.lock().unwrap();
                        st.snapshot.paused = false;
                        st.snapshot.status_message =
                            Some("Running free until next breakpoint/watchpoint...".to_string());
                        st.version += 1;
                    }
                }
                EngineCommand::StepOver => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.paused = true;
                        cs.run_free = false;
                        cs.step_over_req = true;
                        paused = true;
                        control.notify_all();
                    } else {
                        paused = true;
                        step_once_live = true;
                    }
                }
                EngineCommand::StepOut => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.paused = true;
                        cs.run_free = false;
                        cs.step_out_req = true;
                        paused = true;
                        control.notify_all();
                    } else {
                        push_cmd_log(
                            &state,
                            "Step Out requires Single-Step/Debug mode.".to_string(),
                        );
                    }
                }
                EngineCommand::AddSoftwareBreakpoint { addr, symbol } => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.pending_soft_bps.push((addr, symbol.clone()));
                        cs.refresh_view_req = true;
                        control.notify_all();
                        let msg = if let Some(s) = symbol {
                            format!("Queued BPX at 0x{addr:016X} ({s})")
                        } else {
                            format!("Queued BPX at 0x{addr:016X}")
                        };
                        push_cmd_log(&state, msg);
                    } else {
                        push_cmd_log(
                            &state,
                            "BPX requires Single-Step/Debug mode (click Step on a process first)."
                                .to_string(),
                        );
                    }
                }
                EngineCommand::AddHardwareWatchpoint { addr, mode, size } => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.pending_hw_wps.push((addr, mode, size));
                        cs.refresh_view_req = true;
                        control.notify_all();
                        push_cmd_log(
                            &state,
                            format!("Queued BPM ({} {}B) at 0x{addr:016X}", mode.label(), size),
                        );
                    } else {
                        push_cmd_log(
                            &state,
                            "BPM hardware watchpoints require Single-Step/Debug mode.".to_string(),
                        );
                    }
                }
                EngineCommand::RemoveBreakpoint(id) => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.pending_remove_ids.push(id);
                        cs.refresh_view_req = true;
                        control.notify_all();
                        push_cmd_log(&state, format!("Removed breakpoint #{id}"));
                    }
                }
                EngineCommand::ClearBreakpoints => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.clear_all_bps = true;
                        cs.refresh_view_req = true;
                        control.notify_all();
                        push_cmd_log(&state, "Cleared all breakpoints.".to_string());
                    }
                }
                EngineCommand::SetRegister { name, value } => {
                    if let ActiveBackend::SingleStep { control, .. } = &backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.pending_reg_edits.push((name.clone(), value));
                        cs.refresh_view_req = true;
                        control.notify_all();
                        push_cmd_log(&state, format!("Set {name} = 0x{value:016X}"));
                    } else {
                        push_cmd_log(
                            &state,
                            "Editing registers requires Single-Step/Debug mode.".to_string(),
                        );
                    }
                }
                EngineCommand::RefreshModules => {
                    refresh_modules_for_backend(&backend, &state);
                }
                EngineCommand::LoadModuleExports {
                    module_name,
                    filter,
                } => {
                    load_exports_for_backend(&backend, &state, &module_name, &filter);
                }
                EngineCommand::RefreshMemoryMap => {
                    refresh_memory_map_for_backend(&backend, &state);
                }
                EngineCommand::DumpMemoryRegion { addr, len, path } => {
                    dump_region_for_backend(&backend, &state, addr, len, path.as_deref());
                }
                EngineCommand::WriteMemoryBytes { addr, bytes } => {
                    write_bytes_for_backend(&backend, &state, addr, &bytes);
                }
                EngineCommand::CaptureFullSnapshot => {
                    capture_full_snapshot_cmd(&state, active_freeze.is_some());
                }
                EngineCommand::FreezeTarget => {
                    freeze_current_target(&mut active_freeze, &state, &mut paused);
                }
                EngineCommand::ThawTarget => {
                    thaw_target(&mut active_freeze, &state);
                    paused = false;
                    let mut st = state.lock().unwrap();
                    st.snapshot.paused = false;
                    st.version += 1;
                    drop(st);
                    push_cmd_log(&state, "Thawed target process threads.".to_string());
                }
                EngineCommand::SearchMemory(query) => {
                    run_memory_search(&backend, &state, &query);
                }
                EngineCommand::RunConsoleCommand(raw) => {
                    handle_console_command(
                        &raw,
                        &mut backend,
                        &state,
                        &mut paused,
                        &mut step_once_live,
                        &mut disasm_override_addr,
                        &mut active_freeze,
                    );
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
                    thaw_target(&mut active_freeze, &state);
                    kill_child(&mut demo_child);
                    paused = false;
                    start_live_sample(pid, name, &mut backend, &state);
                }
                EngineCommand::AttachStep(pid, name) => {
                    thaw_target(&mut active_freeze, &state);
                    kill_child(&mut demo_child);
                    paused = false;
                    start_attach_step(pid, name, paused, &mut backend, &state, &recorder);
                }
                EngineCommand::LaunchProgram {
                    path,
                    args,
                    single_step,
                } => {
                    thaw_target(&mut active_freeze, &state);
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
                    thaw_target(&mut active_freeze, &state);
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
                    thaw_target(&mut active_freeze, &state);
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
            let (syntax, mem_target) = {
                let st = state.lock().unwrap();
                (st.syntax, st.memory_target.clone())
            };

            match &mut backend {
                ActiveBackend::LiveSample {
                    pid,
                    process_name,
                    proc_handle,
                    sym_cache,
                    prev_thread_ticks,
                    prev_stack,
                    prev_mem,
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
                            &mem_target,
                            prev_mem.as_ref(),
                            disasm_override_addr,
                        ) {
                            Ok(sample) => {
                                *prev_stack = sample.stack.clone();
                                *prev_mem = sample.memory_dump.clone();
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
                                    sample.memory_dump,
                                    sample.inline_derefs,
                                    disasm_override_addr,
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
                            None,
                            Vec::new(),
                            None,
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
    memory_dump: Option<MemoryDump>,
    inline_derefs: Vec<String>,
    disasm_override_addr: Option<u64>,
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
        memory_dump,
        inline_derefs,
        disasm_override_addr,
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
        prev_mem: None,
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
    let (rate_hz, syntax, mem_target) = {
        let st = state.lock().unwrap();
        (st.rate_hz, st.syntax, st.memory_target.clone())
    };
    let control = StepControl::new(paused, rate_hz, syntax, mem_target);
    let ctrl_thread = Arc::clone(&control);
    let ctrl_for_bps = Arc::clone(&control);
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
                    let bps = ctrl_for_bps.state.lock().unwrap().published_bps.clone();
                    {
                        state_frames.lock().unwrap().breakpoints = bps;
                    }
                    publish_snapshot(
                        &state_frames,
                        &rec_frames,
                        &mut seq,
                        frame.mode,
                        frame.paused,
                        frame.pid,
                        frame.tid,
                        frame.process_name,
                        None,
                        frame.regs,
                        frame.disasm,
                        frame.branch_arcs,
                        frame.stack,
                        frame.current_symbol,
                        frame.memory_dump,
                        frame.inline_derefs,
                        frame.disasm_override_addr,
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

fn push_cmd_log(state: &Arc<Mutex<SharedViewState>>, line: String) {
    let mut st = state.lock().unwrap();
    if st.command_log.len() >= 40 {
        st.command_log.pop_front();
    }
    st.command_log.push_back(line);
    st.version += 1;
}

fn open_readonly_handle_for_backend(
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
) -> Option<(u32, SafeHandle)> {
    let pid = match backend {
        ActiveBackend::LiveSample { pid, .. } => *pid,
        _ => state.lock().unwrap().snapshot.pid,
    };
    if pid == 0 {
        return None;
    }
    let h = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if h.is_null() {
        None
    } else {
        Some((pid, SafeHandle(h)))
    }
}

fn refresh_modules_for_backend(backend: &ActiveBackend, state: &Arc<Mutex<SharedViewState>>) {
    let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
        push_cmd_log(state, "No active process to enumerate modules.".to_string());
        return;
    };
    let mut cache = SymbolCache::new();
    let mods = cache.list_modules(handle.0, pid);
    let count = mods.len();
    let mut st = state.lock().unwrap();
    st.modules = mods;
    st.version += 1;
    drop(st);
    push_cmd_log(state, format!("Loaded {count} modules for PID {pid}."));
}

fn load_exports_for_backend(
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    module_name: &str,
    filter: &str,
) {
    let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
        return;
    };
    let mut cache = SymbolCache::new();
    let exports = cache.list_exports(handle.0, pid, module_name, filter);
    let count = exports.len();
    let mut st = state.lock().unwrap();
    st.selected_module_exports = exports;
    st.version += 1;
    drop(st);
    push_cmd_log(state, format!("Listed {count} exports from {module_name}."));
}

fn run_memory_search(
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    query: &crate::model::SearchQuery,
) {
    let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
        push_cmd_log(state, "No active process to search memory.".to_string());
        return;
    };
    let mut cache = SymbolCache::new();
    let hits = search_process_memory(handle.0, query, &mut cache, pid, 200);
    let count = hits.len();
    let mut st = state.lock().unwrap();
    st.search_hits = hits;
    st.version += 1;
    drop(st);
    push_cmd_log(state, format!("Memory search found {count} matches."));
}

fn thaw_target(
    active_freeze: &mut Option<(u32, ProcessFreezeGuard)>,
    state: &Arc<Mutex<SharedViewState>>,
) {
    if let Some((_pid, guard)) = active_freeze.take() {
        drop(guard);
        let mut st = state.lock().unwrap();
        st.target_frozen = false;
        st.version += 1;
    }
}

fn freeze_current_target(
    active_freeze: &mut Option<(u32, ProcessFreezeGuard)>,
    state: &Arc<Mutex<SharedViewState>>,
    paused: &mut bool,
) {
    let (pid, pname) = {
        let st = state.lock().unwrap();
        (st.snapshot.pid, st.snapshot.process_name.clone())
    };
    if pid == 0 {
        push_cmd_log(state, "No active target process to freeze.".to_string());
        return;
    }
    thaw_target(active_freeze, state);
    let guard = ProcessFreezeGuard::freeze(pid);
    let count = guard.thread_count();
    *active_freeze = Some((pid, guard));
    *paused = true;
    {
        let mut st = state.lock().unwrap();
        st.target_frozen = true;
        st.snapshot.paused = true;
        st.snapshot.status_message = Some(format!(
            "FROZEN {pname} (PID {pid}, {count} threads suspended)"
        ));
        st.version += 1;
    }
    push_cmd_log(
        state,
        format!("Froze {pname} (PID {pid}): {count} threads suspended."),
    );
}

fn refresh_memory_map_for_backend(backend: &ActiveBackend, state: &Arc<Mutex<SharedViewState>>) {
    let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
        push_cmd_log(state, "No active process to map memory.".to_string());
        return;
    };
    let mut cache = SymbolCache::new();
    let regions = enumerate_memory_regions(handle.0, &mut cache, pid);
    let count = regions.len();
    let commit_mb: u64 = regions
        .iter()
        .filter(|r| r.state == "COMMIT")
        .map(|r| r.size / (1024 * 1024))
        .sum();
    let mut st = state.lock().unwrap();
    st.memory_regions = regions;
    st.version += 1;
    drop(st);
    push_cmd_log(
        state,
        format!("Mapped {count} virtual regions ({commit_mb} MB committed) for PID {pid}."),
    );
}

fn dump_region_for_backend(
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    addr: u64,
    len: usize,
    out_path: Option<&str>,
) {
    let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
        push_cmd_log(state, "No active process to dump memory.".to_string());
        return;
    };
    let pname = state.lock().unwrap().snapshot.process_name.clone();
    match dump_memory_region(handle.0, pid, &pname, addr, len, out_path) {
        Ok((saved, read_n)) => {
            push_cmd_log(
                state,
                format!("Dumped {read_n} readable bytes from 0x{addr:016X} to {saved}"),
            );
        }
        Err(e) => push_cmd_log(state, format!("Dump failed: {e}")),
    }
}

fn write_bytes_for_backend(
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    addr: u64,
    bytes: &[u8],
) {
    let pid = match backend {
        ActiveBackend::LiveSample { pid, .. } => *pid,
        _ => state.lock().unwrap().snapshot.pid,
    };
    if pid == 0 {
        push_cmd_log(state, "No active process to patch.".to_string());
        return;
    }
    let h = unsafe {
        OpenProcess(
            PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            0,
            pid,
        )
    };
    if h.is_null() {
        push_cmd_log(
            state,
            format!("Cannot open PID {pid} with write access (try Admin or unlocked target)."),
        );
        return;
    }
    let _g = SafeHandle(h);
    match write_process_bytes_with_protect(h, addr, bytes) {
        Ok(written) => push_cmd_log(state, format!("Wrote {written} bytes at 0x{addr:016X}.")),
        Err(e) => push_cmd_log(state, format!("Memory write failed: {e}")),
    }
}

fn capture_full_snapshot_cmd(state: &Arc<Mutex<SharedViewState>>, already_frozen: bool) {
    let (pid, pname, syntax) = {
        let st = state.lock().unwrap();
        (st.snapshot.pid, st.snapshot.process_name.clone(), st.syntax)
    };
    if pid == 0 {
        push_cmd_log(state, "No target process for full snapshot.".to_string());
        return;
    }
    match capture_full_snapshot(pid, &pname, syntax, !already_frozen) {
        Ok(snap) => {
            let summary = format!(
                "Snapshot captured: {} threads | {} regions ({} MB) | {} sockets | {} HWNDs{}",
                snap.threads.len(),
                snap.memory_regions.len(),
                snap.total_committed_kb / 1024,
                snap.sockets.len(),
                snap.windows.len(),
                snap.saved_json_path
                    .as_deref()
                    .map(|p| format!(" -> {p}"))
                    .unwrap_or_default()
            );
            let mut st = state.lock().unwrap();
            st.memory_regions = snap.memory_regions.clone();
            st.modules = snap.modules.clone();
            st.full_snapshot = Some(snap);
            st.version += 1;
            drop(st);
            push_cmd_log(state, summary);
        }
        Err(e) => push_cmd_log(state, format!("Snapshot failed: {e}")),
    }
}

fn resolve_addr_expr(
    expr: &AddrExpr,
    backend: &ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
) -> Result<(u64, Option<String>), String> {
    match expr {
        AddrExpr::Hex(a) => Ok((*a, None)),
        AddrExpr::Rip => {
            let rip = state
                .lock()
                .unwrap()
                .snapshot
                .regs
                .as_ref()
                .map(|r| r.rip)
                .ok_or_else(|| "No RIP register available yet.".to_string())?;
            Ok((rip, None))
        }
        AddrExpr::Register(reg) => {
            let st = state.lock().unwrap();
            let regs = st
                .snapshot
                .regs
                .as_ref()
                .ok_or_else(|| "No registers available yet.".to_string())?;
            let val =
                reg_value_by_name(regs, reg).ok_or_else(|| format!("Unknown register '{reg}'"))?;
            Ok((val, None))
        }
        AddrExpr::Symbol(sym) => {
            let Some((pid, handle)) = open_readonly_handle_for_backend(backend, state) else {
                return Err("No active process to resolve symbol.".to_string());
            };
            let mut cache = SymbolCache::new();
            let addr = cache
                .resolve_name_to_addr(handle.0, pid, sym)
                .ok_or_else(|| format!("Symbol '{sym}' not found in target modules."))?;
            Ok((addr, Some(sym.clone())))
        }
    }
}

fn handle_console_command(
    raw: &str,
    backend: &mut ActiveBackend,
    state: &Arc<Mutex<SharedViewState>>,
    paused: &mut bool,
    step_once_live: &mut bool,
    disasm_override_addr: &mut Option<u64>,
    active_freeze: &mut Option<(u32, ProcessFreezeGuard)>,
) {
    push_cmd_log(state, format!("> {raw}"));
    let parsed = match parse_command(raw) {
        Ok(p) => p,
        Err(e) => {
            push_cmd_log(state, e);
            return;
        }
    };

    match parsed {
        ParsedCommand::Help => push_cmd_log(state, help_summary().to_string()),
        ParsedCommand::Go => {
            *paused = false;
            if let ActiveBackend::SingleStep { control, .. } = backend {
                let mut cs = control.state.lock().unwrap();
                cs.paused = false;
                cs.run_free = true;
                control.notify_all();
                push_cmd_log(state, "Running free (g).".to_string());
            } else {
                state.lock().unwrap().snapshot.paused = false;
                push_cmd_log(state, "Resumed sampling.".to_string());
            }
        }
        ParsedCommand::StepInto => {
            *paused = true;
            if let ActiveBackend::SingleStep { control, .. } = backend {
                let mut cs = control.state.lock().unwrap();
                cs.paused = true;
                cs.run_free = false;
                cs.step_pending += 1;
                control.notify_all();
            } else {
                *step_once_live = true;
            }
        }
        ParsedCommand::StepOver => {
            if let ActiveBackend::SingleStep { control, .. } = backend {
                *paused = true;
                let mut cs = control.state.lock().unwrap();
                cs.paused = true;
                cs.run_free = false;
                cs.step_over_req = true;
                control.notify_all();
            } else {
                push_cmd_log(
                    state,
                    "Step Over requires Single-Step/Debug mode.".to_string(),
                );
            }
        }
        ParsedCommand::StepOut => {
            if let ActiveBackend::SingleStep { control, .. } = backend {
                *paused = true;
                let mut cs = control.state.lock().unwrap();
                cs.paused = true;
                cs.run_free = false;
                cs.step_out_req = true;
                control.notify_all();
            } else {
                push_cmd_log(
                    state,
                    "Step Out requires Single-Step/Debug mode.".to_string(),
                );
            }
        }
        ParsedCommand::Unassemble(opt_expr) => match opt_expr {
            None => {
                *disasm_override_addr = None;
                state.lock().unwrap().snapshot.disasm_override_addr = None;
                if let ActiveBackend::SingleStep { control, .. } = backend {
                    let mut cs = control.state.lock().unwrap();
                    cs.disasm_override_addr = None;
                    cs.refresh_view_req = true;
                    control.notify_all();
                } else if *paused {
                    *step_once_live = true;
                }
                push_cmd_log(state, "Disassembly centered on live RIP.".to_string());
            }
            Some(expr) => match resolve_addr_expr(&expr, backend, state) {
                Ok((addr, _)) => {
                    *disasm_override_addr = Some(addr);
                    state.lock().unwrap().snapshot.disasm_override_addr = Some(addr);
                    if let ActiveBackend::SingleStep { control, .. } = backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.disasm_override_addr = Some(addr);
                        cs.refresh_view_req = true;
                        control.notify_all();
                    } else if *paused {
                        *step_once_live = true;
                    }
                    push_cmd_log(state, format!("Disassembling at 0x{addr:016X}"));
                }
                Err(e) => push_cmd_log(state, e),
            },
        },
        ParsedCommand::DumpMemory(expr) => {
            let tgt = match expr {
                AddrExpr::Register(r) => MemoryTarget::FollowRegister(r),
                AddrExpr::Rip => MemoryTarget::FollowRegister("RIP".to_string()),
                _ => match resolve_addr_expr(&expr, backend, state) {
                    Ok((addr, _)) => MemoryTarget::FixedAddress(addr),
                    Err(e) => {
                        push_cmd_log(state, e);
                        return;
                    }
                },
            };
            {
                let mut st = state.lock().unwrap();
                st.memory_target = tgt.clone();
                st.version += 1;
            }
            if let ActiveBackend::SingleStep { control, .. } = backend {
                let mut cs = control.state.lock().unwrap();
                cs.memory_target = tgt.clone();
                cs.refresh_view_req = true;
                control.notify_all();
            } else if *paused {
                *step_once_live = true;
            }
            push_cmd_log(state, format!("Hex dump set to {tgt:?}"));
        }
        ParsedCommand::BreakpointExec(expr) => match resolve_addr_expr(&expr, backend, state) {
            Ok((addr, sym)) => {
                if let ActiveBackend::SingleStep { control, .. } = backend {
                    let mut cs = control.state.lock().unwrap();
                    cs.pending_soft_bps.push((addr, sym.clone()));
                    cs.refresh_view_req = true;
                    control.notify_all();
                    push_cmd_log(
                        state,
                        format!(
                            "BPX armed at 0x{addr:016X}{}",
                            sym.map(|s| format!(" ({s})")).unwrap_or_default()
                        ),
                    );
                } else {
                    push_cmd_log(
                        state,
                        "BPX requires Single-Step/Debug mode (click Step on a process first)."
                            .to_string(),
                    );
                }
            }
            Err(e) => push_cmd_log(state, e),
        },
        ParsedCommand::BreakpointMem { target, mode, size } => {
            match resolve_addr_expr(&target, backend, state) {
                Ok((addr, _)) => {
                    if let ActiveBackend::SingleStep { control, .. } = backend {
                        let mut cs = control.state.lock().unwrap();
                        cs.pending_hw_wps.push((addr, mode, size));
                        cs.refresh_view_req = true;
                        control.notify_all();
                        push_cmd_log(
                            state,
                            format!("BPM ({} {}B) armed at 0x{addr:016X}", mode.label(), size),
                        );
                    } else {
                        push_cmd_log(
                            state,
                            "BPM hardware watchpoints require Single-Step/Debug mode.".to_string(),
                        );
                    }
                }
                Err(e) => push_cmd_log(state, e),
            }
        }
        ParsedCommand::ListBreakpoints => {
            let bps = state.lock().unwrap().breakpoints.clone();
            if bps.is_empty() {
                push_cmd_log(state, "No active breakpoints.".to_string());
            } else {
                for b in bps {
                    let kind_s = match b.kind {
                        crate::model::BreakpointKind::SoftwareExec => "BPX".to_string(),
                        crate::model::BreakpointKind::HardwareWatch { mode, size } => {
                            format!("BPM({} {}B)", mode.label(), size)
                        }
                    };
                    push_cmd_log(
                        state,
                        format!(
                            "#{} {} 0x{:016X} hits={} {}",
                            b.id,
                            kind_s,
                            b.address,
                            b.hit_count,
                            b.symbol.as_deref().unwrap_or("")
                        ),
                    );
                }
            }
        }
        ParsedCommand::ClearBreakpoint(opt_id) => {
            if let ActiveBackend::SingleStep { control, .. } = backend {
                let mut cs = control.state.lock().unwrap();
                match opt_id {
                    Some(id) => {
                        cs.pending_remove_ids.push(id);
                        push_cmd_log(state, format!("Removed breakpoint #{id}."));
                    }
                    None => {
                        cs.clear_all_bps = true;
                        push_cmd_log(state, "Cleared all breakpoints.".to_string());
                    }
                }
                cs.refresh_view_req = true;
                control.notify_all();
            } else {
                push_cmd_log(state, "No active debug session.".to_string());
            }
        }
        ParsedCommand::SetRegister { name, value } => {
            if let ActiveBackend::SingleStep { control, .. } = backend {
                let mut cs = control.state.lock().unwrap();
                cs.pending_reg_edits.push((name.clone(), value));
                cs.refresh_view_req = true;
                control.notify_all();
                push_cmd_log(state, format!("Set {name} = 0x{value:016X}"));
            } else {
                push_cmd_log(
                    state,
                    "Editing registers requires Single-Step/Debug mode.".to_string(),
                );
            }
        }
        ParsedCommand::Search(q) => run_memory_search(backend, state, &q),
        ParsedCommand::Modules(filter) => {
            refresh_modules_for_backend(backend, state);
            let f_low = filter.to_ascii_lowercase();
            let mods: Vec<String> = state
                .lock()
                .unwrap()
                .modules
                .iter()
                .filter(|m| f_low.is_empty() || m.name.to_ascii_lowercase().contains(&f_low))
                .take(8)
                .map(|m| format!("{}@0x{:X}", m.name, m.base))
                .collect();
            if !mods.is_empty() {
                push_cmd_log(state, mods.join("  "));
            }
        }
        ParsedCommand::Exports { module, filter } => {
            load_exports_for_backend(backend, state, &module, &filter);
            let exps: Vec<String> = state
                .lock()
                .unwrap()
                .selected_module_exports
                .iter()
                .take(6)
                .map(|e| format!("{}@0x{:X}", e.name, e.address))
                .collect();
            if !exps.is_empty() {
                push_cmd_log(state, exps.join("  "));
            }
        }
        ParsedCommand::ListMemoryMap(filter) => {
            refresh_memory_map_for_backend(backend, state);
            let f_low = filter.to_ascii_lowercase();
            let preview: Vec<String> = state
                .lock()
                .unwrap()
                .memory_regions
                .iter()
                .filter(|r| {
                    f_low.is_empty()
                        || r.protect.to_ascii_lowercase().contains(&f_low)
                        || r.region_type.to_ascii_lowercase().contains(&f_low)
                        || r.module
                            .as_deref()
                            .unwrap_or("")
                            .to_ascii_lowercase()
                            .contains(&f_low)
                })
                .take(5)
                .map(|r| {
                    format!(
                        "0x{:X}({}K,{},{})",
                        r.base,
                        r.size / 1024,
                        r.protect,
                        r.module.as_deref().unwrap_or(&r.region_type)
                    )
                })
                .collect();
            if !preview.is_empty() {
                push_cmd_log(state, preview.join(" | "));
            }
        }
        ParsedCommand::DumpRegionToFile { target, len, path } => {
            match resolve_addr_expr(&target, backend, state) {
                Ok((addr, _)) => {
                    dump_region_for_backend(backend, state, addr, len, path.as_deref());
                }
                Err(e) => push_cmd_log(state, e),
            }
        }
        ParsedCommand::WriteMemory { target, bytes } => {
            match resolve_addr_expr(&target, backend, state) {
                Ok((addr, _)) => {
                    write_bytes_for_backend(backend, state, addr, &bytes);
                }
                Err(e) => push_cmd_log(state, e),
            }
        }
        ParsedCommand::CaptureSnapshot => {
            capture_full_snapshot_cmd(state, active_freeze.is_some());
        }
        ParsedCommand::FreezeTarget => {
            freeze_current_target(active_freeze, state, paused);
        }
        ParsedCommand::ThawTarget => {
            thaw_target(active_freeze, state);
            *paused = false;
            state.lock().unwrap().snapshot.paused = false;
            push_cmd_log(state, "Thawed target process threads.".to_string());
        }
    }
}

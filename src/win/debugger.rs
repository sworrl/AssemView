use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT,
    EXCEPTION_SINGLE_STEP, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, DebugActiveProcess, DebugActiveProcessStop, DebugSetProcessKillOnExit,
    GetThreadContext, SetThreadContext, WaitForDebugEvent, CONTEXT_CONTROL_AMD64,
    CONTEXT_DEBUG_REGISTERS_AMD64, CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64,
    CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenProcess, OpenThread, CREATE_NEW_CONSOLE, CREATE_NO_WINDOW,
    DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, STARTUPINFOW, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    THREAD_SET_CONTEXT,
};

use crate::model::{
    BreakpointInfo, BreakpointKind, CaptureMode, MemoryDump, MemoryTarget, Registers, StackSlot,
    SyntaxMode, WatchMode,
};
use crate::win::memory::{read_process_memory, write_process_byte_with_protect, SymbolCache};
use crate::win::sampler::{capture_from_context, AlignedContext};
use crate::win::{to_wide, SafeHandle};

const TRAP_FLAG: u32 = 0x100;

#[derive(Debug, Clone)]
pub struct SoftBp {
    pub id: u32,
    pub address: u64,
    pub orig_byte: u8,
    pub symbol: Option<String>,
    pub one_shot: bool,
    pub hit_count: u64,
}

#[derive(Debug, Clone)]
pub struct HwWatchpoint {
    pub id: u32,
    pub address: u64,
    pub mode: WatchMode,
    pub size: u8,
    pub hit_count: u64,
}

pub fn encode_dr7(wps: &[Option<HwWatchpoint>; 4]) -> u64 {
    let mut dr7: u64 = 0x400; // bit 10 is reserved 1 on x86-64
    for (slot, wp_opt) in wps.iter().enumerate() {
        let Some(wp) = wp_opt else {
            continue;
        };
        // Local enable bit: 0, 2, 4, 6
        dr7 |= 1u64 << (slot * 2);
        let rw_bits: u64 = match wp.mode {
            WatchMode::Execute => 0b00,
            WatchMode::Write => 0b01,
            WatchMode::ReadWrite => 0b11,
        };
        let len_bits: u64 = match wp.size {
            1 => 0b00,
            2 => 0b01,
            8 => 0b10,
            4 => 0b11,
            _ => 0b11,
        };
        let base = 16 + slot * 4;
        dr7 |= rw_bits << base;
        dr7 |= len_bits << (base + 2);
    }
    dr7
}

pub struct StepControl {
    pub stop: AtomicBool,
    pub state: Mutex<StepControlState>,
    pub cond: Condvar,
}

pub struct StepControlState {
    pub paused: bool,
    pub run_free: bool,
    pub step_pending: u32,
    pub step_over_req: bool,
    pub step_out_req: bool,
    pub rate_hz: f32,
    pub syntax: SyntaxMode,
    pub memory_target: MemoryTarget,
    pub disasm_override_addr: Option<u64>,
    pub pending_reg_edits: Vec<(String, u64)>,
    pub pending_soft_bps: Vec<(u64, Option<String>)>,
    pub pending_hw_wps: Vec<(u64, WatchMode, u8)>,
    pub pending_remove_ids: Vec<u32>,
    pub clear_all_bps: bool,
    pub published_bps: Vec<BreakpointInfo>,
    pub refresh_view_req: bool,
}

impl StepControl {
    pub fn new(
        paused: bool,
        rate_hz: f32,
        syntax: SyntaxMode,
        memory_target: MemoryTarget,
    ) -> Arc<Self> {
        Arc::new(Self {
            stop: AtomicBool::new(false),
            state: Mutex::new(StepControlState {
                paused,
                run_free: false,
                step_pending: 0,
                step_over_req: false,
                step_out_req: false,
                rate_hz,
                syntax,
                memory_target,
                disasm_override_addr: None,
                pending_reg_edits: Vec::new(),
                pending_soft_bps: Vec::new(),
                pending_hw_wps: Vec::new(),
                pending_remove_ids: Vec::new(),
                clear_all_bps: false,
                published_bps: Vec::new(),
                refresh_view_req: false,
            }),
            cond: Condvar::new(),
        })
    }

    pub fn notify_all(&self) {
        self.cond.notify_all();
    }
}

#[derive(Debug, Clone)]
pub enum DebugTarget {
    AttachPid { pid: u32, process_name: String },
    LaunchExe { path: String, args: Vec<String> },
}

pub struct DebugFrame {
    pub mode: CaptureMode,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub regs: Registers,
    pub disasm: Vec<crate::model::DecodedInsn>,
    pub branch_arcs: Vec<crate::model::BranchArc>,
    pub stack: Vec<StackSlot>,
    pub current_symbol: Option<String>,
    pub memory_dump: Option<MemoryDump>,
    pub inline_derefs: Vec<String>,
    pub disasm_override_addr: Option<u64>,
    pub paused: bool,
    pub status_message: Option<String>,
}

pub fn run_debugger_loop<F, E>(
    target: DebugTarget,
    control: Arc<StepControl>,
    mut on_frame: F,
    mut on_status: E,
) where
    F: FnMut(DebugFrame),
    E: FnMut(Option<String>, Option<String>),
{
    let launched = matches!(target, DebugTarget::LaunchExe { .. });

    let (pid, proc_name, proc_handle_opt): (u32, String, Option<HANDLE>) = match target {
        DebugTarget::AttachPid { pid, process_name } => {
            if unsafe { DebugActiveProcess(pid) } == 0 {
                let err = unsafe { GetLastError() };
                on_status(
                    None,
                    Some(format!(
                        "DebugActiveProcess({pid}) failed (Win32 error {err}). Try running as Admin or launching the .exe directly."
                    )),
                );
                return;
            }
            unsafe {
                DebugSetProcessKillOnExit(0);
            }
            let h = unsafe {
                OpenProcess(
                    PROCESS_VM_READ
                        | PROCESS_VM_WRITE
                        | PROCESS_VM_OPERATION
                        | PROCESS_QUERY_INFORMATION,
                    0,
                    pid,
                )
            };
            (pid, process_name, if h.is_null() { None } else { Some(h) })
        }
        DebugTarget::LaunchExe { path, args } => {
            let mut cmd_parts = vec![quote_cmdline(&path)];
            for a in &args {
                cmd_parts.push(quote_cmdline(a));
            }
            let cmdline = cmd_parts.join(" ");
            let mut cmd_w = to_wide(&cmdline);
            let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };

            let no_window = args.iter().any(|a| a == "--internal-demo-worker");
            let flags = if no_window {
                DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW
            } else {
                DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE
            };

            let ok = unsafe {
                CreateProcessW(
                    std::ptr::null(),
                    cmd_w.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    0,
                    flags,
                    std::ptr::null(),
                    std::ptr::null(),
                    &si,
                    &mut pi,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                on_status(
                    None,
                    Some(format!("CreateProcessW({path}) failed (Win32 error {err})")),
                );
                return;
            }
            unsafe {
                DebugSetProcessKillOnExit(1);
                if !pi.hThread.is_null() {
                    CloseHandle(pi.hThread);
                }
            }
            let pname = std::path::Path::new(&path)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("target.exe")
                .to_string();
            (pi.dwProcessId, pname, Some(pi.hProcess))
        }
    };

    let _proc_guard = proc_handle_opt.map(SafeHandle);
    let mut sym_cache = SymbolCache::new();
    let mut prev_stack: Vec<StackSlot> = Vec::new();
    let mut prev_mem: Option<MemoryDump> = None;
    let mut saw_initial_bp = false;
    let mut next_bp_id: u32 = 1;
    let mut soft_bps: HashMap<u64, SoftBp> = HashMap::new();
    let mut hw_wps: [Option<HwWatchpoint>; 4] = [None, None, None, None];
    let mut rearm_bp: Option<u64> = None;
    let mut last_tid: u32 = 0;

    on_status(
        Some(format!("Debugger attached to {proc_name} (PID {pid})")),
        None,
    );

    let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };

    loop {
        if control.stop.load(Ordering::Relaxed) {
            break;
        }

        let got = unsafe { WaitForDebugEvent(&mut ev, 40) };
        if got == 0 {
            continue;
        }

        let ev_pid = ev.dwProcessId;
        let ev_tid = ev.dwThreadId;
        last_tid = ev_tid;
        let mut continue_status;

        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                let info = unsafe { ev.u.CreateProcessInfo };
                if !info.hFile.is_null() {
                    unsafe {
                        CloseHandle(info.hFile);
                    }
                }
                continue_status = DBG_CONTINUE;
            }
            CREATE_THREAD_DEBUG_EVENT | EXIT_THREAD_DEBUG_EVENT => {
                continue_status = DBG_CONTINUE;
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = unsafe { ev.u.ExitProcess.dwExitCode };
                unsafe {
                    ContinueDebugEvent(ev_pid, ev_tid, DBG_CONTINUE);
                }
                on_status(
                    Some(format!("{proc_name} (PID {pid}) exited with code {code}")),
                    None,
                );
                break;
            }
            EXCEPTION_DEBUG_EVENT => {
                let exc = unsafe { ev.u.Exception.ExceptionRecord };
                let code = exc.ExceptionCode;

                if code == EXCEPTION_BREAKPOINT {
                    continue_status = DBG_CONTINUE;
                    if !saw_initial_bp {
                        saw_initial_bp = true;
                        if let Some(ph) = proc_handle_opt {
                            sync_pending_controls(
                                ph,
                                ev_tid,
                                &control,
                                &mut next_bp_id,
                                &mut soft_bps,
                                &mut hw_wps,
                                &mut on_status,
                            );
                            let (syntax, mem_tgt, override_addr, run_free) = {
                                let st = control.state.lock().unwrap();
                                (
                                    st.syntax,
                                    st.memory_target.clone(),
                                    st.disasm_override_addr,
                                    st.run_free,
                                )
                            };
                            if let Some(frame) = capture_and_arm(
                                ph,
                                pid,
                                ev_tid,
                                &proc_name,
                                launched,
                                syntax,
                                &mut sym_cache,
                                &mut prev_stack,
                                &mem_tgt,
                                prev_mem.as_ref(),
                                override_addr,
                                !run_free,
                                false,
                                Some("Initial breakpoint -> single-step armed".to_string()),
                            ) {
                                prev_stack = frame.stack.clone();
                                prev_mem = frame.memory_dump.clone();
                                on_frame(frame);
                            }
                        }
                    } else if let Some(ph) = proc_handle_opt {
                        let exc_addr = exc.ExceptionAddress as u64;
                        if let Some(mut bp) = soft_bps.remove(&exc_addr) {
                            // Restore original instruction byte and rewind RIP to bp address
                            let _ = write_process_byte_with_protect(ph, exc_addr, bp.orig_byte);
                            set_thread_rip(ev_tid, exc_addr);
                            bp.hit_count += 1;
                            let was_one_shot = bp.one_shot;
                            let bp_id = bp.id;
                            let bp_sym = bp.symbol.clone();
                            if !was_one_shot {
                                soft_bps.insert(exc_addr, bp);
                                rearm_bp = Some(exc_addr);
                            }
                            sync_published_bps(&control, &soft_bps, &hw_wps);

                            {
                                let mut st = control.state.lock().unwrap();
                                st.run_free = false;
                                st.paused = true;
                            }

                            let msg = if was_one_shot {
                                format!("Stepped to 0x{exc_addr:016X}")
                            } else if let Some(sym) = bp_sym {
                                format!("Breakpoint #{bp_id} hit at 0x{exc_addr:016X} ({sym})")
                            } else {
                                format!("Breakpoint #{bp_id} hit at 0x{exc_addr:016X}")
                            };

                            if let Some(frame) = handle_pause_cycle(
                                ph,
                                pid,
                                ev_tid,
                                &proc_name,
                                launched,
                                &control,
                                &mut sym_cache,
                                &mut prev_stack,
                                &mut prev_mem,
                                &mut next_bp_id,
                                &mut soft_bps,
                                &mut hw_wps,
                                Some(msg),
                                &mut on_frame,
                                &mut on_status,
                            ) {
                                if !frame {
                                    unsafe {
                                        ContinueDebugEvent(ev_pid, ev_tid, DBG_CONTINUE);
                                    }
                                    break;
                                }
                            }
                        } else {
                            continue_status = DBG_EXCEPTION_NOT_HANDLED;
                            unsafe {
                                ContinueDebugEvent(ev_pid, ev_tid, continue_status);
                            }
                            continue;
                        }
                    }
                } else if code == EXCEPTION_SINGLE_STEP {
                    continue_status = DBG_CONTINUE;
                    if let Some(ph) = proc_handle_opt {
                        // Re-arm software breakpoint after stepping past it
                        let mut silent_rearm = false;
                        if let Some(bp_addr) = rearm_bp.take() {
                            if let Some(bp) = soft_bps.get(&bp_addr) {
                                let _ = write_process_byte_with_protect(ph, bp_addr, 0xCC);
                                let _ = bp;
                            }
                            let is_running_free = control.state.lock().unwrap().run_free;
                            if is_running_free {
                                silent_rearm = true;
                            }
                        }

                        // Check hardware watchpoints (DR6 bits 0..3)
                        let wp_msg = check_and_clear_hw_hits(ev_tid, &mut hw_wps);
                        if wp_msg.is_some() {
                            sync_published_bps(&control, &soft_bps, &hw_wps);
                            let mut st = control.state.lock().unwrap();
                            st.run_free = false;
                            st.paused = true;
                            silent_rearm = false;
                        }

                        if silent_rearm {
                            let _ = set_trap_flag(ev_tid, false);
                        } else {
                            let cont = handle_pause_cycle(
                                ph,
                                pid,
                                ev_tid,
                                &proc_name,
                                launched,
                                &control,
                                &mut sym_cache,
                                &mut prev_stack,
                                &mut prev_mem,
                                &mut next_bp_id,
                                &mut soft_bps,
                                &mut hw_wps,
                                wp_msg,
                                &mut on_frame,
                                &mut on_status,
                            );
                            if cont == Some(false) {
                                unsafe {
                                    ContinueDebugEvent(ev_pid, ev_tid, DBG_CONTINUE);
                                }
                                break;
                            }
                        }
                    }
                } else {
                    continue_status = DBG_EXCEPTION_NOT_HANDLED;
                }
            }
            _ => {
                continue_status = DBG_CONTINUE;
            }
        }

        unsafe {
            ContinueDebugEvent(ev_pid, ev_tid, continue_status);
        }
    }

    // Restore original bytes for all software breakpoints and clear hardware debug registers before detaching.
    if let Some(ph) = proc_handle_opt {
        for (addr, bp) in soft_bps.drain() {
            let _ = write_process_byte_with_protect(ph, addr, bp.orig_byte);
        }
    }
    if last_tid != 0 {
        let empty: [Option<HwWatchpoint>; 4] = [None, None, None, None];
        let _ = apply_hw_watchpoints(last_tid, &empty);
        let _ = set_trap_flag(last_tid, false);
    }

    if !launched {
        unsafe {
            DebugActiveProcessStop(pid);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_pause_cycle<F, E>(
    ph: HANDLE,
    pid: u32,
    ev_tid: u32,
    proc_name: &str,
    launched: bool,
    control: &Arc<StepControl>,
    sym_cache: &mut SymbolCache,
    prev_stack: &mut Vec<StackSlot>,
    prev_mem: &mut Option<MemoryDump>,
    next_bp_id: &mut u32,
    soft_bps: &mut HashMap<u64, SoftBp>,
    hw_wps: &mut [Option<HwWatchpoint>; 4],
    initial_msg: Option<String>,
    on_frame: &mut F,
    on_status: &mut E,
) -> Option<bool>
where
    F: FnMut(DebugFrame),
    E: FnMut(Option<String>, Option<String>),
{
    sync_pending_controls(ph, ev_tid, control, next_bp_id, soft_bps, hw_wps, on_status);

    let (syntax, mem_tgt, override_addr, is_paused) = {
        let st = control.state.lock().unwrap();
        (
            st.syntax,
            st.memory_target.clone(),
            st.disasm_override_addr,
            st.paused,
        )
    };

    let mut latest_frame = capture_and_arm(
        ph,
        pid,
        ev_tid,
        proc_name,
        launched,
        syntax,
        sym_cache,
        prev_stack,
        &mem_tgt,
        prev_mem.as_ref(),
        override_addr,
        false,
        is_paused,
        initial_msg,
    );
    if let Some(ref frame) = latest_frame {
        *prev_stack = frame.stack.clone();
        *prev_mem = frame.memory_dump.clone();
    }
    if let Some(frame) = latest_frame.take() {
        latest_frame = Some(DebugFrame {
            mode: frame.mode.clone(),
            pid: frame.pid,
            tid: frame.tid,
            process_name: frame.process_name.clone(),
            regs: frame.regs.clone(),
            disasm: frame.disasm.clone(),
            branch_arcs: frame.branch_arcs.clone(),
            stack: frame.stack.clone(),
            current_symbol: frame.current_symbol.clone(),
            memory_dump: frame.memory_dump.clone(),
            inline_derefs: frame.inline_derefs.clone(),
            disasm_override_addr: frame.disasm_override_addr,
            paused: frame.paused,
            status_message: frame.status_message.clone(),
        });
        on_frame(frame);
    }

    // Wait loop (also handles live register edits / breakpoint adds / view refreshes while paused!)
    loop {
        if control.stop.load(Ordering::Relaxed) {
            return Some(false);
        }

        let mut st = control.state.lock().unwrap();
        let has_pending_work = !st.pending_reg_edits.is_empty()
            || !st.pending_soft_bps.is_empty()
            || !st.pending_hw_wps.is_empty()
            || !st.pending_remove_ids.is_empty()
            || st.clear_all_bps
            || st.refresh_view_req;

        if has_pending_work {
            st.refresh_view_req = false;
            drop(st);
            sync_pending_controls(ph, ev_tid, control, next_bp_id, soft_bps, hw_wps, on_status);
            let (syn, mt, ovr, p) = {
                let s = control.state.lock().unwrap();
                (
                    s.syntax,
                    s.memory_target.clone(),
                    s.disasm_override_addr,
                    s.paused,
                )
            };
            if let Some(f) = capture_and_arm(
                ph,
                pid,
                ev_tid,
                proc_name,
                launched,
                syn,
                sym_cache,
                prev_stack,
                &mt,
                prev_mem.as_ref(),
                ovr,
                false,
                p,
                None,
            ) {
                *prev_stack = f.stack.clone();
                *prev_mem = f.memory_dump.clone();
                latest_frame = Some(DebugFrame {
                    mode: f.mode.clone(),
                    pid: f.pid,
                    tid: f.tid,
                    process_name: f.process_name.clone(),
                    regs: f.regs.clone(),
                    disasm: f.disasm.clone(),
                    branch_arcs: f.branch_arcs.clone(),
                    stack: f.stack.clone(),
                    current_symbol: f.current_symbol.clone(),
                    memory_dump: f.memory_dump.clone(),
                    inline_derefs: f.inline_derefs.clone(),
                    disasm_override_addr: f.disasm_override_addr,
                    paused: f.paused,
                    status_message: f.status_message.clone(),
                });
                on_frame(f);
            }
            continue;
        }

        if st.step_over_req {
            st.step_over_req = false;
            let mut armed_over = false;
            if let Some(ref lf) = latest_frame {
                if let Some(rip_insn) = lf.disasm.iter().find(|i| i.address == lf.regs.rip) {
                    if rip_insn.plain_text.trim_start().starts_with("call") {
                        let next_addr = rip_insn.address + rip_insn.bytes.len() as u64;
                        if let Ok(orig) = write_process_byte_with_protect(ph, next_addr, 0xCC) {
                            let id = *next_bp_id;
                            *next_bp_id += 1;
                            soft_bps.insert(
                                next_addr,
                                SoftBp {
                                    id,
                                    address: next_addr,
                                    orig_byte: orig,
                                    symbol: None,
                                    one_shot: true,
                                    hit_count: 0,
                                },
                            );
                            st.run_free = true;
                            st.paused = false;
                            armed_over = true;
                        }
                    }
                }
            }
            drop(st);
            let _ = set_trap_flag(ev_tid, !armed_over);
            return Some(true);
        }

        if st.step_out_req {
            st.step_out_req = false;
            let mut armed_out = false;
            if let Some(ref lf) = latest_frame {
                let mut ret_buf = [0u8; 8];
                if read_process_memory(ph, lf.regs.rsp, &mut ret_buf) == 8 {
                    let ret_addr = u64::from_le_bytes(ret_buf);
                    if ret_addr > 0x10000 {
                        if let Ok(orig) = write_process_byte_with_protect(ph, ret_addr, 0xCC) {
                            let id = *next_bp_id;
                            *next_bp_id += 1;
                            soft_bps.insert(
                                ret_addr,
                                SoftBp {
                                    id,
                                    address: ret_addr,
                                    orig_byte: orig,
                                    symbol: None,
                                    one_shot: true,
                                    hit_count: 0,
                                },
                            );
                            st.run_free = true;
                            st.paused = false;
                            armed_out = true;
                        }
                    }
                }
            }
            drop(st);
            let _ = set_trap_flag(ev_tid, !armed_out);
            return Some(true);
        }

        if st.run_free {
            drop(st);
            let _ = set_trap_flag(ev_tid, false);
            return Some(true);
        }

        if st.step_pending > 0 {
            st.step_pending -= 1;
            drop(st);
            let _ = set_trap_flag(ev_tid, true);
            return Some(true);
        }

        if !st.paused {
            let interval = Duration::from_secs_f32((1.0 / st.rate_hz.max(0.5)).min(2.0));
            let start = Instant::now();
            while start.elapsed() < interval {
                if control.stop.load(Ordering::Relaxed) {
                    return Some(false);
                }
                if st.paused
                    || st.run_free
                    || st.step_pending > 0
                    || st.step_over_req
                    || st.step_out_req
                    || !st.pending_reg_edits.is_empty()
                    || !st.pending_soft_bps.is_empty()
                    || !st.pending_hw_wps.is_empty()
                    || st.refresh_view_req
                {
                    break;
                }
                let rem = interval.saturating_sub(start.elapsed());
                let (guard, _) = control.cond.wait_timeout(st, rem).unwrap();
                st = guard;
            }
            if !st.paused && !st.run_free && !st.step_over_req && !st.step_out_req {
                drop(st);
                let _ = set_trap_flag(ev_tid, true);
                return Some(true);
            }
        } else {
            let (guard, _) = control
                .cond
                .wait_timeout(st, Duration::from_millis(80))
                .unwrap();
            drop(guard);
        }
    }
}

fn sync_pending_controls<E>(
    ph: HANDLE,
    tid: u32,
    control: &Arc<StepControl>,
    next_bp_id: &mut u32,
    soft_bps: &mut HashMap<u64, SoftBp>,
    hw_wps: &mut [Option<HwWatchpoint>; 4],
    on_status: &mut E,
) where
    E: FnMut(Option<String>, Option<String>),
{
    let (reg_edits, add_soft, add_hw, rem_ids, clear_all) = {
        let mut st = control.state.lock().unwrap();
        (
            std::mem::take(&mut st.pending_reg_edits),
            std::mem::take(&mut st.pending_soft_bps),
            std::mem::take(&mut st.pending_hw_wps),
            std::mem::take(&mut st.pending_remove_ids),
            std::mem::replace(&mut st.clear_all_bps, false),
        )
    };

    if clear_all {
        for (addr, bp) in soft_bps.drain() {
            let _ = write_process_byte_with_protect(ph, addr, bp.orig_byte);
        }
        *hw_wps = [None, None, None, None];
        let _ = apply_hw_watchpoints(tid, hw_wps);
    }

    for id in rem_ids {
        if let Some(addr) = soft_bps.iter().find(|(_, b)| b.id == id).map(|(&a, _)| a) {
            if let Some(bp) = soft_bps.remove(&addr) {
                let _ = write_process_byte_with_protect(ph, addr, bp.orig_byte);
            }
        }
        for slot in hw_wps.iter_mut() {
            if slot.as_ref().map(|w| w.id == id).unwrap_or(false) {
                *slot = None;
            }
        }
        let _ = apply_hw_watchpoints(tid, hw_wps);
    }

    for (addr, sym) in add_soft {
        if !soft_bps.contains_key(&addr) {
            match write_process_byte_with_protect(ph, addr, 0xCC) {
                Ok(orig) => {
                    let id = *next_bp_id;
                    *next_bp_id += 1;
                    soft_bps.insert(
                        addr,
                        SoftBp {
                            id,
                            address: addr,
                            orig_byte: orig,
                            symbol: sym,
                            one_shot: false,
                            hit_count: 0,
                        },
                    );
                }
                Err(e) => on_status(None, Some(e)),
            }
        }
    }

    for (addr, mode, size) in add_hw {
        if let Some(slot) = hw_wps.iter_mut().find(|s| s.is_none()) {
            let id = *next_bp_id;
            *next_bp_id += 1;
            *slot = Some(HwWatchpoint {
                id,
                address: addr,
                mode,
                size,
                hit_count: 0,
            });
            let _ = apply_hw_watchpoints(tid, hw_wps);
        } else {
            on_status(
                None,
                Some(
                    "All 4 CPU hardware debug registers (DR0..DR3) are already in use.".to_string(),
                ),
            );
        }
    }

    for (name, val) in reg_edits {
        if let Err(e) = set_thread_register(tid, &name, val) {
            on_status(None, Some(e));
        }
    }

    sync_published_bps(control, soft_bps, hw_wps);
}

fn sync_published_bps(
    control: &Arc<StepControl>,
    soft_bps: &HashMap<u64, SoftBp>,
    hw_wps: &[Option<HwWatchpoint>; 4],
) {
    let mut list = Vec::new();
    for bp in soft_bps.values() {
        if bp.one_shot {
            continue;
        }
        list.push(BreakpointInfo {
            id: bp.id,
            address: bp.address,
            symbol: bp.symbol.clone(),
            kind: BreakpointKind::SoftwareExec,
            enabled: true,
            hit_count: bp.hit_count,
        });
    }
    for wp in hw_wps.iter().flatten() {
        list.push(BreakpointInfo {
            id: wp.id,
            address: wp.address,
            symbol: None,
            kind: BreakpointKind::HardwareWatch {
                mode: wp.mode,
                size: wp.size,
            },
            enabled: true,
            hit_count: wp.hit_count,
        });
    }
    list.sort_by_key(|b| b.id);
    control.state.lock().unwrap().published_bps = list;
}

fn set_trap_flag(tid: u32, enable: bool) -> bool {
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
        if th.is_null() {
            return false;
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return false;
        }
        if enable {
            ctx.0.EFlags |= TRAP_FLAG;
        } else {
            ctx.0.EFlags &= !TRAP_FLAG;
        }
        SetThreadContext(th, &ctx.0) != 0
    }
}

fn set_thread_rip(tid: u32, rip: u64) -> bool {
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
        if th.is_null() {
            return false;
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return false;
        }
        ctx.0.Rip = rip;
        SetThreadContext(th, &ctx.0) != 0
    }
}

fn set_thread_register(tid: u32, name: &str, value: u64) -> Result<(), String> {
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
        if th.is_null() {
            return Err(format!("OpenThread({tid}) failed"));
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags = CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return Err("GetThreadContext failed".to_string());
        }
        match name.trim().to_ascii_uppercase().as_str() {
            "RAX" => ctx.0.Rax = value,
            "RBX" => ctx.0.Rbx = value,
            "RCX" => ctx.0.Rcx = value,
            "RDX" => ctx.0.Rdx = value,
            "RSI" => ctx.0.Rsi = value,
            "RDI" => ctx.0.Rdi = value,
            "RBP" => ctx.0.Rbp = value,
            "RSP" => ctx.0.Rsp = value,
            "R8" => ctx.0.R8 = value,
            "R9" => ctx.0.R9 = value,
            "R10" => ctx.0.R10 = value,
            "R11" => ctx.0.R11 = value,
            "R12" => ctx.0.R12 = value,
            "R13" => ctx.0.R13 = value,
            "R14" => ctx.0.R14 = value,
            "R15" => ctx.0.R15 = value,
            "RIP" => ctx.0.Rip = value,
            "EFLAGS" | "RFLAGS" => ctx.0.EFlags = value as u32,
            other => return Err(format!("Unknown register '{other}'")),
        }
        if SetThreadContext(th, &ctx.0) == 0 {
            return Err("SetThreadContext failed".to_string());
        }
        Ok(())
    }
}

fn apply_hw_watchpoints(tid: u32, wps: &[Option<HwWatchpoint>; 4]) -> bool {
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
        if th.is_null() {
            return false;
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return false;
        }
        ctx.0.Dr0 = wps[0].as_ref().map(|w| w.address).unwrap_or(0);
        ctx.0.Dr1 = wps[1].as_ref().map(|w| w.address).unwrap_or(0);
        ctx.0.Dr2 = wps[2].as_ref().map(|w| w.address).unwrap_or(0);
        ctx.0.Dr3 = wps[3].as_ref().map(|w| w.address).unwrap_or(0);
        ctx.0.Dr7 = encode_dr7(wps);
        SetThreadContext(th, &ctx.0) != 0
    }
}

fn check_and_clear_hw_hits(tid: u32, wps: &mut [Option<HwWatchpoint>; 4]) -> Option<String> {
    unsafe {
        let th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, 0, tid);
        if th.is_null() {
            return None;
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags = CONTEXT_DEBUG_REGISTERS_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return None;
        }
        let status = ctx.0.Dr6 & 0xF;
        if status == 0 {
            return None;
        }
        let mut hit_msg = None;
        for (slot, wp_opt) in wps.iter_mut().enumerate() {
            if (status & (1 << slot)) != 0 {
                if let Some(wp) = wp_opt.as_mut() {
                    wp.hit_count += 1;
                    hit_msg = Some(format!(
                        "Hardware watchpoint #{} ({} {}B) triggered at 0x{:016X}",
                        wp.id,
                        wp.mode.label(),
                        wp.size,
                        wp.address
                    ));
                }
            }
        }
        ctx.0.Dr6 &= !0xF;
        SetThreadContext(th, &ctx.0);
        hit_msg
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_and_arm(
    proc_handle: HANDLE,
    pid: u32,
    tid: u32,
    process_name: &str,
    launched: bool,
    syntax: SyntaxMode,
    sym_cache: &mut SymbolCache,
    prev_stack: &mut Vec<StackSlot>,
    mem_target: &MemoryTarget,
    prev_mem: Option<&MemoryDump>,
    override_addr: Option<u64>,
    arm_tf: bool,
    paused: bool,
    status_message: Option<String>,
) -> Option<DebugFrame> {
    unsafe {
        let th = OpenThread(
            THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION,
            0,
            tid,
        );
        if th.is_null() {
            return None;
        }
        let _guard = SafeHandle(th);
        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags =
            CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_FLOATING_POINT_AMD64;
        if GetThreadContext(th, &mut ctx.0) == 0 {
            return None;
        }

        if arm_tf {
            ctx.0.EFlags |= TRAP_FLAG;
            SetThreadContext(th, &ctx.0);
        }

        let (regs, disasm, branch_arcs, stack, current_symbol, memory_dump, inline_derefs) =
            capture_from_context(
                proc_handle,
                pid,
                &ctx.0,
                syntax,
                sym_cache,
                prev_stack,
                mem_target,
                prev_mem,
                override_addr,
            );

        Some(DebugFrame {
            mode: CaptureMode::SingleStep {
                pid,
                process_name: process_name.to_string(),
                launched,
            },
            pid,
            tid,
            process_name: process_name.to_string(),
            regs,
            disasm,
            branch_arcs,
            stack,
            current_symbol,
            memory_dump,
            inline_derefs,
            disasm_override_addr: override_addr,
            paused,
            status_message,
        })
    }
}

fn quote_cmdline(s: &str) -> String {
    if s.contains(' ') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_dr7_bits_accurately() {
        let wps = [
            Some(HwWatchpoint {
                id: 1,
                address: 0x1000,
                mode: WatchMode::Write,
                size: 4,
                hit_count: 0,
            }),
            Some(HwWatchpoint {
                id: 2,
                address: 0x2000,
                mode: WatchMode::ReadWrite,
                size: 8,
                hit_count: 0,
            }),
            None,
            Some(HwWatchpoint {
                id: 3,
                address: 0x3000,
                mode: WatchMode::Execute,
                size: 1,
                hit_count: 0,
            }),
        ];
        let dr7 = encode_dr7(&wps);
        // Slot 0 local enable (bit 0), Write (01 at bits 16..17), 4B (11 at bits 18..19)
        assert_ne!(dr7 & (1 << 0), 0);
        assert_eq!((dr7 >> 16) & 0b1111, 0b1101);
        // Slot 1 local enable (bit 2), ReadWrite (11 at bits 20..21), 8B (10 at bits 22..23)
        assert_ne!(dr7 & (1 << 2), 0);
        assert_eq!((dr7 >> 20) & 0b1111, 0b1011);
        // Slot 2 disabled
        assert_eq!(dr7 & (1 << 4), 0);
        // Slot 3 local enable (bit 6), Exec (00 at bits 28..29), 1B (00 at bits 30..31)
        assert_ne!(dr7 & (1 << 6), 0);
        assert_eq!((dr7 >> 28) & 0b1111, 0b0000);
    }
}

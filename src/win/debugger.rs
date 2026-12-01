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
    CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64, CREATE_PROCESS_DEBUG_EVENT,
    CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT, EXIT_PROCESS_DEBUG_EVENT,
    EXIT_THREAD_DEBUG_EVENT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenProcess, OpenThread, CREATE_NEW_CONSOLE, CREATE_NO_WINDOW,
    DEBUG_ONLY_THIS_PROCESS, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    STARTUPINFOW, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT,
};

use crate::model::{CaptureMode, Registers, StackSlot, SyntaxMode};
use crate::win::memory::SymbolCache;
use crate::win::sampler::{capture_from_context, AlignedContext};
use crate::win::{to_wide, SafeHandle};

const TRAP_FLAG: u32 = 0x100;

pub struct StepControl {
    pub stop: AtomicBool,
    pub state: Mutex<StepControlState>,
    pub cond: Condvar,
}

pub struct StepControlState {
    pub paused: bool,
    pub step_pending: u32,
    pub rate_hz: f32,
    pub syntax: SyntaxMode,
}

impl StepControl {
    pub fn new(paused: bool, rate_hz: f32, syntax: SyntaxMode) -> Arc<Self> {
        Arc::new(Self {
            stop: AtomicBool::new(false),
            state: Mutex::new(StepControlState {
                paused,
                step_pending: 0,
                rate_hz,
                syntax,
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
            let h = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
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
    let mut saw_initial_bp = false;
    let mut main_tid: u32 = 0;

    on_status(
        Some(format!("Debugger attached to {proc_name} (PID {pid})")),
        None,
    );

    let mut ev: DEBUG_EVENT = unsafe { std::mem::zeroed() };

    loop {
        if control.stop.load(Ordering::Relaxed) {
            break;
        }

        let got = unsafe { WaitForDebugEvent(&mut ev, 50) };
        if got == 0 {
            continue;
        }

        let ev_pid = ev.dwProcessId;
        let ev_tid = ev.dwThreadId;
        let continue_status;

        match ev.dwDebugEventCode {
            CREATE_PROCESS_DEBUG_EVENT => {
                main_tid = ev_tid;
                let info = unsafe { ev.u.CreateProcessInfo };
                if !info.hFile.is_null() {
                    unsafe {
                        CloseHandle(info.hFile);
                    }
                }
                continue_status = DBG_CONTINUE;
            }
            CREATE_THREAD_DEBUG_EVENT => {
                continue_status = DBG_CONTINUE;
            }
            EXIT_THREAD_DEBUG_EVENT => {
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
                        if main_tid == 0 {
                            main_tid = ev_tid;
                        }
                        if let Some(ph) = proc_handle_opt {
                            let syntax = control.state.lock().unwrap().syntax;
                            if let Some(frame) = capture_and_arm(
                                ph,
                                pid,
                                ev_tid,
                                &proc_name,
                                launched,
                                syntax,
                                &mut sym_cache,
                                &mut prev_stack,
                                true,
                                Some("Initial breakpoint -> single-step armed".to_string()),
                            ) {
                                prev_stack = frame.stack.clone();
                                on_frame(frame);
                            }
                        }
                    }
                } else if code == EXCEPTION_SINGLE_STEP {
                    continue_status = DBG_CONTINUE;
                    let syntax = control.state.lock().unwrap().syntax;

                    if let Some(ph) = proc_handle_opt {
                        if let Some(frame) = capture_and_arm(
                            ph,
                            pid,
                            ev_tid,
                            &proc_name,
                            launched,
                            syntax,
                            &mut sym_cache,
                            &mut prev_stack,
                            false,
                            None,
                        ) {
                            prev_stack = frame.stack.clone();
                            on_frame(frame);
                        }
                    }

                    // Wait according to pause/step/rate controls before continuing the thread.
                    if !wait_for_next_step(&control) {
                        // Shutting down while paused at single-step: leave TF cleared and continue.
                        unsafe {
                            ContinueDebugEvent(ev_pid, ev_tid, DBG_CONTINUE);
                        }
                        break;
                    }

                    // Re-arm Trap Flag for the next single-step unless stopping.
                    if !control.stop.load(Ordering::Relaxed) {
                        let _ = set_trap_flag(ev_tid, true);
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

    if !launched {
        unsafe {
            DebugActiveProcessStop(pid);
        }
    }
}

fn wait_for_next_step(control: &StepControl) -> bool {
    let mut st = control.state.lock().unwrap();
    loop {
        if control.stop.load(Ordering::Relaxed) {
            return false;
        }
        if st.step_pending > 0 {
            st.step_pending -= 1;
            return true;
        }
        if !st.paused {
            let interval = Duration::from_secs_f32((1.0 / st.rate_hz.max(0.5)).min(2.0));
            let start = Instant::now();
            while start.elapsed() < interval {
                if control.stop.load(Ordering::Relaxed) {
                    return false;
                }
                if st.paused || st.step_pending > 0 {
                    break;
                }
                let rem = interval.saturating_sub(start.elapsed());
                let (guard, _) = control.cond.wait_timeout(st, rem).unwrap();
                st = guard;
            }
            if !st.paused {
                return true;
            }
        } else {
            st = control.cond.wait(st).unwrap();
        }
    }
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
    arm_tf: bool,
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

        let (regs, disasm, branch_arcs, stack, current_symbol) =
            capture_from_context(proc_handle, pid, &ctx.0, syntax, sym_cache, prev_stack);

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

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::GetCurrentProcessId;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, PeekMessageW, PostThreadMessageW, MSG,
    PM_REMOVE, WM_HOTKEY, WM_QUIT,
};

use crate::win::{wide_to_string, SafeHandle};

const HOTKEY_ID: i32 = 0x4156;
const VK_A: u32 = 0x41;

pub struct HotkeyTrigger {
    pub triggered: AtomicBool,
    pub target_pid: AtomicU32,
    pub target_name: Mutex<String>,
}

impl HotkeyTrigger {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            triggered: AtomicBool::new(false),
            target_pid: AtomicU32::new(0),
            target_name: Mutex::new(String::new()),
        })
    }
}

pub struct GlobalHotkeyHandle {
    thread_id: u32,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl GlobalHotkeyHandle {
    pub fn start(trigger: Arc<HotkeyTrigger>) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let (tid_tx, tid_rx) = std::sync::mpsc::channel::<Result<u32, String>>();

        let worker = std::thread::Builder::new()
            .name("assemview-hotkey".to_string())
            .spawn(move || unsafe {
                let tid = windows_sys::Win32::System::Threading::GetCurrentThreadId();
                if RegisterHotKey(
                    std::ptr::null_mut(),
                    HOTKEY_ID,
                    MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                    VK_A,
                ) == 0
                {
                    let err = windows_sys::Win32::Foundation::GetLastError();
                    let _ = tid_tx.send(Err(format!(
                        "RegisterHotKey(Ctrl+Alt+A) failed (Win32 error {err})"
                    )));
                    return;
                }
                let _ = tid_tx.send(Ok(tid));

                let mut msg: MSG = std::mem::zeroed();
                let self_pid = GetCurrentProcessId();
                while !stop_t.load(Ordering::Relaxed) {
                    while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                        if msg.message == WM_QUIT {
                            stop_t.store(true, Ordering::Relaxed);
                            break;
                        }
                        if msg.message == WM_HOTKEY && msg.wParam as i32 == HOTKEY_ID {
                            let fg: HWND = GetForegroundWindow();
                            let mut fg_pid: u32 = 0;
                            if !fg.is_null() {
                                GetWindowThreadProcessId(fg, &mut fg_pid);
                            }
                            if fg_pid != 0 && fg_pid != self_pid {
                                let name = lookup_process_name(fg_pid)
                                    .unwrap_or_else(|| format!("PID {fg_pid}"));
                                trigger.target_pid.store(fg_pid, Ordering::Relaxed);
                                *trigger.target_name.lock().unwrap() = name;
                            } else {
                                trigger.target_pid.store(0, Ordering::Relaxed);
                            }
                            trigger.triggered.store(true, Ordering::Release);
                        }
                    }
                    std::thread::sleep(std::time::Duration::from_millis(35));
                }

                UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
            })
            .map_err(|e| format!("Failed to spawn hotkey thread: {e}"))?;

        let thread_id = tid_rx
            .recv()
            .map_err(|_| "Hotkey thread failed to report status".to_string())??;

        Ok(Self {
            thread_id,
            stop,
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        unsafe {
            PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0);
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for GlobalHotkeyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn lookup_process_name(target_pid: u32) -> Option<String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return None;
        }
        let _g = SafeHandle(snap);
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                if pe.th32ProcessID == target_pid {
                    return Some(wide_to_string(&pe.szExeFile));
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
    }
    None
}

pub mod debugger;
pub mod etw;
pub mod hotkey;
pub mod memory;
pub mod process;
pub mod sampler;
pub mod snapshot;

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW, TokenElevation,
    LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Console::{FreeConsole, GetConsoleProcessList};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken,
};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, GetSaveFileNameW, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR,
    OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

pub struct SafeHandle(pub HANDLE);

impl Drop for SafeHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

pub fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// If Windows spawned a dedicated console just for this process (e.g. Explorer double-click on the CLI exe),
/// free it before opening the GUI window so no blank black terminal sits over the UI.
pub fn detach_if_standalone_console() {
    unsafe {
        let mut pids = [0u32; 4];
        let count = GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32);
        if count == 1 {
            FreeConsole();
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let _guard = SafeHandle(token);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn enable_debug_privilege() -> bool {
    unsafe {
        let mut token: HANDLE = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return false;
        }
        let _guard = SafeHandle(token);

        let name = to_wide("SeDebugPrivilege");
        let mut luid = LUID {
            LowPart: 0,
            HighPart: 0,
        };
        if LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) == 0 {
            return false;
        }

        let mut tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };

        AdjustTokenPrivileges(token, 0, &mut tp, 0, null_mut(), null_mut()) != 0
    }
}

pub fn relaunch_as_admin(extra_args: &[&str]) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let mut args = Vec::new();
    for arg in std::env::args().skip(1) {
        args.push(quote_arg(&arg));
    }
    for &extra in extra_args {
        if !args.iter().any(|a| a == extra) {
            args.push(quote_arg(extra));
        }
    }
    let params = args.join(" ");

    let verb_w = to_wide("runas");
    let file_w = to_wide(&exe_str);
    let params_w = to_wide(&params);

    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            verb_w.as_ptr(),
            file_w.as_ptr(),
            if params.is_empty() {
                null()
            } else {
                params_w.as_ptr()
            },
            null(),
            SW_SHOWNORMAL,
        )
    };

    if (res as isize) <= 32 {
        Err(format!(
            "UAC elevation canceled or failed (code {})",
            res as isize
        ))
    } else {
        Ok(())
    }
}

fn quote_arg(s: &str) -> String {
    if s.contains(' ') || s.contains('\t') {
        format!("\"{}\"", s.replace('"', "\\\""))
    } else {
        s.to_string()
    }
}

pub fn is_critical_system_name(lower_name: &str) -> Option<&'static str> {
    match lower_name {
        "system" | "registry" | "memory compression" | "secure system" | "[system process]" => {
            Some("Kernel pseudo-process")
        }
        "csrss.exe" | "dwm.exe" | "winlogon.exe" | "wininit.exe" | "smss.exe" | "services.exe"
        | "lsass.exe" => Some("Critical Windows session process"),
        _ => None,
    }
}

/// Build the set of PIDs that must never be suspended/debugged (self, parent console/terminal chain, critical OS processes).
pub fn build_excluded_pids() -> HashSet<u32> {
    let mut excluded = HashSet::new();
    let self_pid = unsafe { GetCurrentProcessId() };
    excluded.insert(self_pid);

    let mut parent_map: HashMap<u32, (u32, String)> = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let _guard = SafeHandle(snap);
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let name = wide_to_string(&pe.szExeFile).to_ascii_lowercase();
                    if is_critical_system_name(&name).is_some() {
                        excluded.insert(pe.th32ProcessID);
                    }
                    parent_map.insert(pe.th32ProcessID, (pe.th32ParentProcessID, name));
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
        }
    }

    // Walk ancestor chain from self up to explorer.exe so we don't freeze our own terminal/debugger host.
    let mut cur = self_pid;
    for _ in 0..16 {
        let Some(&(ppid, _)) = parent_map.get(&cur) else {
            break;
        };
        if ppid == 0 || ppid == cur {
            break;
        }
        if let Some((_, pname)) = parent_map.get(&ppid) {
            if pname == "explorer.exe" {
                break;
            }
        }
        excluded.insert(ppid);
        cur = ppid;
    }

    excluded
}

pub fn open_recording_dialog(initial_dir: Option<&Path>) -> Option<PathBuf> {
    let filter: Vec<u16> = "AssemView Trace (*.asv)\0*.asv\0All Files (*.*)\0*.*\0\0"
        .encode_utf16()
        .collect();
    let title = to_wide("Open AssemView Trace Recording");
    let init_dir_w = initial_dir.map(|p| to_wide(&p.to_string_lossy()));
    let mut file_buf = vec![0u16; 1024];

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrTitle = title.as_ptr();
    if let Some(ref d) = init_dir_w {
        ofn.lpstrInitialDir = d.as_ptr();
    }
    ofn.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let s = wide_to_string(&file_buf);
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    None
}

pub fn save_recording_dialog(
    initial_dir: Option<&Path>,
    default_name: &str,
    text_export: bool,
) -> Option<PathBuf> {
    let filter: Vec<u16> = if text_export {
        "Text / Assembly Report (*.txt)\0*.txt\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect()
    } else {
        "AssemView Trace (*.asv)\0*.asv\0All Files (*.*)\0*.*\0\0"
            .encode_utf16()
            .collect()
    };
    let def_ext = to_wide(if text_export { "txt" } else { "asv" });
    let title = to_wide(if text_export {
        "Export Trace as Text"
    } else {
        "Record CPU Trace To File"
    });
    let init_dir_w = initial_dir.map(|p| to_wide(&p.to_string_lossy()));

    let mut file_buf = vec![0u16; 1024];
    let def_w = to_wide(default_name);
    let ncopy = def_w.len().min(file_buf.len());
    file_buf[..ncopy].copy_from_slice(&def_w[..ncopy]);

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.lpstrFilter = filter.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrDefExt = def_ext.as_ptr();
    ofn.lpstrTitle = title.as_ptr();
    if let Some(ref d) = init_dir_w {
        ofn.lpstrInitialDir = d.as_ptr();
    }
    ofn.Flags = OFN_EXPLORER | OFN_PATHMUSTEXIST | OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok != 0 {
        let s = wide_to_string(&file_buf);
        if !s.is_empty() {
            return Some(PathBuf::from(s));
        }
    }
    None
}

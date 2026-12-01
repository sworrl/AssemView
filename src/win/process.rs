use std::collections::{HashMap, HashSet};
use std::time::Instant;

use windows_sys::Win32::Foundation::{FILETIME, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, Thread32First, Thread32Next,
    PROCESSENTRY32W, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, GetThreadTimes, IsWow64Process, OpenProcess, OpenThread,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    THREAD_QUERY_INFORMATION,
};

use crate::model::ProcessInfo;
use crate::win::{build_excluded_pids, is_critical_system_name, wide_to_string, SafeHandle};

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

pub struct ProcessTracker {
    prev_cpu_ticks: HashMap<u32, u64>,
    last_sample: Option<Instant>,
    logical_cores: f64,
    excluded: HashSet<u32>,
}

impl ProcessTracker {
    pub fn new(logical_cores: usize) -> Self {
        Self {
            prev_cpu_ticks: HashMap::new(),
            last_sample: None,
            logical_cores: (logical_cores.max(1)) as f64,
            excluded: build_excluded_pids(),
        }
    }

    pub fn is_excluded(&self, pid: u32, name: &str) -> Option<&'static str> {
        let lower = name.to_ascii_lowercase();
        if let Some(reason) = is_critical_system_name(&lower) {
            return Some(reason);
        }
        if self.excluded.contains(&pid) {
            return Some("Self or host terminal process");
        }
        None
    }

    pub fn enumerate_processes(&mut self) -> Vec<ProcessInfo> {
        let now = Instant::now();
        let elapsed_ticks = self
            .last_sample
            .map(|prev| now.duration_since(prev).as_secs_f64() * 10_000_000.0)
            .unwrap_or(0.0);
        self.last_sample = Some(now);

        let mut next_ticks = HashMap::new();
        let mut list = Vec::new();

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return list;
            }
            let _guard = SafeHandle(snap);

            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let pid = pe.th32ProcessID;
                    if pid != 0 {
                        let name = wide_to_string(&pe.szExeFile);
                        let excluded_reason = self.is_excluded(pid, &name);

                        let full_handle =
                            OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
                        let accessible = !full_handle.is_null();

                        let (cpu_ticks, working_set_kb, arch) = if accessible {
                            let _hg = SafeHandle(full_handle);
                            (
                                read_process_cpu_ticks(full_handle),
                                read_process_working_set_kb(full_handle),
                                read_process_arch(full_handle),
                            )
                        } else {
                            let q_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                            if !q_handle.is_null() {
                                let _hg = SafeHandle(q_handle);
                                (
                                    read_process_cpu_ticks(q_handle),
                                    read_process_working_set_kb(q_handle),
                                    read_process_arch(q_handle),
                                )
                            } else {
                                (None, 0, "--")
                            }
                        };

                        let mut cpu_percent = 0.0f32;
                        if let Some(cur) = cpu_ticks {
                            if elapsed_ticks > 1000.0 {
                                if let Some(&prev) = self.prev_cpu_ticks.get(&pid) {
                                    if cur >= prev {
                                        let delta = (cur - prev) as f64;
                                        cpu_percent = ((delta / elapsed_ticks) / self.logical_cores
                                            * 100.0)
                                            as f32;
                                    }
                                }
                            }
                            next_ticks.insert(pid, cur);
                        }

                        list.push(ProcessInfo {
                            pid,
                            parent_pid: pe.th32ParentProcessID,
                            name,
                            threads: pe.cntThreads,
                            cpu_percent: cpu_percent.clamp(0.0, 100.0),
                            working_set_kb,
                            arch,
                            accessible,
                            excluded_reason,
                        });
                    }

                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
        }

        self.prev_cpu_ticks = next_ticks;
        list.sort_by(|a, b| {
            b.cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
        });
        list
    }

    pub fn find_best_target(&mut self) -> Option<ProcessInfo> {
        let list = self.enumerate_processes();
        list.iter()
            .filter(|p| p.accessible && p.excluded_reason.is_none() && p.threads > 0)
            .max_by(|a, b| {
                a.cpu_percent
                    .partial_cmp(&b.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .cloned()
    }
}

unsafe fn read_process_cpu_ticks(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<u64> {
    let mut c: FILETIME = std::mem::zeroed();
    let mut e: FILETIME = std::mem::zeroed();
    let mut k: FILETIME = std::mem::zeroed();
    let mut u: FILETIME = std::mem::zeroed();
    if GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u) != 0 {
        Some(filetime_to_u64(k).saturating_add(filetime_to_u64(u)))
    } else {
        None
    }
}

unsafe fn read_process_working_set_kb(handle: windows_sys::Win32::Foundation::HANDLE) -> u64 {
    let mut pmc: PROCESS_MEMORY_COUNTERS = std::mem::zeroed();
    pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    if K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb) != 0 {
        (pmc.WorkingSetSize as u64) / 1024
    } else {
        0
    }
}

unsafe fn read_process_arch(handle: windows_sys::Win32::Foundation::HANDLE) -> &'static str {
    let mut wow64: i32 = 0;
    if IsWow64Process(handle, &mut wow64) != 0 {
        if wow64 != 0 {
            "x86"
        } else {
            "x64"
        }
    } else {
        "--"
    }
}

pub fn list_process_threads(pid: u32) -> Vec<u32> {
    let mut tids = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return tids;
        }
        let _guard = SafeHandle(snap);
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if Thread32First(snap, &mut te) != 0 {
            loop {
                if te.th32OwnerProcessID == pid {
                    tids.push(te.th32ThreadID);
                }
                if Thread32Next(snap, &mut te) == 0 {
                    break;
                }
            }
        }
    }
    tids
}

pub fn pick_busiest_thread(pid: u32, prev_thread_ticks: &mut HashMap<u32, u64>) -> Option<u32> {
    let tids = list_process_threads(pid);
    if tids.is_empty() {
        return None;
    }

    let mut best_tid = tids[0];
    let mut best_delta: u64 = 0;
    let mut found_delta = false;

    for &tid in &tids {
        unsafe {
            let th = OpenThread(THREAD_QUERY_INFORMATION, 0, tid);
            if th.is_null() {
                continue;
            }
            let _guard = SafeHandle(th);
            let mut c: FILETIME = std::mem::zeroed();
            let mut e: FILETIME = std::mem::zeroed();
            let mut k: FILETIME = std::mem::zeroed();
            let mut u: FILETIME = std::mem::zeroed();
            if GetThreadTimes(th, &mut c, &mut e, &mut k, &mut u) != 0 {
                let total = filetime_to_u64(k).saturating_add(filetime_to_u64(u));
                if let Some(&prev) = prev_thread_ticks.get(&tid) {
                    let delta = total.saturating_sub(prev);
                    if !found_delta || delta > best_delta {
                        best_delta = delta;
                        best_tid = tid;
                        found_delta = true;
                    }
                }
                prev_thread_ticks.insert(tid, total);
            }
        }
    }

    Some(best_tid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;

    #[test]
    fn excludes_self_and_enumerates_processes() {
        let mut tracker = ProcessTracker::new(8);
        let self_pid = unsafe { GetCurrentProcessId() };
        assert!(tracker.excluded.contains(&self_pid));

        let list = tracker.enumerate_processes();
        assert!(!list.is_empty());
        let self_entry = list.iter().find(|p| p.pid == self_pid).unwrap();
        assert!(self_entry.excluded_reason.is_some());
    }
}

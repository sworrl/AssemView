use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_RECORD, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_FLAG_PROFILE, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, EVENT_TRACE_SYSTEM_LOGGER_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};

use crate::win::to_wide;

const SESSION_NAME: &str = "AssemViewCpuSampler";
const INVALID_TRACE_HANDLE: u64 = u64::MAX;

// PerfInfo provider GUID: {ce1dbfb4-137e-4da6-87b0-3f59aa102cbc}
const PERFINFO_GUID: GUID = GUID {
    data1: 0xCE1DBFB4,
    data2: 0x137E,
    data3: 0x4DA6,
    data4: [0x87, 0xB0, 0x3F, 0x59, 0xAA, 0x10, 0x2C, 0xBC],
};

#[derive(Debug, Clone)]
pub struct EtwSampleEvent {
    pub core: u16,
    pub pid: u32,
    pub tid: u32,
    pub rip: u64,
}

#[repr(C)]
struct TracePropsWithName {
    props: EVENT_TRACE_PROPERTIES,
    logger_name: [u16; 128],
}

impl TracePropsWithName {
    fn new(name_w: &[u16]) -> Self {
        let mut s: Self = unsafe { std::mem::zeroed() };
        let total_size = std::mem::size_of::<Self>() as u32;
        s.props.Wnode.BufferSize = total_size;
        s.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        s.props.Wnode.ClientContext = 1; // QPC
        s.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        s.props.EnableFlags = EVENT_TRACE_FLAG_PROFILE;
        s.props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        s.props.BufferSize = 64;
        s.props.MinimumBuffers = 8;
        s.props.MaximumBuffers = 64;
        let copy_len = name_w.len().min(s.logger_name.len());
        s.logger_name[..copy_len].copy_from_slice(&name_w[..copy_len]);
        s
    }
}

pub struct EtwShared {
    pub stop: AtomicBool,
    pub total_events: AtomicU64,
    pub core_hits: Vec<AtomicU64>,
    pub recent: Mutex<VecDeque<EtwSampleEvent>>,
}

impl EtwShared {
    pub fn new(logical_cores: usize) -> Arc<Self> {
        let mut core_hits = Vec::with_capacity(logical_cores.max(1));
        for _ in 0..logical_cores.max(1) {
            core_hits.push(AtomicU64::new(0));
        }
        Arc::new(Self {
            stop: AtomicBool::new(false),
            total_events: AtomicU64::new(0),
            core_hits,
            recent: Mutex::new(VecDeque::with_capacity(256)),
        })
    }
}

pub struct EtwSession {
    pub shared: Arc<EtwShared>,
    trace_handle: PROCESSTRACE_HANDLE,
    worker: Option<JoinHandle<()>>,
}

impl EtwSession {
    pub fn start(logical_cores: usize) -> Result<Self, String> {
        let name_w = to_wide(SESSION_NAME);

        // Stop any stale session left from a previous run.
        let mut stop_props = TracePropsWithName::new(&name_w);
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name_w.as_ptr(),
                &mut stop_props.props,
                EVENT_TRACE_CONTROL_STOP,
            );
        }

        let mut start_props = TracePropsWithName::new(&name_w);
        let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
        let status =
            unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), &mut start_props.props) };
        if status != ERROR_SUCCESS {
            if status == ERROR_ACCESS_DENIED {
                return Err(
                    "All-cores hardware sampling requires Administrator privileges (ETW SampledProfile)."
                        .to_string(),
                );
            }
            return Err(format!("StartTraceW failed (Win32 error {status})"));
        }

        let shared = EtwShared::new(logical_cores);
        let ctx_ptr = Arc::into_raw(Arc::clone(&shared)) as *mut std::ffi::c_void;

        let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        let mut name_mut = name_w.clone();
        logfile.LoggerName = name_mut.as_mut_ptr();
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(etw_record_callback);
        logfile.Context = ctx_ptr;

        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == INVALID_TRACE_HANDLE {
            unsafe {
                let _ = Arc::from_raw(ctx_ptr as *const EtwShared);
                let mut sp = TracePropsWithName::new(&name_w);
                ControlTraceW(
                    session_handle,
                    name_w.as_ptr(),
                    &mut sp.props,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err("OpenTraceW failed for real-time ETW stream".to_string());
        }

        let shared_thread = Arc::clone(&shared);
        let th_val = trace_handle.Value;
        let ctx_addr = ctx_ptr as usize;
        let worker = std::thread::Builder::new()
            .name("etw-consumer".to_string())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: th_val }];
                unsafe {
                    ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                    // Balance the Arc::into_raw passed into logfile.Context once ProcessTrace exits.
                    let _ = Arc::from_raw(ctx_addr as *const EtwShared);
                }
                shared_thread.stop.store(true, Ordering::Relaxed);
            })
            .map_err(|e| format!("Failed to spawn ETW consumer thread: {e}"))?;

        Ok(Self {
            shared,
            trace_handle,
            worker: Some(worker),
        })
    }

    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        let name_w = to_wide(SESSION_NAME);
        let mut props = TracePropsWithName::new(&name_w);
        unsafe {
            ControlTraceW(
                CONTROLTRACE_HANDLE { Value: 0 },
                name_w.as_ptr(),
                &mut props.props,
                EVENT_TRACE_CONTROL_STOP,
            );
            if self.trace_handle.Value != INVALID_TRACE_HANDLE {
                CloseTrace(self.trace_handle);
                self.trace_handle.Value = INVALID_TRACE_HANDLE;
            }
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}

unsafe extern "system" fn etw_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    if rec.UserContext.is_null() {
        return;
    }
    let shared = &*(rec.UserContext as *const EtwShared);
    if shared.stop.load(Ordering::Relaxed) {
        return;
    }

    let hdr = &rec.EventHeader;
    // PerfInfo SampledProfile opcode = 46
    if hdr.ProviderId.data1 != PERFINFO_GUID.data1
        || hdr.ProviderId.data2 != PERFINFO_GUID.data2
        || hdr.ProviderId.data3 != PERFINFO_GUID.data3
        || hdr.ProviderId.data4 != PERFINFO_GUID.data4
        || hdr.EventDescriptor.Opcode != 46
    {
        return;
    }

    if rec.UserData.is_null() || rec.UserDataLength < 12 {
        return;
    }

    let data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
    let rip = u64::from_le_bytes(data[0..8].try_into().unwrap());
    let tid = u32::from_le_bytes(data[8..12].try_into().unwrap());
    let pid = hdr.ProcessId;
    let core = rec.BufferContext.Anonymous.ProcessorIndex;

    shared.total_events.fetch_add(1, Ordering::Relaxed);
    if let Some(slot) = shared.core_hits.get(core as usize) {
        slot.fetch_add(1, Ordering::Relaxed);
    }

    if let Ok(mut q) = shared.recent.try_lock() {
        if q.len() >= 256 {
            q.pop_front();
        }
        q.push_back(EtwSampleEvent {
            core,
            pid,
            tid,
            rip,
        });
    }
}

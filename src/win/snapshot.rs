use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM, RECT};
use windows_sys::Win32::Graphics::Gdi::{
    CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPTABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Storage::Xps::PrintWindow;
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetThreadContext, CONTEXT_CONTROL_AMD64, CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThreadId, GetGuiResources, GetProcessHandleCount, OpenProcess, OpenThread,
    QueryFullProcessImageNameW, ResumeThread, SuspendThread, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_READ, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SUSPEND_RESUME,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::IsWindowEnabled;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GetClassNameW, GetWindowRect, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible,
};

use crate::model::{
    FullSnapshot, MemoryTarget, ModuleEntry, OsiLayerSummary, SocketEntry, SyntaxMode,
    ThreadSnapshot, UiWindowNode,
};
use crate::win::memory::{default_snapshots_dir, enumerate_memory_regions, SymbolCache};
use crate::win::process::list_process_threads;
use crate::win::sampler::{capture_from_context, AlignedContext};
use crate::win::{wide_to_string, SafeHandle};

/// Suspends every accessible thread in `pid` (except the caller thread if snapshotting self)
/// and automatically resumes them on Drop.
pub struct ProcessFreezeGuard {
    handles: Vec<SafeHandle>,
}

impl ProcessFreezeGuard {
    pub fn freeze(pid: u32) -> Self {
        let self_pid = std::process::id();
        let self_tid = unsafe { GetCurrentThreadId() };
        let tids = list_process_threads(pid);
        let mut handles = Vec::new();
        for tid in tids {
            if pid == self_pid && tid == self_tid {
                continue;
            }
            let th =
                unsafe { OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, 0, tid) };
            if !th.is_null() {
                let prev_count = unsafe { SuspendThread(th) };
                if prev_count != u32::MAX {
                    handles.push(SafeHandle(th));
                } else {
                    drop(SafeHandle(th));
                }
            }
        }
        Self { handles }
    }

    pub fn thread_count(&self) -> usize {
        self.handles.len()
    }
}

impl Drop for ProcessFreezeGuard {
    fn drop(&mut self) {
        for h in &self.handles {
            unsafe {
                ResumeThread(h.0);
            }
        }
    }
}

/// Capture an atomic full-stack snapshot of a process from Layer 1 assembly/registers up to Layer 7 UI windows.
pub fn capture_full_snapshot(
    pid: u32,
    process_name: &str,
    syntax: SyntaxMode,
    freeze: bool,
) -> Result<FullSnapshot, String> {
    if pid == 0 {
        return Err("No target process selected for snapshot".to_string());
    }

    let ph = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if ph.is_null() {
        return Err(format!(
            "Cannot open PID {pid} for full snapshot (run as Admin or target an unlocked process)"
        ));
    }
    let _ph_guard = SafeHandle(ph);

    let _freeze_guard = if freeze {
        Some(ProcessFreezeGuard::freeze(pid))
    } else {
        None
    };

    let image_path = query_image_path(ph);
    let mut handle_count: u32 = 0;
    unsafe {
        let _ = GetProcessHandleCount(ph, &mut handle_count);
    }
    let gdi_objects = unsafe { GetGuiResources(ph, 0) };
    let user_objects = unsafe { GetGuiResources(ph, 1) };

    let mut sym_cache = SymbolCache::new();
    let modules = sym_cache.list_modules(ph, pid);
    let memory_regions = enumerate_memory_regions(ph, &mut sym_cache, pid);
    let total_committed_kb: u64 = memory_regions
        .iter()
        .filter(|r| r.state == "COMMIT")
        .map(|r| r.size / 1024)
        .sum();

    let threads = capture_all_threads(ph, pid, syntax, &mut sym_cache);
    let sockets = enumerate_process_sockets(pid);
    let windows = enumerate_process_windows(pid);

    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let safe_proc: String = process_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let base_dir = default_snapshots_dir();
    let _ = std::fs::create_dir_all(&base_dir);

    let ui_screenshot_path =
        capture_largest_window_png(&windows, &base_dir, &safe_proc, pid, ts_ms);

    let osi_layers = build_osi_layers(
        &threads,
        &memory_regions,
        &modules,
        &sockets,
        &windows,
        handle_count,
        gdi_objects,
        user_objects,
        total_committed_kb,
        ui_screenshot_path.as_deref(),
    );

    let mut snap = FullSnapshot {
        timestamp_ms: ts_ms,
        pid,
        process_name: process_name.to_string(),
        image_path,
        frozen_capture: freeze,
        handle_count,
        gdi_objects,
        user_objects,
        total_committed_kb,
        threads,
        memory_regions,
        modules,
        sockets,
        windows,
        osi_layers,
        ui_screenshot_path,
        saved_json_path: None,
    };

    let json_path = base_dir.join(format!("{safe_proc}_{pid}_{ts_ms}.asvsnap.json"));
    if let Ok(json_str) = serde_json::to_string_pretty(&snap) {
        if std::fs::write(&json_path, json_str).is_ok() {
            snap.saved_json_path = Some(json_path.display().to_string());
        }
    }

    Ok(snap)
}

fn query_image_path(ph: windows_sys::Win32::Foundation::HANDLE) -> String {
    let mut buf = [0u16; 520];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(ph, 0, buf.as_mut_ptr(), &mut size) };
    if ok != 0 && size > 0 {
        wide_to_string(&buf[..size as usize])
    } else {
        String::new()
    }
}

fn capture_all_threads(
    ph: windows_sys::Win32::Foundation::HANDLE,
    pid: u32,
    syntax: SyntaxMode,
    sym_cache: &mut SymbolCache,
) -> Vec<ThreadSnapshot> {
    let self_pid = std::process::id();
    let self_tid = unsafe { GetCurrentThreadId() };
    let mem_target = MemoryTarget::default();
    let mut out = Vec::new();

    for tid in list_process_threads(pid).into_iter().take(64) {
        if pid == self_pid && tid == self_tid {
            continue;
        }
        let th = unsafe {
            OpenThread(
                THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION,
                0,
                tid,
            )
        };
        if th.is_null() {
            continue;
        }
        let _th_guard = SafeHandle(th);

        let mut actx = AlignedContext::zeroed();
        actx.0.ContextFlags =
            CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_FLOATING_POINT_AMD64;
        if unsafe { GetThreadContext(th, &mut actx.0) } == 0 {
            continue;
        }

        let (regs, disasm, _arcs, mut stack, symbol, _dump, _derefs) = capture_from_context(
            ph,
            pid,
            &actx.0,
            syntax,
            sym_cache,
            &[],
            &mem_target,
            None,
            None,
        );
        stack.truncate(8);
        out.push(ThreadSnapshot {
            tid,
            symbol,
            regs,
            disasm,
            stack,
        });
    }

    out
}

fn fmt_ipv4(net_addr: u32) -> String {
    let b = net_addr.to_ne_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

fn net_port(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn port_app_hint(port: u16) -> &'static str {
    match port {
        22 => "SSH",
        53 => "DNS",
        80 => "HTTP",
        443 => "HTTPS / TLS",
        1433 => "MSSQL",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        6379 => "Redis",
        8080 | 8443 => "HTTP-Alt",
        17890 => "AssemView API",
        _ => "",
    }
}

pub fn enumerate_process_sockets(pid: u32) -> Vec<SocketEntry> {
    let mut out = Vec::new();
    const AF_INET: u32 = 2;

    // TCP IPv4 table
    let mut tcp_size: u32 = 0;
    unsafe {
        let _ = GetExtendedTcpTable(
            null_mut(),
            &mut tcp_size,
            0,
            AF_INET,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
    }
    if tcp_size >= std::mem::size_of::<u32>() as u32 {
        let mut buf = vec![0u8; tcp_size as usize];
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut _,
                &mut tcp_size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == 0 {
            unsafe {
                let tbl = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = tbl.dwNumEntries as usize;
                let row_sz = std::mem::size_of::<
                    windows_sys::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID,
                >();
                if buf.len() >= 4 + count * row_sz {
                    let rows = std::slice::from_raw_parts(tbl.table.as_ptr(), count);
                    for r in rows {
                        if r.dwOwningPid != pid {
                            continue;
                        }
                        let lp = net_port(r.dwLocalPort);
                        let rp = net_port(r.dwRemotePort);
                        let hint = port_app_hint(rp);
                        let hint = if hint.is_empty() {
                            port_app_hint(lp)
                        } else {
                            hint
                        };
                        out.push(SocketEntry {
                            protocol: "TCP".to_string(),
                            local_addr: fmt_ipv4(r.dwLocalAddr),
                            local_port: lp,
                            remote_addr: fmt_ipv4(r.dwRemoteAddr),
                            remote_port: rp,
                            state: tcp_state_name(r.dwState).to_string(),
                            app_hint: hint.to_string(),
                        });
                    }
                }
            }
        }
    }

    // UDP IPv4 table
    let mut udp_size: u32 = 0;
    unsafe {
        let _ = GetExtendedUdpTable(
            null_mut(),
            &mut udp_size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if udp_size >= std::mem::size_of::<u32>() as u32 {
        let mut buf = vec![0u8; udp_size as usize];
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut _,
                &mut udp_size,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == 0 {
            unsafe {
                let tbl = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let count = tbl.dwNumEntries as usize;
                let row_sz = std::mem::size_of::<
                    windows_sys::Win32::NetworkManagement::IpHelper::MIB_UDPROW_OWNER_PID,
                >();
                if buf.len() >= 4 + count * row_sz {
                    let rows = std::slice::from_raw_parts(tbl.table.as_ptr(), count);
                    for r in rows {
                        if r.dwOwningPid != pid {
                            continue;
                        }
                        let lp = net_port(r.dwLocalPort);
                        out.push(SocketEntry {
                            protocol: "UDP".to_string(),
                            local_addr: fmt_ipv4(r.dwLocalAddr),
                            local_port: lp,
                            remote_addr: "*".to_string(),
                            remote_port: 0,
                            state: "BOUND".to_string(),
                            app_hint: port_app_hint(lp).to_string(),
                        });
                    }
                }
            }
        }
    }

    out
}

struct WinEnumCtx {
    pid: u32,
    nodes: Vec<UiWindowNode>,
}

struct ChildEnumCtx<'a> {
    parent_hwnd: u64,
    depth: usize,
    nodes: &'a mut Vec<UiWindowNode>,
}

fn read_window_node(hwnd: HWND, parent_hwnd: u64, depth: usize) -> UiWindowNode {
    let mut cls_buf = [0u16; 128];
    let cls_len = unsafe { GetClassNameW(hwnd, cls_buf.as_mut_ptr(), cls_buf.len() as i32) };
    let class_name = if cls_len > 0 {
        wide_to_string(&cls_buf[..cls_len as usize])
    } else {
        String::new()
    };

    let mut txt_buf = [0u16; 256];
    let txt_len = unsafe { GetWindowTextW(hwnd, txt_buf.as_mut_ptr(), txt_buf.len() as i32) };
    let title = if txt_len > 0 {
        wide_to_string(&txt_buf[..txt_len as usize])
    } else {
        String::new()
    };

    let mut rect = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        let _ = GetWindowRect(hwnd, &mut rect);
    }
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    let enabled = unsafe { IsWindowEnabled(hwnd) } != 0;

    UiWindowNode {
        hwnd: hwnd as u64,
        parent_hwnd,
        depth,
        class_name,
        title,
        x: rect.left,
        y: rect.top,
        width: (rect.right - rect.left).max(0),
        height: (rect.bottom - rect.top).max(0),
        visible,
        enabled,
    }
}

unsafe extern "system" fn enum_child_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut ChildEnumCtx<'_>);
    if ctx.nodes.len() >= 256 {
        return 0;
    }
    let node = read_window_node(hwnd, ctx.parent_hwnd, ctx.depth);
    ctx.nodes.push(node);
    if ctx.depth < 6 && ctx.nodes.len() < 256 {
        let mut sub = ChildEnumCtx {
            parent_hwnd: hwnd as u64,
            depth: ctx.depth + 1,
            nodes: ctx.nodes,
        };
        let _ = EnumChildWindows(hwnd, Some(enum_child_proc), &mut sub as *mut _ as LPARAM);
    }
    1
}

unsafe extern "system" fn enum_top_window_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    let ctx = &mut *(lparam as *mut WinEnumCtx);
    if ctx.nodes.len() >= 256 {
        return 0;
    }
    let mut win_pid: u32 = 0;
    let _ = GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == ctx.pid {
        let node = read_window_node(hwnd, 0, 0);
        ctx.nodes.push(node);
        let mut child_ctx = ChildEnumCtx {
            parent_hwnd: hwnd as u64,
            depth: 1,
            nodes: &mut ctx.nodes,
        };
        let _ = EnumChildWindows(
            hwnd,
            Some(enum_child_proc),
            &mut child_ctx as *mut _ as LPARAM,
        );
    }
    1
}

pub fn enumerate_process_windows(pid: u32) -> Vec<UiWindowNode> {
    let mut ctx = WinEnumCtx {
        pid,
        nodes: Vec::new(),
    };
    unsafe {
        let _ = EnumWindows(Some(enum_top_window_proc), &mut ctx as *mut _ as LPARAM);
    }
    ctx.nodes
}

fn capture_largest_window_png(
    windows: &[UiWindowNode],
    dir: &PathBuf,
    safe_proc: &str,
    pid: u32,
    ts_ms: u64,
) -> Option<String> {
    let best = windows
        .iter()
        .filter(|w| w.depth == 0 && w.visible && w.width >= 64 && w.height >= 64)
        .max_by_key(|w| (w.width as i64) * (w.height as i64))?;

    let hwnd = best.hwnd as HWND;
    let w = best.width.min(3840);
    let h = best.height.min(2160);
    if w <= 0 || h <= 0 {
        return None;
    }

    unsafe {
        let screen_dc = GetDC(null_mut());
        if screen_dc.is_null() {
            return None;
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        let bmp = CreateCompatibleBitmap(screen_dc, w, h);
        if mem_dc.is_null() || bmp.is_null() {
            if !bmp.is_null() {
                DeleteObject(bmp);
            }
            if !mem_dc.is_null() {
                DeleteDC(mem_dc);
            }
            ReleaseDC(null_mut(), screen_dc);
            return None;
        }

        let old_obj = SelectObject(mem_dc, bmp);
        const PW_RENDERFULLCONTENT: u32 = 2;
        let ok = PrintWindow(hwnd, mem_dc, PW_RENDERFULLCONTENT);
        if ok == 0 {
            let _ = PrintWindow(hwnd, mem_dc, 0);
        }

        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: w,
            biHeight: -h, // top-down DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };

        let mut bgra = vec![0u8; (w as usize) * (h as usize) * 4];
        let lines = GetDIBits(
            mem_dc,
            bmp,
            0,
            h as u32,
            bgra.as_mut_ptr() as *mut _,
            &mut bmi,
            DIB_RGB_COLORS,
        );

        SelectObject(mem_dc, old_obj);
        DeleteObject(bmp);
        DeleteDC(mem_dc);
        ReleaseDC(null_mut(), screen_dc);

        if lines <= 0 {
            return None;
        }

        // Convert BGRA -> opaque RGBA for crisp PNG preview.
        let mut non_black = false;
        for px in bgra.chunks_exact_mut(4) {
            px.swap(0, 2);
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                non_black = true;
            }
            px[3] = 255;
        }
        if !non_black {
            return None;
        }

        let png_path = dir.join(format!("{safe_proc}_{pid}_{ts_ms}_ui.png"));
        if image::save_buffer(
            &png_path,
            &bgra,
            w as u32,
            h as u32,
            image::ColorType::Rgba8,
        )
        .is_ok()
        {
            Some(png_path.display().to_string())
        } else {
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_osi_layers(
    threads: &[ThreadSnapshot],
    regions: &[crate::model::MemoryRegion],
    modules: &[ModuleEntry],
    sockets: &[SocketEntry],
    windows: &[UiWindowNode],
    handle_count: u32,
    gdi_objects: u32,
    user_objects: u32,
    committed_kb: u64,
    ui_png: Option<&str>,
) -> Vec<OsiLayerSummary> {
    let mod_has = |needle: &str| {
        modules
            .iter()
            .any(|m| m.name.to_ascii_lowercase().contains(needle))
    };

    let exec_regions = regions.iter().filter(|r| r.executable).count();
    let rw_regions = regions
        .iter()
        .filter(|r| r.writable && !r.executable)
        .count();
    let rwx_regions = regions
        .iter()
        .filter(|r| r.executable && r.writable)
        .count();

    let mut l1_items: Vec<String> = threads
        .iter()
        .take(8)
        .map(|t| {
            format!(
                "TID {} | RIP=0x{:016X} | {}",
                t.tid,
                t.regs.rip,
                t.symbol.as_deref().unwrap_or("<unsymbolized>")
            )
        })
        .collect();
    if l1_items.is_empty() {
        l1_items.push("Single-thread / self-context skipped or no threads sampled".to_string());
    }

    let l2_items: Vec<String> = modules
        .iter()
        .take(8)
        .map(|m| format!("0x{:012X}  {:>6}K  {}", m.base, m.size / 1024, m.name))
        .collect();

    let mut l3_items = Vec::new();
    for s in sockets.iter().take(6) {
        l3_items.push(format!(
            "{} local {}:{} -> remote {}:{}",
            s.protocol, s.local_addr, s.local_port, s.remote_addr, s.remote_port
        ));
    }
    if l3_items.is_empty() {
        l3_items.push("No active IPv4 sockets at snapshot instant".to_string());
    }

    let tcp_est = sockets
        .iter()
        .filter(|s| s.protocol == "TCP" && s.state == "ESTABLISHED")
        .count();
    let tcp_listen = sockets
        .iter()
        .filter(|s| s.protocol == "TCP" && s.state == "LISTEN")
        .count();
    let udp_cnt = sockets.iter().filter(|s| s.protocol == "UDP").count();

    let mut l4_items: Vec<String> = sockets
        .iter()
        .take(8)
        .map(|s| {
            if s.app_hint.is_empty() {
                format!(
                    "{} [{}] {}:{} -> {}:{}",
                    s.protocol, s.state, s.local_addr, s.local_port, s.remote_addr, s.remote_port
                )
            } else {
                format!(
                    "{} [{}] {}:{} -> {}:{} ({})",
                    s.protocol,
                    s.state,
                    s.local_addr,
                    s.local_port,
                    s.remote_addr,
                    s.remote_port,
                    s.app_hint
                )
            }
        })
        .collect();
    if l4_items.is_empty() {
        l4_items.push("0 active TCP/UDP endpoints".to_string());
    }

    let mut session_stacks = Vec::new();
    for (dll, label) in [
        ("ws2_32", "Winsock2 (ws2_32.dll)"),
        ("winhttp", "WinHTTP client"),
        ("wininet", "WinINet HTTP stack"),
        ("secur32", "SSPI Security Context (secur32.dll)"),
        ("rpcrt4", "MS-RPC Runtime (rpcrt4.dll)"),
    ] {
        if mod_has(dll) {
            session_stacks.push(label.to_string());
        }
    }
    session_stacks.push(format!(
        "OS Handles: {handle_count} | USER objects: {user_objects} | GDI objects: {gdi_objects}"
    ));

    let mut pres_items = Vec::new();
    for (dll, label) in [
        ("schannel", "Schannel TLS/SSL"),
        ("bcrypt", "Windows CNG Crypto (bcrypt.dll)"),
        ("crypt32", "X.509 / Cert Store (crypt32.dll)"),
        ("d3d11", "Direct3D 11 Renderer"),
        ("d3d12", "Direct3D 12 Renderer"),
        ("opengl32", "OpenGL Renderer"),
        ("dxgi", "DXGI SwapChain"),
        ("dwrite", "DirectWrite Text Shaping"),
        ("gdi32", "GDI Rasterizer"),
    ] {
        if mod_has(dll) {
            pres_items.push(label.to_string());
        }
    }
    if pres_items.is_empty() {
        pres_items.push("Standard PE text/UTF-16 presentation".to_string());
    }

    let visible_wins = windows.iter().filter(|w| w.visible).count();
    let mut l7_items: Vec<String> = windows
        .iter()
        .filter(|w| w.visible || !w.title.is_empty())
        .take(10)
        .map(|w| {
            let indent = "  ".repeat(w.depth.min(4));
            format!(
                "{indent}[0x{:X}] {} \"{}\" ({}x{})",
                w.hwnd, w.class_name, w.title, w.width, w.height
            )
        })
        .collect();
    if let Some(p) = ui_png {
        l7_items.insert(0, format!("Captured window bitmap: {p}"));
    }
    if l7_items.is_empty() {
        l7_items.push("Console / headless process (no visible HWND surfaces)".to_string());
    }

    vec![
        OsiLayerSummary {
            layer: 7,
            name: "Application / UI".to_string(),
            title: "L7 Windows, Controls & App Protocols".to_string(),
            summary: format!(
                "{} HWNDs ({} visible), {} UI objs",
                windows.len(),
                visible_wins,
                user_objects
            ),
            items: l7_items,
        },
        OsiLayerSummary {
            layer: 6,
            name: "Presentation".to_string(),
            title: "L6 Crypto, Codecs, Render & Serialization".to_string(),
            summary: format!(
                "{} detected TLS/crypto/render DLLs, {} GDI objs",
                pres_items.len(),
                gdi_objects
            ),
            items: pres_items,
        },
        OsiLayerSummary {
            layer: 5,
            name: "Session".to_string(),
            title: "L5 Auth, RPC, IPC & Kernel Handles".to_string(),
            summary: format!(
                "{handle_count} OS handles, {} session stacks",
                session_stacks.len().saturating_sub(1)
            ),
            items: session_stacks,
        },
        OsiLayerSummary {
            layer: 4,
            name: "Transport".to_string(),
            title: "L4 TCP / UDP Sockets & Ports".to_string(),
            summary: format!("{tcp_est} established, {tcp_listen} listening, {udp_cnt} UDP"),
            items: l4_items,
        },
        OsiLayerSummary {
            layer: 3,
            name: "Network".to_string(),
            title: "L3 IPv4 Endpoints & Routing".to_string(),
            summary: format!("{} bound/remote IPv4 flows", sockets.len()),
            items: l3_items,
        },
        OsiLayerSummary {
            layer: 2,
            name: "Data Link / Memory".to_string(),
            title: "L2 Virtual Memory Pages & Loaded PE Modules".to_string(),
            summary: format!(
                "{} regions ({} MB committed) | {} RX | {} RW | {} RWX | {} modules",
                regions.len(),
                committed_kb / 1024,
                exec_regions,
                rw_regions,
                rwx_regions,
                modules.len()
            ),
            items: l2_items,
        },
        OsiLayerSummary {
            layer: 1,
            name: "Physical / CPU".to_string(),
            title: "L1 Live CPU Registers, Threads & x86-64 Assembly".to_string(),
            summary: format!(
                "{} captured thread contexts & disassembly streams",
                threads.len()
            ),
            items: l1_items,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captures_full_stack_snapshot_of_self() {
        let snap = capture_full_snapshot(
            std::process::id(),
            "assemview_test",
            SyntaxMode::Intel,
            false,
        )
        .expect("self full snapshot should succeed");
        assert_eq!(snap.osi_layers.len(), 7);
        assert!(!snap.modules.is_empty());
        assert!(!snap.memory_regions.is_empty());
        if let Some(p) = &snap.saved_json_path {
            let _ = std::fs::remove_file(p);
        }
        if let Some(p) = &snap.ui_screenshot_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

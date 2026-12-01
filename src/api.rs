use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE,
};

use crate::commands::parse_hex_u64;
use crate::model::{EngineCommand, SearchQuery, SharedViewState};
use crate::win::memory::{
    dump_memory_region, enumerate_memory_regions, read_pointer_chain, read_process_memory,
    search_process_memory, write_process_bytes_with_protect, SymbolCache,
};
use crate::win::snapshot::capture_full_snapshot;
use crate::win::{is_critical_system_name, SafeHandle};

pub struct ApiServerHandle {
    pub addr: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ApiServerHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(th) = self.thread.take() {
            let _ = th.join();
        }
    }
}

impl Drop for ApiServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn start_api_server(
    port: u16,
    state: Arc<Mutex<SharedViewState>>,
    tx: Sender<EngineCommand>,
) -> Result<ApiServerHandle, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("Failed to bind local API on 127.0.0.1:{port}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| format!("127.0.0.1:{port}"));
    let _ = listener.set_nonblocking(true);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let thread = std::thread::Builder::new()
        .name("assemview-api".to_string())
        .spawn(move || {
            while !stop_flag.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        let st = Arc::clone(&state);
                        let cmd_tx = tx.clone();
                        let s_flag = Arc::clone(&stop_flag);
                        std::thread::spawn(move || {
                            handle_client(stream, st, cmd_tx, s_flag);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(35));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })
        .map_err(|e| format!("Failed to spawn API thread: {e}"))?;

    Ok(ApiServerHandle {
        addr: local_addr,
        stop,
        thread: Some(thread),
    })
}

fn handle_client(
    mut stream: TcpStream,
    state: Arc<Mutex<SharedViewState>>,
    tx: Sender<EngineCommand>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);

    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let parts: Vec<&str> = req_line.trim_end().split_whitespace().collect();
    if parts.len() < 2 {
        write_json(
            &mut stream,
            400,
            serde_json::json!({"error": "Malformed HTTP request line"}),
        );
        return;
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];

    let mut content_len: usize = 0;
    loop {
        let mut hline = String::new();
        if reader.read_line(&mut hline).unwrap_or(0) == 0 {
            break;
        }
        let t = hline.trim();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            if k.trim().eq_ignore_ascii_case("Content-Length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0).min(4 * 1024 * 1024);
            }
        }
    }

    let mut body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut body).is_err() {
        write_json(
            &mut stream,
            400,
            serde_json::json!({"error": "Incomplete request body"}),
        );
        return;
    }

    if method == "OPTIONS" {
        let resp = "HTTP/1.1 204 No Content\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes());
        return;
    }

    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let params = parse_query(query_str);

    if method == "GET" && path == "/api/v1/stream" {
        stream_ndjson(&mut stream, &state, &stop);
        return;
    }

    let (status, payload) = route_request(&method, path, &params, &body, &state, &tx);
    write_json(&mut stream, status, payload);
}

fn route_request(
    method: &str,
    path: &str,
    params: &HashMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<SharedViewState>>,
    tx: &Sender<EngineCommand>,
) -> (u16, serde_json::Value) {
    match (method, path) {
        ("GET", "/api/v1/health") => {
            let st = state.lock().unwrap();
            (
                200,
                serde_json::json!({
                    "ok": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "pid": st.snapshot.pid,
                    "process": st.snapshot.process_name,
                    "frozen": st.target_frozen,
                    "api_addr": st.api_addr,
                    "samples": st.snapshot.total_samples,
                }),
            )
        }
        ("GET", "/api/v1/snapshot") => {
            let snap = state.lock().unwrap().snapshot.clone();
            (200, serde_json::to_value(snap).unwrap_or_default())
        }
        ("GET", "/api/v1/registers") => {
            let st = state.lock().unwrap();
            (
                200,
                serde_json::json!({
                    "pid": st.snapshot.pid,
                    "tid": st.snapshot.tid,
                    "regs": st.snapshot.regs,
                    "prev_regs": st.snapshot.prev_regs,
                }),
            )
        }
        ("GET", "/api/v1/disasm") => {
            let st = state.lock().unwrap();
            (
                200,
                serde_json::json!({
                    "pid": st.snapshot.pid,
                    "symbol": st.snapshot.current_symbol,
                    "override_addr": st.snapshot.disasm_override_addr,
                    "disasm": st.snapshot.disasm,
                }),
            )
        }
        ("GET", "/api/v1/processes") => {
            let procs = state.lock().unwrap().processes.clone();
            (200, serde_json::to_value(procs).unwrap_or_default())
        }
        ("GET", "/api/v1/modules") => {
            let (pid, mut mods) = {
                let st = state.lock().unwrap();
                (st.snapshot.pid, st.modules.clone())
            };
            if mods.is_empty() && pid != 0 {
                if let Ok(h) = open_pid_read(pid, state) {
                    let mut cache = SymbolCache::new();
                    mods = cache.list_modules(h.0, pid);
                    state.lock().unwrap().modules = mods.clone();
                }
            }
            (200, serde_json::to_value(mods).unwrap_or_default())
        }
        ("GET", "/api/v1/breakpoints") => {
            let bps = state.lock().unwrap().breakpoints.clone();
            (200, serde_json::to_value(bps).unwrap_or_default())
        }
        ("GET", "/api/v1/memory/map") => {
            let pid = params
                .get("pid")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or_else(|| state.lock().unwrap().snapshot.pid);
            match open_pid_read(pid, state) {
                Ok(h) => {
                    let mut cache = SymbolCache::new();
                    let regions = enumerate_memory_regions(h.0, &mut cache, pid);
                    if pid == state.lock().unwrap().snapshot.pid {
                        state.lock().unwrap().memory_regions = regions.clone();
                    }
                    (200, serde_json::to_value(regions).unwrap_or_default())
                }
                Err((code, msg)) => (code, serde_json::json!({"error": msg})),
            }
        }
        ("GET", "/api/v1/memory/read") => {
            let Some(addr) = params.get("addr").and_then(|s| parse_hex_u64(s)) else {
                return (
                    400,
                    serde_json::json!({"error": "Missing or invalid 'addr' query param"}),
                );
            };
            let len = params
                .get("len")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(256)
                .clamp(1, 65536);
            let pid = params
                .get("pid")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or_else(|| state.lock().unwrap().snapshot.pid);
            match open_pid_read(pid, state) {
                Ok(h) => {
                    let mut buf = vec![0u8; len];
                    let n = read_process_memory(h.0, addr, &mut buf);
                    buf.truncate(n);
                    let hex: Vec<String> = buf.iter().map(|b| format!("{b:02X}")).collect();
                    let ascii: String = buf
                        .iter()
                        .map(|&b| {
                            if b.is_ascii_graphic() || b == b' ' {
                                b as char
                            } else {
                                '.'
                            }
                        })
                        .collect();
                    (
                        200,
                        serde_json::json!({
                            "pid": pid,
                            "addr": format!("0x{addr:016X}"),
                            "bytes_read": n,
                            "hex": hex.join(" "),
                            "ascii": ascii,
                            "bytes": buf,
                        }),
                    )
                }
                Err((code, msg)) => (code, serde_json::json!({"error": msg})),
            }
        }
        ("POST", "/api/v1/memory/write") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let Some(addr) = v
                .get("addr")
                .and_then(|x| x.as_str())
                .and_then(parse_hex_u64)
            else {
                return (
                    400,
                    serde_json::json!({"error": "Missing or invalid hex 'addr'"}),
                );
            };
            let Some(hex_s) = v.get("hex").and_then(|x| x.as_str()) else {
                return (
                    400,
                    serde_json::json!({"error": "Missing 'hex' byte string"}),
                );
            };
            let mut bytes = Vec::new();
            for tok in hex_s.split_whitespace() {
                let clean = tok
                    .strip_prefix("0x")
                    .or_else(|| tok.strip_prefix("0X"))
                    .unwrap_or(tok);
                let Ok(b) = u8::from_str_radix(clean, 16) else {
                    return (
                        400,
                        serde_json::json!({"error": format!("Invalid hex byte '{tok}'")}),
                    );
                };
                bytes.push(b);
            }
            if bytes.is_empty() {
                return (400, serde_json::json!({"error": "No bytes supplied"}));
            }
            let pid = v
                .get("pid")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32)
                .unwrap_or_else(|| state.lock().unwrap().snapshot.pid);
            if let Err((code, msg)) = check_pid_safety(pid, state) {
                return (code, serde_json::json!({"error": msg}));
            }
            let h = unsafe {
                OpenProcess(
                    PROCESS_VM_WRITE
                        | PROCESS_VM_OPERATION
                        | PROCESS_VM_READ
                        | PROCESS_QUERY_INFORMATION,
                    0,
                    pid,
                )
            };
            if h.is_null() {
                return (
                    403,
                    serde_json::json!({"error": format!("Cannot open PID {pid} for write")}),
                );
            }
            let _g = SafeHandle(h);
            match write_process_bytes_with_protect(h, addr, &bytes) {
                Ok(written) => (
                    200,
                    serde_json::json!({"ok": true, "pid": pid, "addr": format!("0x{addr:016X}"), "written": written}),
                ),
                Err(e) => (400, serde_json::json!({"error": e})),
            }
        }
        ("POST", "/api/v1/memory/dump") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let Some(addr) = v
                .get("addr")
                .and_then(|x| x.as_str())
                .and_then(parse_hex_u64)
            else {
                return (
                    400,
                    serde_json::json!({"error": "Missing or invalid hex 'addr'"}),
                );
            };
            let len = v.get("len").and_then(|x| x.as_u64()).unwrap_or(4096) as usize;
            let out_path = v.get("path").and_then(|x| x.as_str());
            let (cur_pid, cur_name) = {
                let st = state.lock().unwrap();
                (st.snapshot.pid, st.snapshot.process_name.clone())
            };
            let pid = v
                .get("pid")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32)
                .unwrap_or(cur_pid);
            match open_pid_read(pid, state) {
                Ok(h) => match dump_memory_region(h.0, pid, &cur_name, addr, len, out_path) {
                    Ok((saved, read_n)) => (
                        200,
                        serde_json::json!({"ok": true, "path": saved, "readable_bytes": read_n}),
                    ),
                    Err(e) => (400, serde_json::json!({"error": e})),
                },
                Err((code, msg)) => (code, serde_json::json!({"error": msg})),
            }
        }
        ("POST", "/api/v1/memory/search") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("ascii");
            let Some(pat) = v.get("pattern").and_then(|x| x.as_str()) else {
                return (400, serde_json::json!({"error": "Missing 'pattern' field"}));
            };
            let max_hits = v
                .get("max_hits")
                .and_then(|x| x.as_u64())
                .unwrap_or(64)
                .min(500) as usize;
            let query = match mode.to_ascii_lowercase().as_str() {
                "utf16" | "utf-16" => SearchQuery::Utf16(pat.to_string()),
                "hex" | "aob" => {
                    let mut parsed = Vec::new();
                    for tok in pat.split_whitespace() {
                        if tok == "?" || tok == "??" {
                            parsed.push(None);
                        } else if let Ok(b) = u8::from_str_radix(tok.trim_start_matches("0x"), 16) {
                            parsed.push(Some(b));
                        } else {
                            return (
                                400,
                                serde_json::json!({"error": format!("Invalid hex token '{tok}'")}),
                            );
                        }
                    }
                    SearchQuery::HexPattern(parsed)
                }
                _ => SearchQuery::Ascii(pat.to_string()),
            };
            let pid = state.lock().unwrap().snapshot.pid;
            match open_pid_read(pid, state) {
                Ok(h) => {
                    let mut cache = SymbolCache::new();
                    let hits = search_process_memory(h.0, &query, &mut cache, pid, max_hits);
                    (200, serde_json::to_value(hits).unwrap_or_default())
                }
                Err((code, msg)) => (code, serde_json::json!({"error": msg})),
            }
        }
        ("POST", "/api/v1/memory/chain") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let Some(base) = v
                .get("base")
                .and_then(|x| x.as_str())
                .and_then(parse_hex_u64)
            else {
                return (
                    400,
                    serde_json::json!({"error": "Missing or invalid hex 'base'"}),
                );
            };
            let offsets: Vec<i64> = v
                .get("offsets")
                .and_then(|x| x.as_array())
                .map(|arr| arr.iter().filter_map(|n| n.as_i64()).collect())
                .unwrap_or_default();
            let read_len = v
                .get("read_len")
                .and_then(|x| x.as_u64())
                .unwrap_or(32)
                .min(4096) as usize;
            let pid = v
                .get("pid")
                .and_then(|x| x.as_u64())
                .map(|x| x as u32)
                .unwrap_or_else(|| state.lock().unwrap().snapshot.pid);
            match open_pid_read(pid, state) {
                Ok(h) => match read_pointer_chain(h.0, base, &offsets) {
                    Ok(final_addr) => {
                        let mut buf = vec![0u8; read_len];
                        let n = read_process_memory(h.0, final_addr, &mut buf);
                        buf.truncate(n);
                        let hex: Vec<String> = buf.iter().map(|b| format!("{b:02X}")).collect();
                        (
                            200,
                            serde_json::json!({
                                "resolved_addr": format!("0x{final_addr:016X}"),
                                "bytes_read": n,
                                "hex": hex.join(" "),
                                "bytes": buf,
                            }),
                        )
                    }
                    Err(e) => (400, serde_json::json!({"error": e})),
                },
                Err((code, msg)) => (code, serde_json::json!({"error": msg})),
            }
        }
        ("GET", "/api/v1/full-snapshot") => {
            let existing = state.lock().unwrap().full_snapshot.clone();
            if let Some(fs) = existing {
                return (200, serde_json::to_value(fs).unwrap_or_default());
            }
            capture_full_sync(params.get("pid").and_then(|s| s.parse::<u32>().ok()), state)
        }
        ("POST", "/api/v1/snapshot/capture") => {
            let req_pid = serde_json::from_slice::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v.get("pid").and_then(|p| p.as_u64()).map(|p| p as u32));
            capture_full_sync(req_pid, state)
        }
        ("POST", "/api/v1/freeze") => {
            let _ = tx.send(EngineCommand::FreezeTarget);
            (200, serde_json::json!({"ok": true, "action": "freeze"}))
        }
        ("POST", "/api/v1/thaw") => {
            let _ = tx.send(EngineCommand::ThawTarget);
            (200, serde_json::json!({"ok": true, "action": "thaw"}))
        }
        ("POST", "/api/v1/command") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let Some(cmd) = v.get("cmd").and_then(|x| x.as_str()) else {
                return (400, serde_json::json!({"error": "Missing 'cmd' string"}));
            };
            let _ = tx.send(EngineCommand::RunConsoleCommand(cmd.to_string()));
            (200, serde_json::json!({"ok": true, "queued": cmd}))
        }
        ("POST", "/api/v1/attach") => {
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) else {
                return (400, serde_json::json!({"error": "Invalid JSON body"}));
            };
            let Some(pid) = v.get("pid").and_then(|x| x.as_u64()).map(|x| x as u32) else {
                return (400, serde_json::json!({"error": "Missing integer 'pid'"}));
            };
            if let Err((code, msg)) = check_pid_safety(pid, state) {
                return (code, serde_json::json!({"error": msg}));
            }
            let pname = state
                .lock()
                .unwrap()
                .processes
                .iter()
                .find(|p| p.pid == pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("PID {pid}"));
            let mode = v.get("mode").and_then(|x| x.as_str()).unwrap_or("sample");
            if mode.eq_ignore_ascii_case("step") {
                let _ = tx.send(EngineCommand::AttachStep(pid, pname.clone()));
            } else {
                let _ = tx.send(EngineCommand::AttachSample(pid, pname.clone()));
            }
            (
                200,
                serde_json::json!({"ok": true, "pid": pid, "process": pname, "mode": mode}),
            )
        }
        _ => (
            404,
            serde_json::json!({"error": format!("Unknown endpoint {method} {path}")}),
        ),
    }
}

fn capture_full_sync(
    req_pid: Option<u32>,
    state: &Arc<Mutex<SharedViewState>>,
) -> (u16, serde_json::Value) {
    let (pid, pname, syntax, frozen) = {
        let st = state.lock().unwrap();
        let target_pid = req_pid.unwrap_or(st.snapshot.pid);
        let name = if req_pid.is_some() {
            st.processes
                .iter()
                .find(|p| p.pid == target_pid)
                .map(|p| p.name.clone())
                .unwrap_or_else(|| format!("PID {target_pid}"))
        } else {
            st.snapshot.process_name.clone()
        };
        (target_pid, name, st.syntax, st.target_frozen)
    };
    if let Err((code, msg)) = check_pid_safety(pid, state) {
        return (code, serde_json::json!({"error": msg}));
    }
    match capture_full_snapshot(pid, &pname, syntax, !frozen) {
        Ok(snap) => {
            let mut st = state.lock().unwrap();
            if pid == st.snapshot.pid {
                st.memory_regions = snap.memory_regions.clone();
                st.modules = snap.modules.clone();
            }
            st.full_snapshot = Some(snap.clone());
            st.version += 1;
            (200, serde_json::to_value(snap).unwrap_or_default())
        }
        Err(e) => (400, serde_json::json!({"error": e})),
    }
}

fn check_pid_safety(pid: u32, state: &Arc<Mutex<SharedViewState>>) -> Result<(), (u16, String)> {
    if pid == 0 {
        return Err((400, "No target process PID active or provided".to_string()));
    }
    if pid == std::process::id() {
        return Ok(());
    }
    let pname_opt = state
        .lock()
        .unwrap()
        .processes
        .iter()
        .find(|p| p.pid == pid)
        .map(|p| (p.name.clone(), p.excluded_reason));
    if let Some((name, reason)) = pname_opt {
        if let Some(r) = reason.or_else(|| is_critical_system_name(&name.to_ascii_lowercase())) {
            return Err((403, format!("Blocked by safety policy for {name}: {r}")));
        }
    }
    Ok(())
}

fn open_pid_read(
    pid: u32,
    state: &Arc<Mutex<SharedViewState>>,
) -> Result<SafeHandle, (u16, String)> {
    check_pid_safety(pid, state)?;
    let h = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if h.is_null() {
        Err((
            403,
            format!("OpenProcess(PID {pid}) failed (needs Admin or unlocked process)"),
        ))
    } else {
        Ok(SafeHandle(h))
    }
}

fn stream_ndjson(
    stream: &mut TcpStream,
    state: &Arc<Mutex<SharedViewState>>,
    stop: &Arc<AtomicBool>,
) {
    let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nCache-Control: no-cache\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\n";
    if stream.write_all(hdr.as_bytes()).is_err() {
        return;
    }

    let mut last_ver = u64::MAX;
    let mut last_ping = Instant::now();
    while !stop.load(Ordering::Acquire) {
        let maybe_line = {
            let st = state.lock().unwrap();
            if st.version != last_ver {
                last_ver = st.version;
                serde_json::to_string(&st.snapshot).ok()
            } else {
                None
            }
        };
        if let Some(mut line) = maybe_line {
            line.push('\n');
            if stream.write_all(line.as_bytes()).is_err() || stream.flush().is_err() {
                break;
            }
            last_ping = Instant::now();
        } else if last_ping.elapsed() >= Duration::from_secs(5) {
            // Keepalive empty comment/ping isn't valid JSON; sleep short instead
            std::thread::sleep(Duration::from_millis(25));
        } else {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(k.to_string(), v.to_string());
    }
    map
}

fn write_json(stream: &mut TcpStream, status: u16, value: serde_json::Value) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let body = serde_json::to_string(&value).unwrap_or_else(|_| "{}".to_string());
    let header = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SyntaxMode;
    use std::sync::mpsc;

    fn http_req(addr: &str, raw: &str) -> String {
        let mut conn = TcpStream::connect(addr).expect("connect to local API");
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        conn.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = conn.read_to_string(&mut resp);
        resp
    }

    #[test]
    fn internal_api_serves_health_snapshot_mem_and_commands() {
        let state = Arc::new(Mutex::new(SharedViewState::new(
            SyntaxMode::Intel,
            10.0,
            false,
            8,
        )));
        let (tx, rx) = mpsc::channel();
        let mut api =
            start_api_server(0, Arc::clone(&state), tx).expect("ephemeral API server should bind");
        state.lock().unwrap().api_addr = Some(api.addr.clone());

        let health = http_req(
            &api.addr,
            "GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"ok\":true"));

        let snap = http_req(
            &api.addr,
            "GET /api/v1/snapshot HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(snap.starts_with("HTTP/1.1 200 OK"));

        let self_val: u64 = 0xCAFE_BABE_DEAD_BEEF;
        let ptr = &self_val as *const u64 as u64;
        let self_pid = std::process::id();
        let read_req = format!(
            "GET /api/v1/memory/read?pid={self_pid}&addr=0x{ptr:X}&len=8 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );
        let read_resp = http_req(&api.addr, &read_req);
        assert!(read_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(read_resp.contains("\"bytes_read\":8"));
        assert!(read_resp.contains("EF BE AD DE BE BA FE CA"));

        let cmd_body = r#"{"cmd":"help"}"#;
        let post_cmd = format!(
            "POST /api/v1/command HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            cmd_body.len(),
            cmd_body
        );
        let cmd_resp = http_req(&api.addr, &post_cmd);
        assert!(cmd_resp.starts_with("HTTP/1.1 200 OK"));
        let received = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(received, EngineCommand::RunConsoleCommand(ref s) if s == "help"));

        api.stop();
    }
}

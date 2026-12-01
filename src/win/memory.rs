use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::PathBuf;
use std::ptr::null_mut;
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FlushInstructionCache, ReadProcessMemory, WriteProcessMemory,
};
use windows_sys::Win32::System::Memory::{
    VirtualProtectEx, VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_IMAGE, MEM_MAPPED,
    MEM_PRIVATE, MEM_RESERVE, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY,
};
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumDeviceDrivers, K32EnumProcessModulesEx, K32GetDeviceDriverBaseNameW,
    K32GetDeviceDriverFileNameW, K32GetModuleBaseNameW, K32GetModuleInformation,
    LIST_MODULES_64BIT, MODULEINFO,
};

use crate::model::{ExportEntry, MemoryHit, MemoryRegion, ModuleEntry, SearchQuery};
use crate::win::wide_to_string;

pub fn read_process_memory(handle: HANDLE, addr: u64, buf: &mut [u8]) -> usize {
    if handle.is_null() || buf.is_empty() || addr == 0 {
        return 0;
    }
    let mut read_len: usize = 0;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            addr as *const _,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            &mut read_len,
        )
    };
    if ok != 0 && read_len > 0 {
        return read_len;
    }

    // If the buffer crossed an unmapped page boundary, retry up to the next 4K page boundary.
    let page_rem = (0x1000 - (addr & 0xFFF)) as usize;
    let partial = page_rem.min(buf.len());
    if partial > 0 && partial < buf.len() {
        let mut partial_read: usize = 0;
        let ok2 = unsafe {
            ReadProcessMemory(
                handle,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                partial,
                &mut partial_read,
            )
        };
        if ok2 != 0 {
            return partial_read;
        }
    }
    0
}

fn read_u16_mem(handle: HANDLE, addr: u64) -> Option<u16> {
    let mut b = [0u8; 2];
    if read_process_memory(handle, addr, &mut b) == 2 {
        Some(u16::from_le_bytes(b))
    } else {
        None
    }
}

fn read_u32_mem(handle: HANDLE, addr: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    if read_process_memory(handle, addr, &mut b) == 4 {
        Some(u32::from_le_bytes(b))
    } else {
        None
    }
}

fn read_cstr_mem(handle: HANDLE, addr: u64, max_len: usize) -> Option<String> {
    let mut buf = vec![0u8; max_len];
    let n = read_process_memory(handle, addr, &mut buf);
    if n == 0 {
        return None;
    }
    let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

#[derive(Clone)]
struct CachedModule {
    base: u64,
    size: u64,
    name: String,
    exports_loaded: bool,
    exports: Vec<(u32, String)>,
}

pub struct SymbolCache {
    pid: u32,
    modules: Vec<CachedModule>,
    refresh_counter: u32,
}

impl SymbolCache {
    pub fn new() -> Self {
        Self {
            pid: 0,
            modules: Vec::new(),
            refresh_counter: 0,
        }
    }

    #[allow(dead_code)]
    pub fn invalidate(&mut self) {
        self.pid = 0;
        self.modules.clear();
        self.refresh_counter = 0;
    }

    pub fn ensure_loaded(&mut self, handle: HANDLE, pid: u32) {
        self.refresh_counter = self.refresh_counter.wrapping_add(1);
        if self.pid == pid && !self.modules.is_empty() && (self.refresh_counter % 120) != 0 {
            return;
        }
        self.pid = pid;
        let existing_exports: HashMap<(u64, String), Vec<(u32, String)>> = self
            .modules
            .drain(..)
            .filter(|m| m.exports_loaded)
            .map(|m| ((m.base, m.name), m.exports))
            .collect();

        let mut mods = [null_mut(); 512];
        let mut needed: u32 = 0;
        let ok = unsafe {
            K32EnumProcessModulesEx(
                handle,
                mods.as_mut_ptr(),
                std::mem::size_of_val(&mods) as u32,
                &mut needed,
                LIST_MODULES_64BIT,
            )
        };
        if ok == 0 {
            return;
        }

        let count = ((needed as usize) / std::mem::size_of::<usize>()).min(mods.len());
        for &hmod in &mods[..count] {
            if hmod.is_null() {
                continue;
            }
            let mut info: MODULEINFO = unsafe { std::mem::zeroed() };
            if unsafe {
                K32GetModuleInformation(
                    handle,
                    hmod,
                    &mut info,
                    std::mem::size_of::<MODULEINFO>() as u32,
                )
            } == 0
            {
                continue;
            }
            let mut name_buf = [0u16; 260];
            let len = unsafe {
                K32GetModuleBaseNameW(handle, hmod, name_buf.as_mut_ptr(), name_buf.len() as u32)
            };
            let name = if len > 0 {
                wide_to_string(&name_buf[..len as usize])
            } else {
                format!("mod_{:X}", info.lpBaseOfDll as u64)
            };

            let base = info.lpBaseOfDll as u64;
            let key = (base, name.clone());
            let (exports_loaded, exports) = if let Some(prev) = existing_exports.get(&key) {
                (true, prev.clone())
            } else {
                (false, Vec::new())
            };

            self.modules.push(CachedModule {
                base,
                size: info.SizeOfImage as u64,
                name,
                exports_loaded,
                exports,
            });
        }
        self.modules.sort_by_key(|m| m.base);
    }

    pub fn resolve(&mut self, handle: HANDLE, pid: u32, addr: u64) -> Option<String> {
        self.ensure_loaded(handle, pid);
        let idx = self
            .modules
            .iter()
            .position(|m| addr >= m.base && addr < m.base.saturating_add(m.size))?;

        if !self.modules[idx].exports_loaded {
            let base = self.modules[idx].base;
            let exports = parse_remote_pe_exports(handle, base);
            self.modules[idx].exports = exports;
            self.modules[idx].exports_loaded = true;
        }

        let m = &self.modules[idx];
        let rva = (addr - m.base) as u32;
        let mod_short = m
            .name
            .strip_suffix(".dll")
            .or_else(|| m.name.strip_suffix(".DLL"))
            .or_else(|| m.name.strip_suffix(".exe"))
            .or_else(|| m.name.strip_suffix(".EXE"))
            .unwrap_or(&m.name);

        if !m.exports.is_empty() {
            let pos = m.exports.partition_point(|(er, _)| *er <= rva);
            if pos > 0 {
                let (er, ename) = &m.exports[pos - 1];
                let off = rva - *er;
                if off < 0x4000 {
                    if off == 0 {
                        return Some(format!("{mod_short}!{ename}"));
                    } else {
                        return Some(format!("{mod_short}!{ename}+0x{off:X}"));
                    }
                }
            }
        }

        Some(format!("{mod_short}+0x{rva:X}"))
    }

    pub fn list_modules(&mut self, handle: HANDLE, pid: u32) -> Vec<ModuleEntry> {
        self.ensure_loaded(handle, pid);
        let mut out: Vec<ModuleEntry> = self
            .modules
            .iter()
            .map(|m| ModuleEntry {
                name: m.name.clone(),
                base: m.base,
                size: m.size,
            })
            .collect();
        out.sort_by(|a, b| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        });
        out
    }

    pub fn list_exports(
        &mut self,
        handle: HANDLE,
        pid: u32,
        module_name: &str,
        filter: &str,
    ) -> Vec<ExportEntry> {
        self.ensure_loaded(handle, pid);
        let q_mod = module_name.to_ascii_lowercase();
        let Some(idx) = self.modules.iter().position(|m| {
            let lower = m.name.to_ascii_lowercase();
            lower == q_mod
                || lower
                    .strip_suffix(".dll")
                    .or_else(|| lower.strip_suffix(".exe"))
                    == Some(q_mod.as_str())
        }) else {
            return Vec::new();
        };

        if !self.modules[idx].exports_loaded {
            let base = self.modules[idx].base;
            self.modules[idx].exports = parse_remote_pe_exports(handle, base);
            self.modules[idx].exports_loaded = true;
        }

        let m = &self.modules[idx];
        let f_low = filter.to_ascii_lowercase();
        m.exports
            .iter()
            .filter(|(_, name)| f_low.is_empty() || name.to_ascii_lowercase().contains(&f_low))
            .take(500)
            .map(|&(rva, ref name)| ExportEntry {
                name: name.clone(),
                address: m.base.saturating_add(rva as u64),
                rva,
            })
            .collect()
    }

    pub fn resolve_name_to_addr(&mut self, handle: HANDLE, pid: u32, spec: &str) -> Option<u64> {
        self.ensure_loaded(handle, pid);
        let trimmed = spec.trim();
        if let Some((mod_part, fn_part)) = trimmed.split_once('!') {
            let q_mod = mod_part.trim().to_ascii_lowercase();
            let q_fn = fn_part.trim().to_ascii_lowercase();
            let idx = self.modules.iter().position(|m| {
                let lower = m.name.to_ascii_lowercase();
                let short = lower
                    .strip_suffix(".dll")
                    .or_else(|| lower.strip_suffix(".exe"))
                    .unwrap_or(&lower);
                lower == q_mod || short == q_mod
            })?;
            if !self.modules[idx].exports_loaded {
                let base = self.modules[idx].base;
                self.modules[idx].exports = parse_remote_pe_exports(handle, base);
                self.modules[idx].exports_loaded = true;
            }
            let m = &self.modules[idx];
            if let Some(&(rva, _)) = m
                .exports
                .iter()
                .find(|(_, name)| name.to_ascii_lowercase() == q_fn)
                .or_else(|| {
                    m.exports
                        .iter()
                        .find(|(_, name)| name.to_ascii_lowercase().contains(&q_fn))
                })
            {
                return Some(m.base.saturating_add(rva as u64));
            }
            None
        } else {
            let q_mod = trimmed.to_ascii_lowercase();
            self.modules
                .iter()
                .find(|m| {
                    let lower = m.name.to_ascii_lowercase();
                    let short = lower
                        .strip_suffix(".dll")
                        .or_else(|| lower.strip_suffix(".exe"))
                        .unwrap_or(&lower);
                    lower == q_mod || short == q_mod
                })
                .map(|m| m.base)
        }
    }
}

pub fn write_process_bytes_with_protect(
    handle: HANDLE,
    addr: u64,
    bytes: &[u8],
) -> Result<usize, String> {
    if handle.is_null() || addr == 0 {
        return Err("Invalid process handle or address".to_string());
    }
    if bytes.is_empty() {
        return Err("No bytes provided to write".to_string());
    }

    let mut old_prot: u32 = 0;
    let prot_ok = unsafe {
        VirtualProtectEx(
            handle,
            addr as *const _,
            bytes.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old_prot,
        )
    };
    if prot_ok == 0 {
        return Err(format!(
            "VirtualProtectEx(0x{addr:X}) failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    let mut written: usize = 0;
    let write_ok = unsafe {
        WriteProcessMemory(
            handle,
            addr as *mut _,
            bytes.as_ptr() as *const _,
            bytes.len(),
            &mut written,
        )
    };

    let mut dummy_prot: u32 = 0;
    unsafe {
        VirtualProtectEx(
            handle,
            addr as *const _,
            bytes.len(),
            old_prot,
            &mut dummy_prot,
        );
        FlushInstructionCache(handle, addr as *const _, bytes.len());
    }

    if write_ok == 0 || written == 0 {
        return Err(format!(
            "WriteProcessMemory(0x{addr:X}) failed (Win32 error {})",
            unsafe { GetLastError() }
        ));
    }

    Ok(written)
}

pub fn write_process_byte_with_protect(handle: HANDLE, addr: u64, byte: u8) -> Result<u8, String> {
    let mut orig = [0u8; 1];
    if read_process_memory(handle, addr, &mut orig) != 1 {
        return Err(format!("Cannot read memory at 0x{addr:X}"));
    }
    let _ = write_process_bytes_with_protect(handle, addr, &[byte])?;
    Ok(orig[0])
}

fn format_protect(p: u32) -> (String, bool, bool, bool) {
    let guarded = (p & PAGE_GUARD) != 0;
    let base = p & 0xFF;
    let (label, r, w, x) = match base {
        PAGE_NOACCESS => ("NOACCESS", false, false, false),
        PAGE_READONLY => ("R", true, false, false),
        PAGE_READWRITE => ("RW", true, true, false),
        PAGE_WRITECOPY => ("WC", true, true, false),
        PAGE_EXECUTE => ("X", false, false, true),
        PAGE_EXECUTE_READ => ("RX", true, false, true),
        PAGE_EXECUTE_READWRITE => ("RWX", true, true, true),
        PAGE_EXECUTE_WRITECOPY => ("WCX", true, true, true),
        _ => ("OTHER", false, false, false),
    };
    if guarded {
        (format!("{label}+G"), false, false, false)
    } else {
        (label.to_string(), r, w, x)
    }
}

pub fn enumerate_memory_regions(
    handle: HANDLE,
    sym_cache: &mut SymbolCache,
    pid: u32,
) -> Vec<MemoryRegion> {
    if handle.is_null() {
        return Vec::new();
    }
    let modules = sym_cache.list_modules(handle, pid);
    let mut out = Vec::new();
    let mut addr: u64 = 0x10000;
    let max_addr: u64 = 0x0000_7FFF_FFFF_0000;

    while addr < max_addr {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let res = unsafe {
            VirtualQueryEx(
                handle,
                addr as *const _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if res == 0 {
            break;
        }
        let region_base = mbi.BaseAddress as u64;
        let region_size = mbi.RegionSize as u64;
        let next_addr = region_base.saturating_add(region_size.max(0x1000));

        if mbi.State == MEM_COMMIT || mbi.State == MEM_RESERVE {
            let state = if mbi.State == MEM_COMMIT {
                "COMMIT"
            } else {
                "RESERVE"
            }
            .to_string();
            let region_type = match mbi.Type {
                MEM_IMAGE => "IMAGE",
                MEM_MAPPED => "MAPPED",
                MEM_PRIVATE => "PRIVATE",
                _ => "OTHER",
            }
            .to_string();
            let (protect, readable, writable, executable) = if mbi.State == MEM_COMMIT {
                format_protect(mbi.Protect)
            } else {
                ("RESV".to_string(), false, false, false)
            };
            let module = modules
                .iter()
                .find(|m| region_base >= m.base && region_base < m.base.saturating_add(m.size))
                .map(|m| m.name.clone());

            out.push(MemoryRegion {
                base: region_base,
                size: region_size,
                state,
                region_type,
                protect,
                readable,
                writable,
                executable,
                module,
            });
            if out.len() >= 8192 {
                break;
            }
        }

        if next_addr <= addr {
            break;
        }
        addr = next_addr;
    }

    out
}

pub fn default_dumps_dir() -> PathBuf {
    let base = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("Documents").join("AssemView").join("dumps")
}

pub fn default_snapshots_dir() -> PathBuf {
    let base = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("Documents").join("AssemView").join("snapshots")
}

pub fn dump_memory_region(
    handle: HANDLE,
    pid: u32,
    proc_name: &str,
    base: u64,
    len: usize,
    out_path: Option<&str>,
) -> Result<(String, usize), String> {
    if handle.is_null() || base == 0 {
        return Err("Invalid target handle or base address".to_string());
    }
    if len == 0 {
        return Err("Dump length must be greater than 0".to_string());
    }

    let capped_len = len.min(64 * 1024 * 1024);
    let mut out_bytes = Vec::with_capacity(capped_len);
    let mut total_readable = 0usize;
    let mut offset = 0usize;
    let mut chunk = vec![0u8; 64 * 1024];

    while offset < capped_len {
        let want = (capped_len - offset).min(chunk.len());
        chunk[..want].fill(0);
        let n = read_process_memory(
            handle,
            base.saturating_add(offset as u64),
            &mut chunk[..want],
        );
        total_readable += n;
        out_bytes.extend_from_slice(&chunk[..want]);
        offset += want;
    }

    if total_readable == 0 {
        return Err(format!("No readable memory at 0x{base:X}"));
    }

    let path = match out_path {
        Some(p) if !p.trim().is_empty() => PathBuf::from(p.trim()),
        _ => {
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let safe_name: String = proc_name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            default_dumps_dir().join(format!("{safe_name}_{pid}_0x{base:X}_{ts}.bin"))
        }
    };

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create dump directory: {e}"))?;
    }
    std::fs::write(&path, &out_bytes).map_err(|e| format!("Failed to write dump: {e}"))?;

    let meta_path = PathBuf::from(format!("{}.json", path.display()));
    let meta = serde_json::json!({
        "pid": pid,
        "process_name": proc_name,
        "base_addr": format!("0x{base:016X}"),
        "requested_bytes": capped_len,
        "readable_bytes": total_readable,
        "bin_file": path.display().to_string(),
    });
    let _ = std::fs::write(
        meta_path,
        serde_json::to_string_pretty(&meta).unwrap_or_default(),
    );

    Ok((path.display().to_string(), total_readable))
}

pub fn read_pointer_chain(handle: HANDLE, base: u64, offsets: &[i64]) -> Result<u64, String> {
    if handle.is_null() || base == 0 {
        return Err("Invalid process handle or base address".to_string());
    }
    let mut cur = base;
    for (idx, &off) in offsets.iter().enumerate() {
        let mut buf = [0u8; 8];
        let n = read_process_memory(handle, cur, &mut buf);
        if n != 8 {
            return Err(format!(
                "Pointer chain read failed at hop {idx} (0x{cur:X})"
            ));
        }
        let ptr = u64::from_le_bytes(buf);
        cur = ptr.wrapping_add(off as u64);
        if cur < 0x1000 {
            return Err(format!(
                "Null/invalid pointer at hop {idx}: 0x{ptr:X} + {off}"
            ));
        }
    }
    Ok(cur)
}

pub fn search_process_memory(
    handle: HANDLE,
    query: &SearchQuery,
    sym_cache: &mut SymbolCache,
    pid: u32,
    max_hits: usize,
) -> Vec<MemoryHit> {
    if handle.is_null() || max_hits == 0 {
        return Vec::new();
    }

    let pattern: Vec<Option<u8>> = match query {
        SearchQuery::Ascii(s) => s.as_bytes().iter().map(|&b| Some(b)).collect(),
        SearchQuery::Utf16(s) => s
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .map(Some)
            .collect(),
        SearchQuery::HexPattern(p) => p.clone(),
    };

    if pattern.is_empty() {
        return Vec::new();
    }

    let mut hits = Vec::new();
    let mut addr: u64 = 0x10000;
    let max_addr: u64 = 0x0000_7FFF_FFFF_0000;
    let mut total_scanned: usize = 0;
    const MAX_TOTAL_SCAN: usize = 64 * 1024 * 1024;
    const MAX_REGION_SCAN: usize = 4 * 1024 * 1024;

    while addr < max_addr && total_scanned < MAX_TOTAL_SCAN && hits.len() < max_hits {
        let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
        let res = unsafe {
            VirtualQueryEx(
                handle,
                addr as *const _,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if res == 0 || mbi.RegionSize == 0 {
            break;
        }

        let region_base = mbi.BaseAddress as u64;
        let region_size = mbi.RegionSize;
        let next_addr = region_base.saturating_add(region_size as u64);

        let readable = mbi.State == MEM_COMMIT
            && (mbi.Protect & PAGE_NOACCESS) == 0
            && (mbi.Protect & PAGE_GUARD) == 0;

        if readable {
            let to_read = region_size
                .min(MAX_REGION_SCAN)
                .min(MAX_TOTAL_SCAN.saturating_sub(total_scanned));
            if to_read >= pattern.len() {
                let mut buf = vec![0u8; to_read];
                let n = read_process_memory(handle, region_base, &mut buf);
                total_scanned += n;
                if n >= pattern.len() {
                    let end = n - pattern.len() + 1;
                    let mut i = 0;
                    while i < end && hits.len() < max_hits {
                        let matched = pattern
                            .iter()
                            .enumerate()
                            .all(|(j, opt)| opt.map(|b| buf[i + j] == b).unwrap_or(true));
                        if matched {
                            let hit_addr = region_base + i as u64;
                            let preview_end = (i + 32).min(n);
                            let preview: String = buf[i..preview_end]
                                .iter()
                                .map(|&b| {
                                    if (0x20..=0x7E).contains(&b) {
                                        b as char
                                    } else {
                                        '.'
                                    }
                                })
                                .collect();
                            let module = sym_cache.resolve(handle, pid, hit_addr);
                            hits.push(MemoryHit {
                                address: hit_addr,
                                preview,
                                module,
                            });
                            i += pattern.len().max(1);
                        } else {
                            i += 1;
                        }
                    }
                }
            }
        }

        if next_addr <= addr {
            break;
        }
        addr = next_addr;
    }

    hits
}

fn parse_remote_pe_exports(handle: HANDLE, base: u64) -> Vec<(u32, String)> {
    let Some(dos_magic) = read_u16_mem(handle, base) else {
        return Vec::new();
    };
    if dos_magic != 0x5A4D {
        return Vec::new();
    }
    let Some(e_lfanew) = read_u32_mem(handle, base + 0x3C) else {
        return Vec::new();
    };
    if e_lfanew > 0x1000 {
        return Vec::new();
    }

    let nt = base + e_lfanew as u64;
    let Some(pe_sig) = read_u32_mem(handle, nt) else {
        return Vec::new();
    };
    if pe_sig != 0x0000_4550 {
        return Vec::new();
    }

    let opt = nt + 24;
    let Some(opt_magic) = read_u16_mem(handle, opt) else {
        return Vec::new();
    };
    let data_dir_off = match opt_magic {
        0x020B => 112u64, // PE32+
        0x010B => 96u64,  // PE32
        _ => return Vec::new(),
    };

    let Some(exp_rva) = read_u32_mem(handle, opt + data_dir_off) else {
        return Vec::new();
    };
    let Some(exp_size) = read_u32_mem(handle, opt + data_dir_off + 4) else {
        return Vec::new();
    };
    if exp_rva == 0 || exp_size == 0 {
        return Vec::new();
    }

    let exp = base + exp_rva as u64;
    let mut header = [0u8; 40];
    if read_process_memory(handle, exp, &mut header) < 40 {
        return Vec::new();
    }

    let num_names = u32::from_le_bytes(header[24..28].try_into().unwrap()) as usize;
    let addr_funcs_rva = u32::from_le_bytes(header[28..32].try_into().unwrap());
    let addr_names_rva = u32::from_le_bytes(header[32..36].try_into().unwrap());
    let addr_ords_rva = u32::from_le_bytes(header[36..40].try_into().unwrap());

    let count = num_names.min(16384);
    if count == 0 || addr_funcs_rva == 0 || addr_names_rva == 0 || addr_ords_rva == 0 {
        return Vec::new();
    }

    let mut name_rvas_bytes = vec![0u8; count * 4];
    let mut ord_bytes = vec![0u8; count * 2];
    if read_process_memory(handle, base + addr_names_rva as u64, &mut name_rvas_bytes) < count * 4 {
        return Vec::new();
    }
    if read_process_memory(handle, base + addr_ords_rva as u64, &mut ord_bytes) < count * 2 {
        return Vec::new();
    }

    let mut max_ord = 0usize;
    for i in 0..count {
        let ord = u16::from_le_bytes([ord_bytes[i * 2], ord_bytes[i * 2 + 1]]) as usize;
        if ord > max_ord && ord < 32768 {
            max_ord = ord;
        }
    }
    let func_table_len = (max_ord + 1).min(32768);
    let mut func_bytes = vec![0u8; func_table_len * 4];
    if read_process_memory(handle, base + addr_funcs_rva as u64, &mut func_bytes)
        < func_table_len * 4
    {
        return Vec::new();
    }

    let mut exports = Vec::with_capacity(count);
    for i in 0..count {
        let name_rva = u32::from_le_bytes(name_rvas_bytes[i * 4..i * 4 + 4].try_into().unwrap());
        let ord = u16::from_le_bytes([ord_bytes[i * 2], ord_bytes[i * 2 + 1]]) as usize;
        if ord >= func_table_len {
            continue;
        }
        let fn_rva = u32::from_le_bytes(func_bytes[ord * 4..ord * 4 + 4].try_into().unwrap());
        // Skip forwarder exports that point inside the export directory itself.
        if fn_rva >= exp_rva && fn_rva < exp_rva.saturating_add(exp_size) {
            continue;
        }
        if let Some(name) = read_cstr_mem(handle, base + name_rva as u64, 96) {
            if !name.is_empty() {
                exports.push((fn_rva, name));
            }
        }
    }
    exports.sort_by_key(|(rva, _)| *rva);
    exports.dedup_by_key(|(rva, _)| *rva);
    exports
}

struct KernelSection {
    va: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

struct KernelDriver {
    base: u64,
    size: u64,
    name: String,
    disk_path: String,
    parsed: bool,
    sections: Vec<KernelSection>,
    exports: Vec<(u32, String)>,
}

/// Resolves kernel-mode RIPs (`>= 0xFFFF800000000000`) and reads machine bytes from on-disk driver images.
pub struct KernelSymbolCache {
    drivers: Vec<KernelDriver>,
    loaded: bool,
}

impl KernelSymbolCache {
    pub fn new() -> Self {
        Self {
            drivers: Vec::new(),
            loaded: false,
        }
    }

    pub fn ensure_loaded(&mut self) {
        if self.loaded {
            return;
        }
        self.loaded = true;

        let mut addrs = [null_mut(); 1024];
        let mut needed: u32 = 0;
        let ok = unsafe {
            K32EnumDeviceDrivers(
                addrs.as_mut_ptr(),
                std::mem::size_of_val(&addrs) as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return;
        }
        let count = ((needed as usize) / std::mem::size_of::<usize>()).min(addrs.len());
        let mut raw_drivers: Vec<(u64, String, String)> = Vec::with_capacity(count);
        for &drv in &addrs[..count] {
            if drv.is_null() {
                continue;
            }
            let mut bname = [0u16; 260];
            let mut fname = [0u16; 520];
            let bn_len =
                unsafe { K32GetDeviceDriverBaseNameW(drv, bname.as_mut_ptr(), bname.len() as u32) };
            let fn_len =
                unsafe { K32GetDeviceDriverFileNameW(drv, fname.as_mut_ptr(), fname.len() as u32) };
            let name = if bn_len > 0 {
                wide_to_string(&bname[..bn_len as usize])
            } else {
                format!("drv_{:X}", drv as u64)
            };
            let raw_path = if fn_len > 0 {
                wide_to_string(&fname[..fn_len as usize])
            } else {
                String::new()
            };
            let disk_path = normalize_kernel_path(&raw_path);
            raw_drivers.push((drv as u64, name, disk_path));
        }

        raw_drivers.sort_by_key(|(b, _, _)| *b);
        for i in 0..raw_drivers.len() {
            let (base, ref name, ref disk_path) = raw_drivers[i];
            let next_base = raw_drivers
                .get(i + 1)
                .map(|x| x.0)
                .unwrap_or(base.saturating_add(0x0100_0000));
            let est_size = next_base.saturating_sub(base).min(0x0200_0000);
            self.drivers.push(KernelDriver {
                base,
                size: est_size,
                name: name.clone(),
                disk_path: disk_path.clone(),
                parsed: false,
                sections: Vec::new(),
                exports: Vec::new(),
            });
        }
    }

    fn ensure_driver_parsed(&mut self, idx: usize) {
        if self.drivers[idx].parsed {
            return;
        }
        self.drivers[idx].parsed = true;
        let path = self.drivers[idx].disk_path.clone();
        if path.is_empty() {
            return;
        }
        if let Some((size_of_image, sections, exports)) = parse_disk_pe(&path) {
            if size_of_image > 0 {
                self.drivers[idx].size = size_of_image as u64;
            }
            self.drivers[idx].sections = sections;
            self.drivers[idx].exports = exports;
        }
    }

    pub fn resolve_and_read(&mut self, addr: u64, out_buf: &mut [u8]) -> (Option<String>, usize) {
        self.ensure_loaded();
        let Some(idx) = self
            .drivers
            .iter()
            .position(|d| addr >= d.base && addr < d.base.saturating_add(d.size))
        else {
            return (None, 0);
        };

        self.ensure_driver_parsed(idx);
        let d = &self.drivers[idx];
        let rva = (addr - d.base) as u32;
        let short_name = d
            .name
            .strip_suffix(".sys")
            .or_else(|| d.name.strip_suffix(".exe"))
            .unwrap_or(&d.name);

        let sym = if !d.exports.is_empty() {
            let pos = d.exports.partition_point(|(er, _)| *er <= rva);
            if pos > 0 {
                let (er, ename) = &d.exports[pos - 1];
                let off = rva - *er;
                if off < 0x8000 {
                    if off == 0 {
                        Some(format!("{short_name}!{ename}"))
                    } else {
                        Some(format!("{short_name}!{ename}+0x{off:X}"))
                    }
                } else {
                    Some(format!("{short_name}+0x{rva:X}"))
                }
            } else {
                Some(format!("{short_name}+0x{rva:X}"))
            }
        } else {
            Some(format!("{short_name}+0x{rva:X}"))
        };

        let mut bytes_read = 0;
        if !out_buf.is_empty() && !d.disk_path.is_empty() {
            if let Some(file_off) = rva_to_file_offset(&d.sections, rva) {
                if let Ok(mut f) = File::open(&d.disk_path) {
                    if f.seek(SeekFrom::Start(file_off as u64)).is_ok() {
                        bytes_read = f.read(out_buf).unwrap_or(0);
                    }
                }
            }
        }

        (sym, bytes_read)
    }
}

fn normalize_kernel_path(raw: &str) -> String {
    let win_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    if let Some(rest) = raw.strip_prefix("\\SystemRoot\\") {
        format!("{win_root}\\{rest}")
    } else if let Some(rest) = raw.strip_prefix("\\??\\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

fn rva_to_file_offset(sections: &[KernelSection], rva: u32) -> Option<u32> {
    for s in sections {
        let span = s.vsize.max(s.raw_size);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            let off_in_sec = rva - s.va;
            if off_in_sec < s.raw_size {
                return Some(s.raw_ptr.saturating_add(off_in_sec));
            }
        }
    }
    None
}

fn parse_disk_pe(path: &str) -> Option<(u32, Vec<KernelSection>, Vec<(u32, String)>)> {
    let mut f = File::open(path).ok()?;
    let mut hdr = vec![0u8; 4096];
    let n = f.read(&mut hdr).ok()?;
    if n < 0x100 || hdr[0..2] != [0x4D, 0x5A] {
        return None;
    }
    let e_lfanew = u32::from_le_bytes(hdr[0x3C..0x40].try_into().ok()?) as usize;
    if e_lfanew + 24 > n || hdr[e_lfanew..e_lfanew + 4] != [0x50, 0x45, 0x00, 0x00] {
        return None;
    }
    let num_sections =
        u16::from_le_bytes(hdr[e_lfanew + 6..e_lfanew + 8].try_into().ok()?) as usize;
    let opt_size = u16::from_le_bytes(hdr[e_lfanew + 20..e_lfanew + 22].try_into().ok()?) as usize;
    let opt = e_lfanew + 24;
    if opt + opt_size > n {
        return None;
    }
    let opt_magic = u16::from_le_bytes(hdr[opt..opt + 2].try_into().ok()?);
    let size_of_image = u32::from_le_bytes(hdr[opt + 56..opt + 60].try_into().ok()?);

    let data_dir_off = match opt_magic {
        0x020B => opt + 112,
        0x010B => opt + 96,
        _ => return None,
    };
    let (exp_rva, exp_size) = if data_dir_off + 8 <= opt + opt_size {
        (
            u32::from_le_bytes(hdr[data_dir_off..data_dir_off + 4].try_into().ok()?),
            u32::from_le_bytes(hdr[data_dir_off + 4..data_dir_off + 8].try_into().ok()?),
        )
    } else {
        (0, 0)
    };

    let sec_start = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sec_start + i * 40;
        if off + 40 > n {
            break;
        }
        let vsize = u32::from_le_bytes(hdr[off + 8..off + 12].try_into().ok()?);
        let va = u32::from_le_bytes(hdr[off + 12..off + 16].try_into().ok()?);
        let raw_size = u32::from_le_bytes(hdr[off + 16..off + 20].try_into().ok()?);
        let raw_ptr = u32::from_le_bytes(hdr[off + 20..off + 24].try_into().ok()?);
        sections.push(KernelSection {
            va,
            vsize,
            raw_ptr,
            raw_size,
        });
    }

    let mut exports = Vec::new();
    if exp_rva != 0 && exp_size != 0 {
        if let Some(exp_off) = rva_to_file_offset(&sections, exp_rva) {
            let mut ebuf = [0u8; 40];
            if f.seek(SeekFrom::Start(exp_off as u64)).is_ok() && f.read_exact(&mut ebuf).is_ok() {
                let num_names = u32::from_le_bytes(ebuf[24..28].try_into().unwrap()) as usize;
                let addr_funcs_rva = u32::from_le_bytes(ebuf[28..32].try_into().unwrap());
                let addr_names_rva = u32::from_le_bytes(ebuf[32..36].try_into().unwrap());
                let addr_ords_rva = u32::from_le_bytes(ebuf[36..40].try_into().unwrap());
                let count = num_names.min(16384);

                if count > 0 {
                    if let (Some(fn_off), Some(nm_off), Some(or_off)) = (
                        rva_to_file_offset(&sections, addr_funcs_rva),
                        rva_to_file_offset(&sections, addr_names_rva),
                        rva_to_file_offset(&sections, addr_ords_rva),
                    ) {
                        let mut nm_bytes = vec![0u8; count * 4];
                        let mut or_bytes = vec![0u8; count * 2];
                        let _ = f.seek(SeekFrom::Start(nm_off as u64));
                        let ok_nm = f.read_exact(&mut nm_bytes).is_ok();
                        let _ = f.seek(SeekFrom::Start(or_off as u64));
                        let ok_or = f.read_exact(&mut or_bytes).is_ok();

                        if ok_nm && ok_or {
                            let max_ord = (0..count)
                                .map(|i| {
                                    u16::from_le_bytes([or_bytes[i * 2], or_bytes[i * 2 + 1]])
                                        as usize
                                })
                                .filter(|&o| o < 32768)
                                .max()
                                .unwrap_or(0);
                            let flen = (max_ord + 1).min(32768);
                            let mut fn_bytes = vec![0u8; flen * 4];
                            let _ = f.seek(SeekFrom::Start(fn_off as u64));
                            if f.read_exact(&mut fn_bytes).is_ok() {
                                for i in 0..count {
                                    let ord =
                                        u16::from_le_bytes([or_bytes[i * 2], or_bytes[i * 2 + 1]])
                                            as usize;
                                    if ord >= flen {
                                        continue;
                                    }
                                    let fn_rva = u32::from_le_bytes(
                                        fn_bytes[ord * 4..ord * 4 + 4].try_into().unwrap(),
                                    );
                                    if fn_rva >= exp_rva
                                        && fn_rva < exp_rva.saturating_add(exp_size)
                                    {
                                        continue;
                                    }
                                    let name_rva = u32::from_le_bytes(
                                        nm_bytes[i * 4..i * 4 + 4].try_into().unwrap(),
                                    );
                                    if let Some(sname_off) = rva_to_file_offset(&sections, name_rva)
                                    {
                                        let mut nb = [0u8; 96];
                                        if f.seek(SeekFrom::Start(sname_off as u64)).is_ok() {
                                            if let Ok(rn) = f.read(&mut nb) {
                                                let end = nb[..rn]
                                                    .iter()
                                                    .position(|&c| c == 0)
                                                    .unwrap_or(rn);
                                                let s = String::from_utf8_lossy(&nb[..end])
                                                    .into_owned();
                                                if !s.is_empty() {
                                                    exports.push((fn_rva, s));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    exports.sort_by_key(|(r, _)| *r);
    exports.dedup_by_key(|(r, _)| *r);
    Some((size_of_image, sections, exports))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    #[test]
    fn resolves_ntdll_exports_in_self() {
        let mut cache = SymbolCache::new();
        let handle = unsafe { GetCurrentProcess() };
        let pid = std::process::id();
        cache.ensure_loaded(handle, pid);
        let ntdll = cache
            .modules
            .iter()
            .find(|m| m.name.eq_ignore_ascii_case("ntdll.dll"))
            .expect("ntdll.dll should be loaded");
        let sym = cache.resolve(handle, pid, ntdll.base + 0x1000);
        assert!(sym.is_some());

        let nt_close = cache.resolve_name_to_addr(handle, pid, "ntdll!NtClose");
        assert!(nt_close.is_some());

        let mods = cache.list_modules(handle, pid);
        assert!(!mods.is_empty());

        let marker = b"ASSEMVIEW_MEM_SCAN_TEST_MARKER_991";
        let hits = search_process_memory(
            handle,
            &SearchQuery::Ascii("ASSEMVIEW_MEM_SCAN_TEST_MARKER_991".to_string()),
            &mut cache,
            pid,
            8,
        );
        let _ = marker[0];
        assert!(!hits.is_empty());

        let regions = enumerate_memory_regions(handle, &mut cache, pid);
        assert!(!regions.is_empty());
        assert!(regions.iter().any(|r| r.executable && r.module.is_some()));

        let target_val: u64 = 0x1122_3344_5566_7788;
        let ptr_to_val: u64 = &target_val as *const u64 as u64;
        let ptr_base: u64 = &ptr_to_val as *const u64 as u64;
        let resolved = read_pointer_chain(handle, ptr_base, &[0]).expect("chain resolve");
        assert_eq!(resolved, ptr_to_val);

        let dump_path = std::env::temp_dir().join("assemview_test_dump.bin");
        let dump_str = dump_path.display().to_string();
        let (saved, read_n) =
            dump_memory_region(handle, pid, "self_test", ptr_to_val, 8, Some(&dump_str))
                .expect("dump_memory_region should succeed");
        assert_eq!(read_n, 8);
        assert_eq!(std::fs::read(&saved).unwrap().len(), 8);
        let _ = std::fs::remove_file(&saved);
        let _ = std::fs::remove_file(format!("{saved}.json"));
    }
}

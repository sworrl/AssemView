use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::ProcessStatus::{
    K32EnumDeviceDrivers, K32EnumProcessModulesEx, K32GetDeviceDriverBaseNameW,
    K32GetDeviceDriverFileNameW, K32GetModuleBaseNameW, K32GetModuleInformation,
    LIST_MODULES_64BIT, MODULEINFO,
};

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
    }
}

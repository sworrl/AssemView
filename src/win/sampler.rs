use windows_sys::Win32::Foundation::{GetLastError, HANDLE};
use windows_sys::Win32::System::Diagnostics::Debug::{
    GetThreadContext, CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_FLOATING_POINT_AMD64,
    CONTEXT_INTEGER_AMD64,
};
use windows_sys::Win32::System::Threading::{
    OpenThread, ResumeThread, SuspendThread, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION,
    THREAD_SUSPEND_RESUME,
};

use crate::disasm::disassemble_window;
use crate::model::{
    BranchArc, DecodedInsn, MemoryDump, MemoryTarget, Registers, StackSlot, SyntaxMode,
};
use crate::win::memory::{read_process_memory, SymbolCache};
use crate::win::SafeHandle;

#[repr(C, align(16))]
pub struct AlignedContext(pub CONTEXT);

impl AlignedContext {
    pub fn zeroed() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

struct SuspendGuard(HANDLE);

impl Drop for SuspendGuard {
    fn drop(&mut self) {
        unsafe {
            ResumeThread(self.0);
        }
    }
}

pub fn context_to_registers(ctx: &CONTEXT) -> Registers {
    let xmm = unsafe {
        let s = &ctx.Anonymous.Anonymous;
        [
            [s.Xmm0.Low, s.Xmm0.High as u64],
            [s.Xmm1.Low, s.Xmm1.High as u64],
            [s.Xmm2.Low, s.Xmm2.High as u64],
            [s.Xmm3.Low, s.Xmm3.High as u64],
            [s.Xmm4.Low, s.Xmm4.High as u64],
            [s.Xmm5.Low, s.Xmm5.High as u64],
            [s.Xmm6.Low, s.Xmm6.High as u64],
            [s.Xmm7.Low, s.Xmm7.High as u64],
        ]
    };

    Registers {
        rax: ctx.Rax,
        rbx: ctx.Rbx,
        rcx: ctx.Rcx,
        rdx: ctx.Rdx,
        rsi: ctx.Rsi,
        rdi: ctx.Rdi,
        rbp: ctx.Rbp,
        rsp: ctx.Rsp,
        r8: ctx.R8,
        r9: ctx.R9,
        r10: ctx.R10,
        r11: ctx.R11,
        r12: ctx.R12,
        r13: ctx.R13,
        r14: ctx.R14,
        r15: ctx.R15,
        rip: ctx.Rip,
        eflags: ctx.EFlags,
        xmm,
    }
}

pub fn capture_from_context(
    proc_handle: HANDLE,
    pid: u32,
    ctx: &CONTEXT,
    syntax: SyntaxMode,
    sym_cache: &mut SymbolCache,
    prev_stack: &[StackSlot],
    mem_target: &MemoryTarget,
    prev_mem: Option<&MemoryDump>,
    override_addr: Option<u64>,
) -> (
    Registers,
    Vec<DecodedInsn>,
    Vec<BranchArc>,
    Vec<StackSlot>,
    Option<String>,
    Option<MemoryDump>,
    Vec<String>,
) {
    let regs = context_to_registers(ctx);
    let rip = regs.rip;
    let disasm_center = override_addr.unwrap_or(rip);

    // Read code window around center: 64 bytes before + 128 bytes forward.
    let pre = disasm_center.min(64);
    let base_addr = disasm_center - pre;
    let mut code_buf = [0u8; 192];
    let mut read_len = read_process_memory(proc_handle, base_addr, &mut code_buf);
    let (actual_base, actual_len) = if read_len <= pre as usize {
        read_len = read_process_memory(proc_handle, disasm_center, &mut code_buf[..128]);
        (disasm_center, read_len)
    } else {
        (base_addr, read_len)
    };

    let (disasm, branch_arcs) = disassemble_window(
        &code_buf[..actual_len],
        actual_base,
        disasm_center,
        syntax,
        &mut |addr| sym_cache.resolve(proc_handle, pid, addr),
    );

    let current_symbol = sym_cache.resolve(proc_handle, pid, rip);
    let stack = read_stack_slots(proc_handle, pid, regs.rsp, sym_cache, prev_stack);
    let memory_dump = read_memory_dump(proc_handle, &regs, mem_target, prev_mem);
    let rip_insn = disasm.iter().find(|i| i.address == rip);
    let inline_derefs = build_inline_derefs(proc_handle, pid, &regs, rip_insn, sym_cache);

    (
        regs,
        disasm,
        branch_arcs,
        stack,
        current_symbol,
        memory_dump,
        inline_derefs,
    )
}

pub fn reg_value_by_name(regs: &Registers, name: &str) -> Option<u64> {
    match name.trim().to_ascii_uppercase().as_str() {
        "RAX" | "EAX" => Some(regs.rax),
        "RBX" | "EBX" => Some(regs.rbx),
        "RCX" | "ECX" => Some(regs.rcx),
        "RDX" | "EDX" => Some(regs.rdx),
        "RSI" | "ESI" => Some(regs.rsi),
        "RDI" | "EDI" => Some(regs.rdi),
        "RBP" | "EBP" => Some(regs.rbp),
        "RSP" | "ESP" => Some(regs.rsp),
        "R8" | "R8D" => Some(regs.r8),
        "R9" | "R9D" => Some(regs.r9),
        "R10" | "R10D" => Some(regs.r10),
        "R11" | "R11D" => Some(regs.r11),
        "R12" | "R12D" => Some(regs.r12),
        "R13" | "R13D" => Some(regs.r13),
        "R14" | "R14D" => Some(regs.r14),
        "R15" | "R15D" => Some(regs.r15),
        "RIP" => Some(regs.rip),
        _ => None,
    }
}

pub fn read_memory_dump(
    proc_handle: HANDLE,
    regs: &Registers,
    target: &MemoryTarget,
    prev: Option<&MemoryDump>,
) -> Option<MemoryDump> {
    let (base_addr, label) = match target {
        MemoryTarget::FollowRegister(reg) => {
            let addr = reg_value_by_name(regs, reg)?;
            (addr, format!("{reg} (0x{addr:016X})"))
        }
        MemoryTarget::FixedAddress(addr) => (*addr, format!("0x{addr:016X}")),
    };

    if base_addr < 0x10000 {
        return None;
    }

    let mut buf = vec![0u8; 256];
    let n = read_process_memory(proc_handle, base_addr, &mut buf);
    if n == 0 {
        return None;
    }
    buf.truncate(n);

    let prev_bytes = prev
        .filter(|p| p.base_addr == base_addr)
        .map(|p| p.bytes.clone())
        .unwrap_or_default();

    Some(MemoryDump {
        base_addr,
        bytes: buf,
        prev_bytes,
        label,
    })
}

pub fn build_inline_derefs(
    proc_handle: HANDLE,
    pid: u32,
    regs: &Registers,
    rip_insn: Option<&DecodedInsn>,
    sym_cache: &mut SymbolCache,
) -> Vec<String> {
    let Some(insn) = rip_insn else {
        return Vec::new();
    };
    let mut seen = Vec::new();
    let mut out = Vec::new();

    for rname in insn.regs_read.iter().chain(insn.regs_written.iter()) {
        let up = rname.trim().to_ascii_uppercase();
        if up == "RIP" || up == "EFLAGS" || up == "RFLAGS" || seen.contains(&up) {
            continue;
        }
        let Some(val) = reg_value_by_name(regs, &up) else {
            continue;
        };
        seen.push(up.clone());
        if !(0x10000..0x0000_7FFF_FFFF_FFFF).contains(&val) {
            continue;
        }

        if let Some(sym) = sym_cache.resolve(proc_handle, pid, val) {
            out.push(format!("{up} -> {sym}"));
        } else {
            let mut buf = [0u8; 64];
            let n = read_process_memory(proc_handle, val, &mut buf);
            if n >= 8 {
                if let Some(utf16_s) = try_decode_utf16_preview(&buf[..n]) {
                    out.push(format!("{up} -> L\"{utf16_s}\""));
                } else if let Some(ascii_s) = try_decode_ascii_preview(&buf[..n]) {
                    out.push(format!("{up} -> \"{ascii_s}\""));
                } else {
                    let qword = u64::from_le_bytes(buf[..8].try_into().unwrap());
                    out.push(format!("[{up}] = 0x{qword:016X}"));
                }
            }
        }
        if out.len() >= 4 {
            break;
        }
    }
    out
}

fn try_decode_utf16_preview(buf: &[u8]) -> Option<String> {
    let pairs = (buf.len() / 2).min(28);
    let mut u16s = Vec::with_capacity(pairs);
    for i in 0..pairs {
        let ch = u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]);
        if ch == 0 {
            break;
        }
        if !(0x20..=0x7E).contains(&ch) {
            return None;
        }
        u16s.push(ch);
    }
    if u16s.len() >= 4 {
        Some(String::from_utf16_lossy(&u16s))
    } else {
        None
    }
}

fn try_decode_ascii_preview(buf: &[u8]) -> Option<String> {
    let mut chars = Vec::new();
    for &b in buf.iter().take(36) {
        if b == 0 {
            break;
        }
        if !(0x20..=0x7E).contains(&b) {
            return None;
        }
        chars.push(b as char);
    }
    if chars.len() >= 4 {
        Some(chars.into_iter().collect())
    } else {
        None
    }
}

pub fn read_stack_slots(
    proc_handle: HANDLE,
    pid: u32,
    rsp: u64,
    sym_cache: &mut SymbolCache,
    prev_stack: &[StackSlot],
) -> Vec<StackSlot> {
    const SLOTS: usize = 18;
    let mut raw = [0u8; SLOTS * 8];
    let read_len = read_process_memory(proc_handle, rsp, &mut raw);
    let count = read_len / 8;
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let offset = i * 8;
        let addr = rsp.saturating_add(offset as u64);
        let value = u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap());
        let changed = prev_stack
            .iter()
            .find(|s| s.address == addr)
            .map(|s| s.value != value)
            .unwrap_or(false);

        let annotation = if value > 0x10000 {
            if let Some(sym) = sym_cache.resolve(proc_handle, pid, value) {
                Some(sym)
            } else {
                inline_ascii_preview(value)
            }
        } else {
            None
        };

        out.push(StackSlot {
            offset,
            address: addr,
            value,
            changed,
            annotation,
        });
    }
    out
}

fn inline_ascii_preview(v: u64) -> Option<String> {
    let bytes = v.to_le_bytes();
    let printable = bytes
        .iter()
        .filter(|&&b| (0x20..=0x7E).contains(&b))
        .count();
    if printable >= 5 {
        let s: String = bytes
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        Some(format!("\"{s}\""))
    } else {
        None
    }
}

pub struct SampleResult {
    pub regs: Registers,
    pub disasm: Vec<DecodedInsn>,
    pub branch_arcs: Vec<BranchArc>,
    pub stack: Vec<StackSlot>,
    pub current_symbol: Option<String>,
    pub memory_dump: Option<MemoryDump>,
    pub inline_derefs: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub fn sample_thread(
    proc_handle: HANDLE,
    pid: u32,
    tid: u32,
    syntax: SyntaxMode,
    sym_cache: &mut SymbolCache,
    prev_stack: &[StackSlot],
    mem_target: &MemoryTarget,
    prev_mem: Option<&MemoryDump>,
    override_addr: Option<u64>,
) -> Result<SampleResult, String> {
    unsafe {
        let th = OpenThread(
            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
            0,
            tid,
        );
        if th.is_null() {
            return Err(format!("OpenThread({tid}) failed (err {})", GetLastError()));
        }
        let _th_guard = SafeHandle(th);

        let prev_susp = SuspendThread(th);
        if prev_susp == u32::MAX {
            return Err(format!(
                "SuspendThread({tid}) failed (err {})",
                GetLastError()
            ));
        }
        let susp_guard = SuspendGuard(th);

        let mut ctx = AlignedContext::zeroed();
        ctx.0.ContextFlags =
            CONTEXT_CONTROL_AMD64 | CONTEXT_INTEGER_AMD64 | CONTEXT_FLOATING_POINT_AMD64;
        let ok = GetThreadContext(th, &mut ctx.0);
        drop(susp_guard);

        if ok == 0 {
            return Err(format!(
                "GetThreadContext({tid}) failed (err {})",
                GetLastError()
            ));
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

        Ok(SampleResult {
            regs,
            disasm,
            branch_arcs,
            stack,
            current_symbol,
            memory_dump,
            inline_derefs,
        })
    }
}

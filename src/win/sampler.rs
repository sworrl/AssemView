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
use crate::model::{BranchArc, DecodedInsn, Registers, StackSlot, SyntaxMode};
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
) -> (
    Registers,
    Vec<DecodedInsn>,
    Vec<BranchArc>,
    Vec<StackSlot>,
    Option<String>,
) {
    let regs = context_to_registers(ctx);
    let rip = regs.rip;

    // Read code window around RIP: 64 bytes before + 128 bytes from RIP forward.
    let pre = rip.min(64);
    let base_addr = rip - pre;
    let mut code_buf = [0u8; 192];
    let mut read_len = read_process_memory(proc_handle, base_addr, &mut code_buf);
    let (actual_base, actual_len) = if read_len <= pre as usize {
        // Pre-RIP page wasn't readable; read directly starting at RIP.
        read_len = read_process_memory(proc_handle, rip, &mut code_buf[..128]);
        (rip, read_len)
    } else {
        (base_addr, read_len)
    };

    let (disasm, branch_arcs) = disassemble_window(
        &code_buf[..actual_len],
        actual_base,
        rip,
        syntax,
        &mut |addr| sym_cache.resolve(proc_handle, pid, addr),
    );

    let current_symbol = sym_cache.resolve(proc_handle, pid, rip);
    let stack = read_stack_slots(proc_handle, pid, regs.rsp, sym_cache, prev_stack);

    (regs, disasm, branch_arcs, stack, current_symbol)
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
}

pub fn sample_thread(
    proc_handle: HANDLE,
    pid: u32,
    tid: u32,
    syntax: SyntaxMode,
    sym_cache: &mut SymbolCache,
    prev_stack: &[StackSlot],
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

        let (regs, disasm, branch_arcs, stack, current_symbol) =
            capture_from_context(proc_handle, pid, &ctx.0, syntax, sym_cache, prev_stack);

        Ok(SampleResult {
            regs,
            disasm,
            branch_arcs,
            stack,
            current_symbol,
        })
    }
}

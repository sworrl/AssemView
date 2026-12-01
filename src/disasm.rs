use iced_x86::{
    Code, CpuidFeature, Decoder, DecoderOptions, Formatter, FormatterOutput, FormatterTextKind,
    GasFormatter, Instruction, InstructionInfoFactory, IntelFormatter, NasmFormatter, Register,
    RflagsBits,
};

use crate::explain::{classify_category, explain_instruction};
use crate::model::{BranchArc, DecodedInsn, InsnCategory, StyledToken, SyntaxMode, TokenKind};

struct TokenCollector {
    category: InsnCategory,
    tokens: Vec<StyledToken>,
    plain: String,
}

impl TokenCollector {
    fn new(category: InsnCategory) -> Self {
        Self {
            category,
            tokens: Vec::with_capacity(8),
            plain: String::with_capacity(32),
        }
    }
}

impl FormatterOutput for TokenCollector {
    fn write(&mut self, text: &str, kind: FormatterTextKind) {
        self.plain.push_str(text);
        let mapped = match kind {
            FormatterTextKind::Mnemonic | FormatterTextKind::Prefix => {
                TokenKind::Mnemonic(self.category)
            }
            FormatterTextKind::Register => TokenKind::Register,
            FormatterTextKind::Number => TokenKind::Number,
            FormatterTextKind::Punctuation | FormatterTextKind::Operator => TokenKind::Punctuation,
            FormatterTextKind::Decorator => TokenKind::Decorator,
            FormatterTextKind::Keyword => TokenKind::Keyword,
            FormatterTextKind::Label | FormatterTextKind::Function => TokenKind::Label,
            _ => TokenKind::Text,
        };
        if let Some(last) = self.tokens.last_mut() {
            if last.kind == mapped {
                last.text.push_str(text);
                return;
            }
        }
        self.tokens.push(StyledToken {
            text: text.to_string(),
            kind: mapped,
        });
    }
}

fn format_tokens(
    insn: &Instruction,
    syntax: SyntaxMode,
    cat: InsnCategory,
) -> (Vec<StyledToken>, String) {
    let mut out = TokenCollector::new(cat);
    match syntax {
        SyntaxMode::Intel => {
            let mut fmt = IntelFormatter::new();
            fmt.options_mut().set_space_after_operand_separator(true);
            fmt.options_mut().set_uppercase_hex(true);
            fmt.options_mut().set_hex_prefix("0x");
            fmt.options_mut().set_hex_suffix("");
            fmt.format(insn, &mut out);
        }
        SyntaxMode::Att => {
            let mut fmt = GasFormatter::new();
            fmt.options_mut().set_space_after_operand_separator(true);
            fmt.options_mut().set_uppercase_hex(true);
            fmt.format(insn, &mut out);
        }
        SyntaxMode::Nasm => {
            let mut fmt = NasmFormatter::new();
            fmt.options_mut().set_space_after_operand_separator(true);
            fmt.options_mut().set_uppercase_hex(true);
            fmt.options_mut().set_hex_prefix("0x");
            fmt.options_mut().set_hex_suffix("");
            fmt.format(insn, &mut out);
        }
    }
    (out.tokens, out.plain)
}

fn build_decoded_insn(
    insn: &Instruction,
    bytes: &[u8],
    is_rip: bool,
    syntax: SyntaxMode,
    resolve_sym: &mut dyn FnMut(u64) -> Option<String>,
    info_factory: &mut InstructionInfoFactory,
) -> DecodedInsn {
    let (category, category_tag) = classify_category(insn);
    let (tokens, plain_text) = format_tokens(insn, syntax, category);

    let target_addr = if insn.near_branch_target() != 0 {
        Some(insn.near_branch_target())
    } else if insn.is_ip_rel_memory_operand() {
        Some(insn.ip_rel_memory_address())
    } else {
        None
    };

    let target_sym = target_addr.and_then(|a| resolve_sym(a));
    let addr_sym = resolve_sym(insn.ip());
    let explanation = explain_instruction(insn, target_sym.as_deref(), info_factory);

    let info = info_factory.info(insn);
    let mut regs_read = Vec::new();
    let mut regs_written = Vec::new();
    for used in info.used_registers() {
        let name = format!("{:?}", used.register()).to_ascii_uppercase();
        match used.access() {
            iced_x86::OpAccess::Read | iced_x86::OpAccess::CondRead => {
                if !regs_read.contains(&name) {
                    regs_read.push(name);
                }
            }
            iced_x86::OpAccess::Write | iced_x86::OpAccess::CondWrite => {
                if !regs_written.contains(&name) {
                    regs_written.push(name);
                }
            }
            iced_x86::OpAccess::ReadWrite | iced_x86::OpAccess::ReadCondWrite => {
                if !regs_read.contains(&name) {
                    regs_read.push(name.clone());
                }
                if !regs_written.contains(&name) {
                    regs_written.push(name);
                }
            }
            _ => {}
        }
    }

    let rflags_info = format_rflags_summary(
        insn.rflags_read(),
        insn.rflags_written(),
        insn.rflags_cleared(),
        insn.rflags_set(),
    );

    let cpu_features = insn
        .cpuid_features()
        .iter()
        .map(|f: &CpuidFeature| format!("{:?}", f))
        .collect::<Vec<_>>()
        .join(", ");

    let insn_len = (insn.len()).min(bytes.len());
    DecodedInsn {
        address: insn.ip(),
        bytes: bytes[..insn_len].to_vec(),
        category,
        category_tag,
        tokens,
        plain_text,
        explanation,
        symbol: target_sym.or(addr_sym),
        is_rip,
        target_addr,
        regs_read,
        regs_written,
        rflags_info,
        cpu_features,
    }
}

fn format_rflags_summary(read: u32, written: u32, cleared: u32, set: u32) -> String {
    let flags = [
        (RflagsBits::CF, "CF"),
        (RflagsBits::PF, "PF"),
        (RflagsBits::AF, "AF"),
        (RflagsBits::ZF, "ZF"),
        (RflagsBits::SF, "SF"),
        (RflagsBits::OF, "OF"),
        (RflagsBits::DF, "DF"),
    ];
    let mut parts = Vec::new();
    for (bit, name) in flags {
        let mut ops = String::new();
        if (read & bit) != 0 {
            ops.push('R');
        }
        if (written & bit) != 0 || (cleared & bit) != 0 || (set & bit) != 0 {
            ops.push('W');
        }
        if !ops.is_empty() {
            parts.push(format!("{name}({ops})"));
        }
    }
    if parts.is_empty() {
        "None".to_string()
    } else {
        parts.join(" ")
    }
}

/// Find the best starting byte offset before `rip_offset` so decoding lands cleanly on `rip`.
fn find_synced_pre_instructions(
    bytes: &[u8],
    base_addr: u64,
    rip: u64,
    rip_offset: usize,
) -> Vec<(usize, Instruction)> {
    if rip_offset == 0 {
        return Vec::new();
    }

    let mut best: Vec<(usize, Instruction)> = Vec::new();
    let max_back = rip_offset.min(64);
    let search_start = rip_offset - max_back;

    for candidate in search_start..rip_offset {
        let slice = &bytes[candidate..rip_offset];
        let mut decoder = Decoder::with_ip(
            64,
            slice,
            base_addr + candidate as u64,
            DecoderOptions::NONE,
        );
        let mut list = Vec::new();
        let mut valid = true;
        let mut off = candidate;
        while decoder.can_decode() {
            let insn = decoder.decode();
            if insn.code() == Code::INVALID {
                valid = false;
                break;
            }
            let len = insn.len();
            if off + len > rip_offset {
                valid = false;
                break;
            }
            list.push((off, insn));
            off += len;
        }
        if valid && off == rip_offset && list.len() > best.len() {
            best = list;
            if best.len() >= 14 {
                break;
            }
        }
    }

    let _ = rip;
    if best.len() > 12 {
        best.drain(0..best.len() - 12);
    }
    best
}

pub fn disassemble_window(
    bytes: &[u8],
    base_addr: u64,
    rip: u64,
    syntax: SyntaxMode,
    resolve_sym: &mut dyn FnMut(u64) -> Option<String>,
) -> (Vec<DecodedInsn>, Vec<BranchArc>) {
    if bytes.is_empty() || rip < base_addr || rip >= base_addr + bytes.len() as u64 {
        return (Vec::new(), Vec::new());
    }

    let rip_offset = (rip - base_addr) as usize;
    let mut info_factory = InstructionInfoFactory::new();
    let mut out = Vec::with_capacity(40);

    // Pre-RIP synced instructions
    let pre = find_synced_pre_instructions(bytes, base_addr, rip, rip_offset);
    for (off, insn) in pre {
        let dec = build_decoded_insn(
            &insn,
            &bytes[off..],
            false,
            syntax,
            resolve_sym,
            &mut info_factory,
        );
        out.push(dec);
    }

    // Decode from RIP forward (guaranteed aligned)
    let mut decoder = Decoder::with_ip(64, &bytes[rip_offset..], rip, DecoderOptions::NONE);
    let mut cur_off = rip_offset;
    let mut count = 0usize;
    while decoder.can_decode() && count < 28 {
        let insn = decoder.decode();
        let is_rip = insn.ip() == rip;
        let dec = build_decoded_insn(
            &insn,
            &bytes[cur_off..],
            is_rip,
            syntax,
            resolve_sym,
            &mut info_factory,
        );
        let len = insn.len().max(1);
        cur_off = (cur_off + len).min(bytes.len());
        out.push(dec);
        count += 1;
        if insn.code() == Code::INVALID {
            break;
        }
    }

    let arcs = compute_branch_arcs(&out);
    (out, arcs)
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn disassemble_single(
    bytes: &[u8],
    rip: u64,
    syntax: SyntaxMode,
    resolve_sym: &mut dyn FnMut(u64) -> Option<String>,
) -> Option<DecodedInsn> {
    if bytes.is_empty() {
        return None;
    }
    let mut decoder = Decoder::with_ip(64, bytes, rip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let insn = decoder.decode();
    let mut info_factory = InstructionInfoFactory::new();
    Some(build_decoded_insn(
        &insn,
        bytes,
        true,
        syntax,
        resolve_sym,
        &mut info_factory,
    ))
}

pub fn compute_branch_arcs(insns: &[DecodedInsn]) -> Vec<BranchArc> {
    let mut arcs = Vec::new();
    let mut occupied: Vec<(usize, usize, usize)> = Vec::new();

    for (from_idx, insn) in insns.iter().enumerate() {
        if insn.category != InsnCategory::ControlFlow {
            continue;
        }
        let Some(target) = insn.target_addr else {
            continue;
        };
        let Some(to_idx) = insns.iter().position(|x| x.address == target) else {
            continue;
        };
        if to_idx == from_idx {
            continue;
        }
        let lo = from_idx.min(to_idx);
        let hi = from_idx.max(to_idx);
        let mut chosen_lane = None;
        for lane in 0..4 {
            let overlaps = occupied
                .iter()
                .any(|&(olo, ohi, olane)| olane == lane && !(hi < olo || lo > ohi));
            if !overlaps {
                chosen_lane = Some(lane);
                break;
            }
        }
        if let Some(lane) = chosen_lane {
            occupied.push((lo, hi, lane));
            arcs.push(BranchArc {
                from_idx,
                to_idx,
                lane,
                is_backwards: to_idx < from_idx,
            });
        }
    }
    arcs
}

/// Format a gutter string of fixed width (e.g. 6 chars) showing branch arcs for row `idx`.
pub fn format_arc_gutter(idx: usize, arcs: &[BranchArc]) -> String {
    let mut cells = [' '; 4];
    for arc in arcs {
        let lo = arc.from_idx.min(arc.to_idx);
        let hi = arc.from_idx.max(arc.to_idx);
        if idx < lo || idx > hi || arc.lane >= 4 {
            continue;
        }
        let c = if idx == arc.from_idx {
            if arc.is_backwards {
                '^'
            } else {
                'v'
            }
        } else if idx == arc.to_idx {
            '>'
        } else {
            '|'
        };
        cells[arc.lane] = c;
    }
    cells.iter().collect()
}

pub fn reg_diff_changed(
    prev: Option<&crate::model::Registers>,
    cur: &crate::model::Registers,
    name: &str,
) -> bool {
    let Some(p) = prev else {
        return false;
    };
    let n = name.trim();
    match n {
        "RAX" => p.rax != cur.rax,
        "RBX" => p.rbx != cur.rbx,
        "RCX" => p.rcx != cur.rcx,
        "RDX" => p.rdx != cur.rdx,
        "RSI" => p.rsi != cur.rsi,
        "RDI" => p.rdi != cur.rdi,
        "RBP" => p.rbp != cur.rbp,
        "RSP" => p.rsp != cur.rsp,
        "R8" => p.r8 != cur.r8,
        "R9" => p.r9 != cur.r9,
        "R10" => p.r10 != cur.r10,
        "R11" => p.r11 != cur.r11,
        "R12" => p.r12 != cur.r12,
        "R13" => p.r13 != cur.r13,
        "R14" => p.r14 != cur.r14,
        "R15" => p.r15 != cur.r15,
        "RIP" => p.rip != cur.rip,
        _ => false,
    }
}

#[allow(dead_code)]
fn _keep_register_import(_: Register) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backwards_sync_lands_on_rip_and_computes_arcs() {
        // 0: 55              push rbp
        // 1: 48 89 e5        mov rbp, rsp
        // 4: 31 c0           xor eax, eax
        // 6: 83 c0 01        add eax, 1   <-- loop target
        // 9: 83 f8 05        cmp eax, 5
        // c: 75 f8           jne 6        <-- RIP (backwards jump to 6)
        // e: 5d              pop rbp
        // f: c3              ret
        let code = [
            0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x83, 0xC0, 0x01, 0x83, 0xF8, 0x05, 0x75, 0xF8,
            0x5D, 0xC3,
        ];
        let base = 0x1000u64;
        let rip = base + 0x0C;
        let (insns, arcs) = disassemble_window(&code, base, rip, SyntaxMode::Intel, &mut |_| None);
        assert!(insns.iter().any(|i| i.is_rip && i.address == rip));
        assert_eq!(insns[0].address, base);
        assert!(!arcs.is_empty());
        assert!(arcs[0].is_backwards);
    }

    #[test]
    fn formats_intel_att_and_nasm() {
        let code = [0x48, 0x89, 0xD1]; // mov rcx, rdx
        let intel = disassemble_single(&code, 0x2000, SyntaxMode::Intel, &mut |_| None).unwrap();
        let att = disassemble_single(&code, 0x2000, SyntaxMode::Att, &mut |_| None).unwrap();
        let nasm = disassemble_single(&code, 0x2000, SyntaxMode::Nasm, &mut |_| None).unwrap();
        assert!(intel.plain_text.contains("mov"));
        assert!(att.plain_text.contains("%rdx"));
        assert!(nasm.plain_text.contains("rcx"));
    }
}

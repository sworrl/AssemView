use iced_x86::{
    Code, ConditionCode, FlowControl, Instruction, InstructionInfoFactory, MemorySize, Mnemonic,
    OpKind, Register,
};

use crate::model::InsnCategory;

pub fn classify_category(insn: &Instruction) -> (InsnCategory, &'static str) {
    let m = insn.mnemonic();

    if matches!(
        m,
        Mnemonic::Nop
            | Mnemonic::Fnop
            | Mnemonic::Endbr32
            | Mnemonic::Endbr64
            | Mnemonic::Pause
            | Mnemonic::Int3
    ) {
        if m == Mnemonic::Int3 {
            return (InsnCategory::System, InsnCategory::System.tag());
        }
        return (InsnCategory::Nop, InsnCategory::Nop.tag());
    }

    if matches!(
        m,
        Mnemonic::Syscall
            | Mnemonic::Sysret
            | Mnemonic::Sysenter
            | Mnemonic::Sysexit
            | Mnemonic::Cpuid
            | Mnemonic::Rdtsc
            | Mnemonic::Rdtscp
            | Mnemonic::Rdmsr
            | Mnemonic::Wrmsr
            | Mnemonic::Hlt
            | Mnemonic::Cli
            | Mnemonic::Sti
            | Mnemonic::Ud2
            | Mnemonic::Swapgs
            | Mnemonic::Iretq
            | Mnemonic::Iretd
    ) {
        return (InsnCategory::System, InsnCategory::System.tag());
    }

    match insn.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall | FlowControl::Return => {
            return (InsnCategory::CallRet, InsnCategory::CallRet.tag());
        }
        FlowControl::ConditionalBranch
        | FlowControl::UnconditionalBranch
        | FlowControl::IndirectBranch => {
            return (InsnCategory::ControlFlow, InsnCategory::ControlFlow.tag());
        }
        FlowControl::Interrupt | FlowControl::XbeginXabortXend => {
            return (InsnCategory::System, InsnCategory::System.tag());
        }
        _ => {}
    }

    if matches!(
        m,
        Mnemonic::Push
            | Mnemonic::Pop
            | Mnemonic::Pushfq
            | Mnemonic::Popfq
            | Mnemonic::Leave
            | Mnemonic::Enter
    ) {
        return (InsnCategory::Stack, InsnCategory::Stack.tag());
    }

    if matches!(
        m,
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Cmpsb
            | Mnemonic::Cmpsw
            | Mnemonic::Cmpsd
            | Mnemonic::Cmpsq
            | Mnemonic::Scasb
            | Mnemonic::Scasw
            | Mnemonic::Scasd
            | Mnemonic::Scasq
    ) {
        return (InsnCategory::Compare, InsnCategory::Compare.tag());
    }

    if is_simd_or_float(m) {
        return (InsnCategory::SimdFloat, InsnCategory::SimdFloat.tag());
    }

    if matches!(
        m,
        Mnemonic::And
            | Mnemonic::Or
            | Mnemonic::Xor
            | Mnemonic::Not
            | Mnemonic::Shl
            | Mnemonic::Sal
            | Mnemonic::Shr
            | Mnemonic::Sar
            | Mnemonic::Rol
            | Mnemonic::Ror
            | Mnemonic::Rcl
            | Mnemonic::Rcr
            | Mnemonic::Shld
            | Mnemonic::Shrd
            | Mnemonic::Bt
            | Mnemonic::Bts
            | Mnemonic::Btr
            | Mnemonic::Btc
            | Mnemonic::Bsf
            | Mnemonic::Bsr
            | Mnemonic::Tzcnt
            | Mnemonic::Lzcnt
            | Mnemonic::Popcnt
            | Mnemonic::Bswap
            | Mnemonic::Andn
            | Mnemonic::Bextr
            | Mnemonic::Blsi
            | Mnemonic::Blsmsk
            | Mnemonic::Blsr
    ) {
        // `xor reg, reg` is idiomatic zeroing (data move)
        if m == Mnemonic::Xor
            && insn.op_count() == 2
            && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && insn.op0_register() == insn.op1_register()
        {
            return (InsnCategory::DataMove, InsnCategory::DataMove.tag());
        }
        return (InsnCategory::Bitwise, InsnCategory::Bitwise.tag());
    }

    if matches!(
        m,
        Mnemonic::Add
            | Mnemonic::Sub
            | Mnemonic::Adc
            | Mnemonic::Sbb
            | Mnemonic::Inc
            | Mnemonic::Dec
            | Mnemonic::Neg
            | Mnemonic::Mul
            | Mnemonic::Imul
            | Mnemonic::Div
            | Mnemonic::Idiv
            | Mnemonic::Cdq
            | Mnemonic::Cqo
            | Mnemonic::Cdqe
            | Mnemonic::Cwd
            | Mnemonic::Cwde
            | Mnemonic::Cbw
            | Mnemonic::Xadd
    ) {
        if m == Mnemonic::Sub
            && insn.op_count() == 2
            && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && insn.op0_register() == insn.op1_register()
        {
            return (InsnCategory::DataMove, InsnCategory::DataMove.tag());
        }
        return (InsnCategory::Arithmetic, InsnCategory::Arithmetic.tag());
    }

    if matches!(
        m,
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Lea
            | Mnemonic::Xchg
            | Mnemonic::Cmpxchg
            | Mnemonic::Movsb
            | Mnemonic::Movsw
            | Mnemonic::Movsd
            | Mnemonic::Movsq
            | Mnemonic::Stosb
            | Mnemonic::Stosw
            | Mnemonic::Stosd
            | Mnemonic::Stosq
            | Mnemonic::Lodsb
            | Mnemonic::Lodsw
            | Mnemonic::Lodsd
            | Mnemonic::Lodsq
            | Mnemonic::Cmove
            | Mnemonic::Cmovne
            | Mnemonic::Cmovg
            | Mnemonic::Cmovge
            | Mnemonic::Cmovl
            | Mnemonic::Cmovle
            | Mnemonic::Cmova
            | Mnemonic::Cmovae
            | Mnemonic::Cmovb
            | Mnemonic::Cmovbe
            | Mnemonic::Cmovs
            | Mnemonic::Cmovns
            | Mnemonic::Cmovo
            | Mnemonic::Cmovno
            | Mnemonic::Cmovp
            | Mnemonic::Cmovnp
            | Mnemonic::Sete
            | Mnemonic::Setne
            | Mnemonic::Setg
            | Mnemonic::Setge
            | Mnemonic::Setl
            | Mnemonic::Setle
            | Mnemonic::Seta
            | Mnemonic::Setae
            | Mnemonic::Setb
            | Mnemonic::Setbe
            | Mnemonic::Sets
            | Mnemonic::Setns
            | Mnemonic::Seto
            | Mnemonic::Setno
            | Mnemonic::Setp
            | Mnemonic::Setnp
    ) {
        return (InsnCategory::DataMove, InsnCategory::DataMove.tag());
    }

    (InsnCategory::Other, InsnCategory::Other.tag())
}

fn is_simd_or_float(m: Mnemonic) -> bool {
    let name = format!("{:?}", m);
    if name.starts_with("V")
        || name.starts_with("F")
        || name.starts_with("P")
        || name.starts_with("Movap")
        || name.starts_with("Movup")
        || name.starts_with("Movdq")
        || name.starts_with("Movss")
        || name.starts_with("Movsd")
        || name.starts_with("Movhl")
        || name.starts_with("Movlh")
        || name.starts_with("Addp")
        || name.starts_with("Adds")
        || name.starts_with("Subp")
        || name.starts_with("Subs")
        || name.starts_with("Mulp")
        || name.starts_with("Muls")
        || name.starts_with("Divp")
        || name.starts_with("Divs")
        || name.starts_with("Comis")
        || name.starts_with("Ucomis")
        || name.starts_with("Cvt")
        || name.starts_with("Sqrt")
        || name.starts_with("Xorp")
        || name.starts_with("Andp")
        || name.starts_with("Orp")
        || name.starts_with("Shuf")
        || name.starts_with("Unpck")
        || name.starts_with("Max")
        || name.starts_with("Min")
    {
        return !matches!(
            m,
            Mnemonic::Push
                | Mnemonic::Pop
                | Mnemonic::Pushfq
                | Mnemonic::Popfq
                | Mnemonic::Pause
                | Mnemonic::Popcnt
                | Mnemonic::Movsd
        );
    }
    false
}

pub fn explain_instruction(
    insn: &Instruction,
    target_sym: Option<&str>,
    info_factory: &mut InstructionInfoFactory,
) -> String {
    if insn.code() == Code::INVALID {
        return "Unrecognized / partial instruction bytes".to_string();
    }

    let m = insn.mnemonic();
    let rep_prefix = if insn.has_rep_prefix() {
        "Repeat while ECX/RCX > 0: "
    } else if insn.has_repne_prefix() {
        "Repeat while not equal: "
    } else {
        ""
    };

    // Fast idioms first
    match m {
        Mnemonic::Nop | Mnemonic::Fnop => return "No operation (alignment padding)".to_string(),
        Mnemonic::Endbr64 | Mnemonic::Endbr32 => {
            return "Indirect branch landing pad (CET security check)".to_string()
        }
        Mnemonic::Pause => return "Spin-loop pause hint for CPU pipeline".to_string(),
        Mnemonic::Int3 => return "Software breakpoint trap".to_string(),
        Mnemonic::Syscall | Mnemonic::Sysenter => {
            return "Enter Windows kernel (syscall ID in EAX)".to_string()
        }
        Mnemonic::Sysret | Mnemonic::Sysexit => return "Return from kernel mode".to_string(),
        Mnemonic::Cpuid => return "Query CPU vendor and feature flags".to_string(),
        Mnemonic::Rdtsc | Mnemonic::Rdtscp => {
            return "Read CPU timestamp counter into EDX:EAX".to_string()
        }
        Mnemonic::Ret => {
            return if insn.op_count() == 1 {
                format!(
                    "Return to caller and pop {} bytes",
                    fmt_op(insn, 0, target_sym)
                )
            } else {
                "Return to caller (pop RIP from stack)".to_string()
            }
        }
        Mnemonic::Leave => return "Tear down stack frame (RSP = RBP, pop RBP)".to_string(),
        Mnemonic::Cdq => return "Sign-extend EAX into EDX:EAX".to_string(),
        Mnemonic::Cqo => return "Sign-extend RAX into RDX:RAX".to_string(),
        Mnemonic::Cdqe => return "Sign-extend EAX into RAX".to_string(),
        Mnemonic::Cwde => return "Sign-extend AX into EAX".to_string(),
        Mnemonic::Ud2 => return "Intentional invalid-opcode trap".to_string(),
        _ => {}
    }

    if insn.op_count() == 2 && insn.op0_kind() == OpKind::Register {
        let r0 = insn.op0_register();
        if insn.op1_kind() == OpKind::Register && r0 == insn.op1_register() {
            let rn = fmt_reg(r0);
            match m {
                Mnemonic::Xor | Mnemonic::Sub => return format!("Zero out {rn}"),
                Mnemonic::Test => return format!("Check if {rn} is zero or negative"),
                _ => {}
            }
        }
        if r0 == Register::RSP && insn.op1_kind().is_immediate() {
            let imm = fmt_imm_dec_hex(insn.immediate(1));
            match m {
                Mnemonic::Sub => return format!("Reserve {imm} bytes on stack"),
                Mnemonic::Add => return format!("Release {imm} bytes from stack"),
                _ => {}
            }
        }
    }

    if insn.is_jcc_short_or_near() {
        let cond = condition_phrase(insn.condition_code());
        let tgt = fmt_branch_target(insn, target_sym);
        return format!("Jump to {tgt} if {cond}");
    }

    if insn.is_jmp_short_or_near() || insn.is_jmp_near_indirect() || insn.is_jmp_far() {
        let tgt = fmt_branch_target(insn, target_sym);
        return format!("Jump unconditionally to {tgt}");
    }

    if insn.is_call_near() || insn.is_call_near_indirect() || insn.is_call_far() {
        let tgt = fmt_branch_target(insn, target_sym);
        return format!("Call {tgt}");
    }

    if insn.is_jcx_short() {
        let tgt = fmt_branch_target(insn, target_sym);
        return format!("Jump to {tgt} if CX/ECX/RCX == 0");
    }

    if insn.is_loop() || insn.is_loopcc() {
        let tgt = fmt_branch_target(insn, target_sym);
        return format!("Decrement RCX and loop to {tgt}");
    }

    let op0 = || fmt_op(insn, 0, target_sym);
    let op1 = || fmt_op(insn, 1, target_sym);
    let op2 = || fmt_op(insn, 2, target_sym);

    match m {
        Mnemonic::Mov => {
            format!("Copy {} into {}", op1(), op0())
        }
        Mnemonic::Movzx => format!("Zero-extend {} into {}", op1(), op0()),
        Mnemonic::Movsx | Mnemonic::Movsxd => format!("Sign-extend {} into {}", op1(), op0()),
        Mnemonic::Lea => format!("Compute address {} into {}", op1(), op0()),
        Mnemonic::Xchg => format!("Swap {} and {}", op0(), op1()),
        Mnemonic::Cmpxchg => {
            format!("Compare RAX with {}; if equal store {}", op0(), op1())
        }
        Mnemonic::Push => format!("Push {} onto stack", op0()),
        Mnemonic::Pop => format!("Pop top of stack into {}", op0()),
        Mnemonic::Pushfq => "Push RFLAGS onto stack".to_string(),
        Mnemonic::Popfq => "Pop stack into RFLAGS".to_string(),
        Mnemonic::Cmp => format!("Compare {} with {} (updates flags)", op0(), op1()),
        Mnemonic::Test => format!("Bitwise AND {} & {} (updates flags)", op0(), op1()),
        Mnemonic::Add => format!("Add {} to {}", op1(), op0()),
        Mnemonic::Adc => format!("Add {} + carry flag to {}", op1(), op0()),
        Mnemonic::Sub => format!("Subtract {} from {}", op1(), op0()),
        Mnemonic::Sbb => format!("Subtract {} + borrow from {}", op1(), op0()),
        Mnemonic::Inc => format!("Increment {} by 1", op0()),
        Mnemonic::Dec => format!("Decrement {} by 1", op0()),
        Mnemonic::Neg => format!("Negate {} (two's complement)", op0()),
        Mnemonic::Imul => match insn.op_count() {
            1 => format!("Signed multiply RAX by {}", op0()),
            2 => format!("Multiply {} by {}", op0(), op1()),
            3 => format!("{} = {} * {}", op0(), op1(), op2()),
            _ => "Signed multiply".to_string(),
        },
        Mnemonic::Mul => format!("Unsigned multiply RAX by {}", op0()),
        Mnemonic::Idiv => format!("Signed divide RDX:RAX by {}", op0()),
        Mnemonic::Div => format!("Unsigned divide RDX:RAX by {}", op0()),
        Mnemonic::And => format!("Bitwise AND {} with {}", op0(), op1()),
        Mnemonic::Or => format!("Bitwise OR {} with {}", op0(), op1()),
        Mnemonic::Xor => format!("Bitwise XOR {} with {}", op0(), op1()),
        Mnemonic::Not => format!("Invert all bits in {}", op0()),
        Mnemonic::Shl | Mnemonic::Sal => format!("Shift {} left by {} bits", op0(), op1()),
        Mnemonic::Shr => format!("Logical shift {} right by {} bits", op0(), op1()),
        Mnemonic::Sar => format!("Arithmetic shift {} right by {} bits", op0(), op1()),
        Mnemonic::Rol => format!("Rotate {} left by {} bits", op0(), op1()),
        Mnemonic::Ror => format!("Rotate {} right by {} bits", op0(), op1()),
        Mnemonic::Bswap => format!("Reverse byte order (endianness) of {}", op0()),
        Mnemonic::Popcnt => format!("Count set bits in {} into {}", op1(), op0()),
        Mnemonic::Tzcnt | Mnemonic::Bsf => {
            format!("Find lowest set bit of {} into {}", op1(), op0())
        }
        Mnemonic::Lzcnt | Mnemonic::Bsr => {
            format!(
                "Find highest set bit / leading zeros of {} into {}",
                op1(),
                op0()
            )
        }
        Mnemonic::Bt => format!("Test bit {} of {} (into CF)", op1(), op0()),
        Mnemonic::Bts => format!("Test and set bit {} of {}", op1(), op0()),
        Mnemonic::Btr => format!("Test and clear bit {} of {}", op1(), op0()),
        Mnemonic::Btc => format!("Test and flip bit {} of {}", op1(), op0()),
        Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsq => {
            format!("{rep_prefix}Copy memory [RSI] -> [RDI]")
        }
        Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq => {
            format!("{rep_prefix}Fill memory [RDI] from AL/AX/EAX/RAX")
        }
        Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => {
            format!("{rep_prefix}Compare memory [RSI] with [RDI]")
        }
        Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
            format!("{rep_prefix}Scan memory [RDI] matching AL/AX/EAX/RAX")
        }
        Mnemonic::Movaps | Mnemonic::Movups | Mnemonic::Movdqa | Mnemonic::Movdqu => {
            format!("Move 128-bit SIMD vector {} into {}", op1(), op0())
        }
        Mnemonic::Vmovaps | Mnemonic::Vmovups | Mnemonic::Vmovdqa | Mnemonic::Vmovdqu => {
            format!("Move AVX vector {} into {}", op1(), op0())
        }
        Mnemonic::Movss | Mnemonic::Vmovss => format!("Move 32-bit float {} into {}", op1(), op0()),
        Mnemonic::Movsd => {
            if insn.op_count() == 2 {
                format!("Move 64-bit float {} into {}", op1(), op0())
            } else {
                format!("{rep_prefix}Copy 32-bit memory [RSI] -> [RDI]")
            }
        }
        Mnemonic::Vmovsd => format!("Move 64-bit float {} into {}", op1(), op0()),
        Mnemonic::Pxor | Mnemonic::Vpxor | Mnemonic::Xorps | Mnemonic::Xorpd => {
            if insn.op_count() == 2 && op0() == op1() {
                format!("Zero SIMD register {}", op0())
            } else if insn.op_count() == 3 && op1() == op2() {
                format!("Zero SIMD register {}", op0())
            } else {
                format!("SIMD XOR into {}", op0())
            }
        }
        Mnemonic::Addss | Mnemonic::Addsd | Mnemonic::Addps | Mnemonic::Addpd => {
            format!("Float/SIMD add {} to {}", op1(), op0())
        }
        Mnemonic::Subss | Mnemonic::Subsd | Mnemonic::Subps | Mnemonic::Subpd => {
            format!("Float/SIMD subtract {} from {}", op1(), op0())
        }
        Mnemonic::Mulss | Mnemonic::Mulsd | Mnemonic::Mulps | Mnemonic::Mulpd => {
            format!("Float/SIMD multiply {} by {}", op0(), op1())
        }
        Mnemonic::Divss | Mnemonic::Divsd | Mnemonic::Divps | Mnemonic::Divpd => {
            format!("Float/SIMD divide {} by {}", op0(), op1())
        }
        Mnemonic::Comiss | Mnemonic::Comisd | Mnemonic::Ucomiss | Mnemonic::Ucomisd => {
            format!("Compare float {} with {} (updates flags)", op0(), op1())
        }
        _ => {
            if insn.condition_code() != ConditionCode::None {
                let cond = condition_phrase(insn.condition_code());
                let name = format!("{:?}", m).to_ascii_lowercase();
                if name.starts_with("cmov") {
                    return format!("Copy {} into {} if {cond}", op1(), op0());
                }
                if name.starts_with("set") {
                    return format!("Set byte {} = 1 if {cond}, else 0", op0());
                }
            }

            let info = info_factory.info(insn);
            let reads: Vec<String> = info
                .used_registers()
                .iter()
                .filter(|r| {
                    matches!(
                        r.access(),
                        iced_x86::OpAccess::Read
                            | iced_x86::OpAccess::CondRead
                            | iced_x86::OpAccess::ReadWrite
                            | iced_x86::OpAccess::ReadCondWrite
                    )
                })
                .map(|r| fmt_reg(r.register()))
                .take(3)
                .collect();
            let writes: Vec<String> = info
                .used_registers()
                .iter()
                .filter(|r| {
                    matches!(
                        r.access(),
                        iced_x86::OpAccess::Write
                            | iced_x86::OpAccess::CondWrite
                            | iced_x86::OpAccess::ReadWrite
                            | iced_x86::OpAccess::ReadCondWrite
                    )
                })
                .map(|r| fmt_reg(r.register()))
                .take(3)
                .collect();

            let mname = format!("{:?}", m).to_ascii_lowercase();
            match (reads.is_empty(), writes.is_empty()) {
                (false, false) => {
                    format!(
                        "{mname}: reads {}, writes {}",
                        reads.join(", "),
                        writes.join(", ")
                    )
                }
                (true, false) => format!("{mname}: writes {}", writes.join(", ")),
                (false, true) => format!("{mname}: reads {}", reads.join(", ")),
                (true, true) => format!("Execute {mname}"),
            }
        }
    }
}

fn condition_phrase(cc: ConditionCode) -> &'static str {
    match cc {
        ConditionCode::o => "overflow (OF=1)",
        ConditionCode::no => "no overflow (OF=0)",
        ConditionCode::b => "below / unsigned < (CF=1)",
        ConditionCode::ae => "above or equal / unsigned >= (CF=0)",
        ConditionCode::e => "equal / zero (ZF=1)",
        ConditionCode::ne => "not equal / non-zero (ZF=0)",
        ConditionCode::be => "below or equal / unsigned <= (CF=1 or ZF=1)",
        ConditionCode::a => "above / unsigned > (CF=0 and ZF=0)",
        ConditionCode::s => "negative / sign (SF=1)",
        ConditionCode::ns => "non-negative (SF=0)",
        ConditionCode::p => "parity even (PF=1)",
        ConditionCode::np => "parity odd (PF=0)",
        ConditionCode::l => "signed < (SF!=OF)",
        ConditionCode::ge => "signed >= (SF==OF)",
        ConditionCode::le => "signed <= (ZF=1 or SF!=OF)",
        ConditionCode::g => "signed > (ZF=0 and SF==OF)",
        ConditionCode::None => "condition met",
    }
}

fn fmt_branch_target(insn: &Instruction, target_sym: Option<&str>) -> String {
    if let Some(sym) = target_sym {
        return sym.to_string();
    }
    if insn.op_count() > 0 {
        match insn.op0_kind() {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                return format!("0x{:X}", insn.near_branch_target());
            }
            _ => return fmt_op(insn, 0, None),
        }
    }
    "target".to_string()
}

fn fmt_op(insn: &Instruction, idx: u32, target_sym: Option<&str>) -> String {
    if idx >= insn.op_count() {
        return String::new();
    }
    match insn.op_kind(idx) {
        OpKind::Register => fmt_reg(insn.op_register(idx)),
        OpKind::Immediate8 => fmt_imm_dec_hex(insn.immediate8() as u64),
        OpKind::Immediate8_2nd => fmt_imm_dec_hex(insn.immediate8_2nd() as u64),
        OpKind::Immediate16 => fmt_imm_dec_hex(insn.immediate16() as u64),
        OpKind::Immediate32 => fmt_imm_dec_hex(insn.immediate32() as u64),
        OpKind::Immediate64 => fmt_imm_dec_hex(insn.immediate64()),
        OpKind::Immediate8to16 => fmt_signed_imm(insn.immediate8to16() as i64),
        OpKind::Immediate8to32 => fmt_signed_imm(insn.immediate8to32() as i64),
        OpKind::Immediate8to64 => fmt_signed_imm(insn.immediate8to64()),
        OpKind::Immediate32to64 => fmt_signed_imm(insn.immediate32to64()),
        OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
            if let Some(sym) = target_sym {
                sym.to_string()
            } else {
                format!("0x{:X}", insn.near_branch_target())
            }
        }
        OpKind::Memory => fmt_mem(insn, target_sym),
        _ => "operand".to_string(),
    }
}

fn fmt_mem(insn: &Instruction, target_sym: Option<&str>) -> String {
    let base = insn.memory_base();
    let index = insn.memory_index();
    let scale = insn.memory_index_scale();
    let disp = insn.memory_displacement64() as i64;

    if base == Register::RIP {
        if let Some(sym) = target_sym {
            return format!("[{sym}]");
        }
        return format!("[0x{:X}]", insn.memory_displacement64());
    }

    let size_prefix = match insn.memory_size() {
        MemorySize::UInt8 | MemorySize::Int8 => "byte ",
        MemorySize::UInt16 | MemorySize::Int16 => "word ",
        MemorySize::UInt32 | MemorySize::Int32 | MemorySize::Float32 => "dword ",
        MemorySize::UInt64 | MemorySize::Int64 | MemorySize::Float64 => "qword ",
        MemorySize::UInt128 | MemorySize::Packed128_Float32 | MemorySize::Packed128_Float64 => {
            "xmmword "
        }
        MemorySize::UInt256 | MemorySize::Packed256_Float32 | MemorySize::Packed256_Float64 => {
            "ymmword "
        }
        _ => "",
    };

    let mut inner = String::new();
    if base != Register::None {
        inner.push_str(&fmt_reg(base));
    }
    if index != Register::None {
        if !inner.is_empty() {
            inner.push('+');
        }
        inner.push_str(&fmt_reg(index));
        if scale > 1 {
            inner.push('*');
            inner.push_str(&scale.to_string());
        }
    }
    if disp != 0 || inner.is_empty() {
        if inner.is_empty() {
            inner.push_str(&format!("0x{:X}", insn.memory_displacement64()));
        } else if disp > 0 {
            inner.push_str(&format!("+0x{:X}", disp));
        } else {
            inner.push_str(&format!("-0x{:X}", disp.wrapping_neg()));
        }
    }

    format!("{size_prefix}[{inner}]")
}

fn fmt_reg(r: Register) -> String {
    format!("{:?}", r).to_ascii_uppercase()
}

fn fmt_imm_dec_hex(v: u64) -> String {
    if v < 10 {
        v.to_string()
    } else if v <= 0x1000 {
        format!("0x{:X} ({v})", v)
    } else {
        format!("0x{:X}", v)
    }
}

fn fmt_signed_imm(v: i64) -> String {
    if (-9..=9).contains(&v) {
        v.to_string()
    } else if v >= 0 {
        if v <= 0x1000 {
            format!("0x{:X} ({v})", v)
        } else {
            format!("0x{:X}", v)
        }
    } else if v >= -0x1000 {
        let abs = v.unsigned_abs();
        format!("-0x{:X} ({v})", abs)
    } else {
        format!("-0x{:X}", v.unsigned_abs())
    }
}

trait OpKindExt {
    fn is_immediate(self) -> bool;
}

impl OpKindExt for OpKind {
    fn is_immediate(self) -> bool {
        matches!(
            self,
            OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn explain_bytes(bytes: &[u8]) -> (InsnCategory, String) {
        let mut dec = Decoder::with_ip(64, bytes, 0x14000_1000, DecoderOptions::NONE);
        let insn = dec.decode();
        let (cat, _) = classify_category(&insn);
        let mut factory = InstructionInfoFactory::new();
        let exp = explain_instruction(&insn, None, &mut factory);
        (cat, exp)
    }

    #[test]
    fn explains_common_idioms() {
        // xor eax, eax
        let (cat, exp) = explain_bytes(&[0x31, 0xC0]);
        assert_eq!(cat, InsnCategory::DataMove);
        assert_eq!(exp, "Zero out EAX");

        // sub rsp, 0x28
        let (cat, exp) = explain_bytes(&[0x48, 0x83, 0xEC, 0x28]);
        assert_eq!(cat, InsnCategory::Arithmetic);
        assert!(exp.contains("Reserve") && exp.contains("40"));

        // nop
        let (cat, exp) = explain_bytes(&[0x90]);
        assert_eq!(cat, InsnCategory::Nop);
        assert!(exp.contains("No operation"));

        // ret
        let (cat, exp) = explain_bytes(&[0xC3]);
        assert_eq!(cat, InsnCategory::CallRet);
        assert!(exp.contains("Return to caller"));

        // syscall
        let (cat, exp) = explain_bytes(&[0x0F, 0x05]);
        assert_eq!(cat, InsnCategory::System);
        assert!(exp.contains("kernel"));

        // jne +5
        let (cat, exp) = explain_bytes(&[0x75, 0x05]);
        assert_eq!(cat, InsnCategory::ControlFlow);
        assert!(exp.contains("not equal"));

        // mov rcx, rdx
        let (cat, exp) = explain_bytes(&[0x48, 0x89, 0xD1]);
        assert_eq!(cat, InsnCategory::DataMove);
        assert_eq!(exp, "Copy RDX into RCX");

        // cmp rax, 0
        let (cat, exp) = explain_bytes(&[0x48, 0x83, 0xF8, 0x00]);
        assert_eq!(cat, InsnCategory::Compare);
        assert!(exp.contains("Compare RAX with 0"));
    }
}

use crate::model::{SearchQuery, WatchMode};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrExpr {
    Hex(u64),
    Register(String),
    Symbol(String),
    Rip,
}

#[derive(Debug, Clone)]
pub enum ParsedCommand {
    Unassemble(Option<AddrExpr>),
    DumpMemory(AddrExpr),
    BreakpointExec(AddrExpr),
    BreakpointMem {
        target: AddrExpr,
        mode: WatchMode,
        size: u8,
    },
    ListBreakpoints,
    ClearBreakpoint(Option<u32>),
    SetRegister {
        name: String,
        value: u64,
    },
    Go,
    StepInto,
    StepOver,
    StepOut,
    Search(SearchQuery),
    Modules(String),
    Exports {
        module: String,
        filter: String,
    },
    ListMemoryMap(String),
    DumpRegionToFile {
        target: AddrExpr,
        len: usize,
        path: Option<String>,
    },
    WriteMemory {
        target: AddrExpr,
        bytes: Vec<u8>,
    },
    CaptureSnapshot,
    FreezeTarget,
    ThawTarget,
    Help,
}

pub fn parse_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim();
    let hex = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

pub fn is_gpr_name(s: &str) -> bool {
    matches!(
        s.trim().to_ascii_uppercase().as_str(),
        "RAX"
            | "RBX"
            | "RCX"
            | "RDX"
            | "RSI"
            | "RDI"
            | "RBP"
            | "RSP"
            | "R8"
            | "R9"
            | "R10"
            | "R11"
            | "R12"
            | "R13"
            | "R14"
            | "R15"
            | "RIP"
            | "EAX"
            | "EBX"
            | "ECX"
            | "EDX"
            | "ESI"
            | "EDI"
            | "EBP"
            | "ESP"
            | "EFLAGS"
            | "RFLAGS"
    )
}

pub fn parse_addr_expr(s: &str) -> AddrExpr {
    let t = s.trim();
    if t.eq_ignore_ascii_case("rip") || t == "." {
        return AddrExpr::Rip;
    }
    if is_gpr_name(t) {
        return AddrExpr::Register(t.to_ascii_uppercase());
    }
    if t.starts_with("0x") || t.starts_with("0X") || (t.len() >= 4 && parse_hex_u64(t).is_some()) {
        if let Some(v) = parse_hex_u64(t) {
            return AddrExpr::Hex(v);
        }
    }
    AddrExpr::Symbol(t.to_string())
}

pub fn parse_command(input: &str) -> Result<ParsedCommand, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Empty command. Type 'help' for SoftICE commands.".to_string());
    }

    let (cmd_raw, rest) = match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim()),
        None => (trimmed, ""),
    };
    let cmd = cmd_raw.to_ascii_lowercase();

    match cmd.as_str() {
        "help" | "?" => Ok(ParsedCommand::Help),
        "g" | "go" => Ok(ParsedCommand::Go),
        "t" | "step" | "si" => Ok(ParsedCommand::StepInto),
        "p" | "sover" => Ok(ParsedCommand::StepOver),
        "so" | "sout" | "ret" => Ok(ParsedCommand::StepOut),
        "bl" => Ok(ParsedCommand::ListBreakpoints),
        "bc" => {
            if rest.is_empty() {
                Err("Usage: bc <id | *>".to_string())
            } else if rest == "*" || rest.eq_ignore_ascii_case("all") {
                Ok(ParsedCommand::ClearBreakpoint(None))
            } else {
                let id = rest
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid breakpoint ID '{rest}'"))?;
                Ok(ParsedCommand::ClearBreakpoint(Some(id)))
            }
        }
        "u" => {
            if rest.is_empty() || rest.eq_ignore_ascii_case("rip") || rest == "." {
                Ok(ParsedCommand::Unassemble(None))
            } else {
                Ok(ParsedCommand::Unassemble(Some(parse_addr_expr(rest))))
            }
        }
        "d" | "db" | "dd" | "dq" => {
            if rest.is_empty() {
                Err("Usage: d <addr | reg>  (e.g. d rsp, d 0x7ff...)".to_string())
            } else {
                Ok(ParsedCommand::DumpMemory(parse_addr_expr(rest)))
            }
        }
        "bpx" | "bp" => {
            if rest.is_empty() {
                Err("Usage: bpx <addr | module!export>".to_string())
            } else {
                Ok(ParsedCommand::BreakpointExec(parse_addr_expr(rest)))
            }
        }
        "bpm" => {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.is_empty() {
                return Err("Usage: bpm <addr | reg> [w|rw|x] [1|2|4|8]".to_string());
            }
            let target = parse_addr_expr(parts[0]);
            let mode = match parts.get(1).map(|s| s.to_ascii_lowercase()).as_deref() {
                None | Some("w") => WatchMode::Write,
                Some("rw") | Some("r") => WatchMode::ReadWrite,
                Some("x") => WatchMode::Execute,
                Some(other) => {
                    return Err(format!("Invalid watch mode '{other}' (use w, rw, or x)"))
                }
            };
            let size = match parts.get(2) {
                None => 4,
                Some(&"1") => 1,
                Some(&"2") => 2,
                Some(&"4") => 4,
                Some(&"8") => 8,
                Some(other) => {
                    return Err(format!("Invalid watch size '{other}' (use 1, 2, 4, or 8)"))
                }
            };
            Ok(ParsedCommand::BreakpointMem { target, mode, size })
        }
        "r" => {
            let Some((reg_s, val_s)) = rest.split_once('=') else {
                return Err("Usage: r <reg>=<hex_value>  (e.g. r rax=0)".to_string());
            };
            let rname = reg_s.trim().to_ascii_uppercase();
            if !is_gpr_name(&rname) {
                return Err(format!("Unsupported register '{rname}'"));
            }
            let val = parse_hex_u64(val_s)
                .ok_or_else(|| format!("Invalid hex value '{}'", val_s.trim()))?;
            Ok(ParsedCommand::SetRegister {
                name: rname,
                value: val,
            })
        }
        "s" => {
            if rest.is_empty() {
                return Err("Usage: s \"ascii\"  |  s u\"utf16\"  |  s 48 8B ?? 28".to_string());
            }
            if let Some(inner) = rest.strip_prefix("u\"").and_then(|s| s.strip_suffix('"')) {
                return Ok(ParsedCommand::Search(SearchQuery::Utf16(inner.to_string())));
            }
            if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Ok(ParsedCommand::Search(SearchQuery::Ascii(inner.to_string())));
            }
            let mut pat = Vec::new();
            for tok in rest.split_whitespace() {
                if tok == "?" || tok == "??" {
                    pat.push(None);
                } else {
                    let b = u8::from_str_radix(tok.trim_start_matches("0x"), 16)
                        .map_err(|_| format!("Invalid hex byte '{tok}' in pattern"))?;
                    pat.push(Some(b));
                }
            }
            Ok(ParsedCommand::Search(SearchQuery::HexPattern(pat)))
        }
        "mod" => Ok(ParsedCommand::Modules(rest.to_string())),
        "exp" => {
            let mut parts = rest.split_whitespace();
            let Some(module) = parts.next() else {
                return Err("Usage: exp <module> [filter]".to_string());
            };
            let filter = parts.collect::<Vec<_>>().join(" ");
            Ok(ParsedCommand::Exports {
                module: module.to_string(),
                filter,
            })
        }
        "map" | "vmmap" => Ok(ParsedCommand::ListMemoryMap(rest.to_string())),
        "dump" => {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() < 2 {
                return Err(
                    "Usage: dump <addr|reg|mod!func> <len_bytes_or_0xHex> [path]".to_string(),
                );
            }
            let target = parse_addr_expr(parts[0]);
            let len_str = parts[1].trim();
            let len = if let Some(h) = len_str
                .strip_prefix("0x")
                .or_else(|| len_str.strip_prefix("0X"))
            {
                usize::from_str_radix(h, 16)
            } else {
                len_str.parse::<usize>()
            }
            .map_err(|_| format!("Invalid dump length '{len_str}'"))?;
            let path = if parts.len() > 2 {
                Some(parts[2..].join(" "))
            } else {
                None
            };
            Ok(ParsedCommand::DumpRegionToFile { target, len, path })
        }
        "e" | "eb" | "patch" => {
            let mut parts = rest.split_whitespace();
            let Some(addr_s) = parts.next() else {
                return Err("Usage: e <addr|reg> <hex byte> [hex byte ...]".to_string());
            };
            let target = parse_addr_expr(addr_s);
            let mut bytes = Vec::new();
            for tok in parts {
                let clean = tok
                    .strip_prefix("0x")
                    .or_else(|| tok.strip_prefix("0X"))
                    .unwrap_or(tok);
                let b = u8::from_str_radix(clean, 16)
                    .map_err(|_| format!("Invalid hex byte '{tok}'"))?;
                bytes.push(b);
            }
            if bytes.is_empty() {
                return Err("Usage: e <addr|reg> <hex byte> [hex byte ...]".to_string());
            }
            Ok(ParsedCommand::WriteMemory { target, bytes })
        }
        "snap" | "snapshot" => Ok(ParsedCommand::CaptureSnapshot),
        "freeze" | "suspend" => Ok(ParsedCommand::FreezeTarget),
        "thaw" | "resume" => Ok(ParsedCommand::ThawTarget),
        other => Err(format!(
            "Unknown command '{other}'. Type 'help' for SoftICE commands."
        )),
    }
}

pub fn help_summary() -> &'static str {
    "Commands: u [addr|sym] | d <addr|reg> | map [filter] | dump <addr> <len> | e <addr> <bytes...> | snap | freeze | thaw | bpx/bpm/bl/bc | r <reg>=<hex> | g/t/p/so | s | mod | exp"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_softice_commands() {
        assert!(matches!(parse_command("g").unwrap(), ParsedCommand::Go));
        assert!(matches!(
            parse_command("t").unwrap(),
            ParsedCommand::StepInto
        ));
        assert!(matches!(
            parse_command("p").unwrap(),
            ParsedCommand::StepOver
        ));
        assert!(matches!(
            parse_command("so").unwrap(),
            ParsedCommand::StepOut
        ));
        assert!(matches!(
            parse_command("d rsp").unwrap(),
            ParsedCommand::DumpMemory(AddrExpr::Register(ref r)) if r == "RSP"
        ));
        assert!(matches!(
            parse_command("bpx kernel32!CreateFileW").unwrap(),
            ParsedCommand::BreakpointExec(AddrExpr::Symbol(ref s)) if s == "kernel32!CreateFileW"
        ));
        assert!(matches!(
            parse_command("bpm 0x7FF01234 rw 8").unwrap(),
            ParsedCommand::BreakpointMem {
                target: AddrExpr::Hex(0x7FF01234),
                mode: WatchMode::ReadWrite,
                size: 8
            }
        ));
        assert!(matches!(
            parse_command("r rax=1a2b").unwrap(),
            ParsedCommand::SetRegister { ref name, value: 0x1A2B } if name == "RAX"
        ));
        assert!(matches!(
            parse_command("s 48 8B ?? 28").unwrap(),
            ParsedCommand::Search(SearchQuery::HexPattern(ref v)) if v == &[Some(0x48), Some(0x8B), None, Some(0x28)]
        ));
        assert!(matches!(
            parse_command("s u\"Hello\"").unwrap(),
            ParsedCommand::Search(SearchQuery::Utf16(ref s)) if s == "Hello"
        ));
        assert!(matches!(
            parse_command("map kernel").unwrap(),
            ParsedCommand::ListMemoryMap(ref s) if s == "kernel"
        ));
        assert!(matches!(
            parse_command("dump rsp 0x1000").unwrap(),
            ParsedCommand::DumpRegionToFile { len: 0x1000, .. }
        ));
        assert!(matches!(
            parse_command("eb rip 90 90 CC").unwrap(),
            ParsedCommand::WriteMemory { ref bytes, .. } if bytes == &[0x90, 0x90, 0xCC]
        ));
        assert!(matches!(
            parse_command("snap").unwrap(),
            ParsedCommand::CaptureSnapshot
        ));
        assert!(matches!(
            parse_command("freeze").unwrap(),
            ParsedCommand::FreezeTarget
        ));
        assert!(matches!(
            parse_command("thaw").unwrap(),
            ParsedCommand::ThawTarget
        ));
    }
}

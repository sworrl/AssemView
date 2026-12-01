use std::fs::{self, File};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::model::{BranchArc, DecodedInsn, Registers, StackSlot, SyntaxMode};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordHeader {
    pub format_version: u32,
    pub app_version: String,
    pub created_ms: u64,
    pub target_process: String,
    pub target_pid: u32,
    pub capture_mode: String,
    pub syntax: SyntaxMode,
    pub logical_cores: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedFrame {
    pub index: u64,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub core: Option<u16>,
    pub current_symbol: Option<String>,
    pub regs: Option<Registers>,
    pub disasm: Vec<DecodedInsn>,
    pub branch_arcs: Vec<BranchArc>,
    pub stack: Vec<StackSlot>,
}

#[derive(Debug, Clone)]
pub struct LoadedRecording {
    pub path: String,
    pub header: RecordHeader,
    pub frames: Vec<RecordedFrame>,
}

pub struct TraceWriter {
    writer: BufWriter<File>,
    frames_written: u64,
    pub path: PathBuf,
}

impl TraceWriter {
    pub fn create(path: &Path, header: &RecordHeader) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create recording directory: {e}"))?;
            }
        }
        let file =
            File::create(path).map_err(|e| format!("Failed to create {}: {e}", path.display()))?;
        let mut writer = BufWriter::new(file);
        let line = serde_json::to_string(header)
            .map_err(|e| format!("Failed to serialize trace header: {e}"))?;
        writeln!(writer, "{line}")
            .and_then(|_| writer.flush())
            .map_err(|e| format!("Failed to write trace header: {e}"))?;

        Ok(Self {
            writer,
            frames_written: 0,
            path: path.to_path_buf(),
        })
    }

    pub fn write_frame(&mut self, frame: &RecordedFrame) -> Result<u64, String> {
        let mut f = frame.clone();
        f.index = self.frames_written + 1;
        let line = serde_json::to_string(&f)
            .map_err(|e| format!("Failed to serialize trace frame: {e}"))?;
        writeln!(self.writer, "{line}").map_err(|e| format!("Failed to write trace frame: {e}"))?;
        self.frames_written += 1;
        if (self.frames_written % 10) == 0 {
            let _ = self.writer.flush();
        }
        Ok(self.frames_written)
    }

    pub fn flush(&mut self) {
        let _ = self.writer.flush();
    }

    pub fn frames_written(&self) -> u64 {
        self.frames_written
    }
}

impl Drop for TraceWriter {
    fn drop(&mut self) {
        let _ = self.writer.flush();
    }
}

pub fn load_recording(path: &Path) -> Result<LoadedRecording, String> {
    let file = File::open(path).map_err(|e| format!("Failed to open {}: {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut lines = reader.lines();

    let first_line = lines
        .next()
        .ok_or_else(|| "Recording file is empty".to_string())?
        .map_err(|e| format!("Failed to read header line: {e}"))?;

    let header: RecordHeader = serde_json::from_str(&first_line)
        .map_err(|e| format!("Invalid AssemView trace header: {e}"))?;

    let mut frames = Vec::new();
    for line_res in lines {
        let line = line_res.map_err(|e| format!("Failed reading trace line: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut frame: RecordedFrame = serde_json::from_str(trimmed)
            .map_err(|e| format!("Corrupt trace frame {}: {e}", frames.len() + 1))?;
        for insn in &mut frame.disasm {
            insn.category_tag = insn.category.tag();
        }
        frames.push(frame);
    }

    Ok(LoadedRecording {
        path: path.to_string_lossy().into_owned(),
        header,
        frames,
    })
}

pub fn export_recording_text(rec: &LoadedRecording, out_path: &Path) -> Result<(), String> {
    let file = File::create(out_path)
        .map_err(|e| format!("Failed to create {}: {e}", out_path.display()))?;
    let mut w = BufWriter::new(file);

    writeln!(w, "; AssemView Trace Export").map_err(|e| e.to_string())?;
    writeln!(
        w,
        "; Source: {} | Process: {} (PID {}) | Mode: {} | Frames: {}",
        rec.path,
        rec.header.target_process,
        rec.header.target_pid,
        rec.header.capture_mode,
        rec.frames.len()
    )
    .map_err(|e| e.to_string())?;
    writeln!(w).map_err(|e| e.to_string())?;

    for frame in &rec.frames {
        let sym = frame.current_symbol.as_deref().unwrap_or("unknown");
        writeln!(
            w,
            "=== Frame #{} | {} (PID {} TID {}) | {} ===",
            frame.index, frame.process_name, frame.pid, frame.tid, sym
        )
        .map_err(|e| e.to_string())?;

        if let Some(regs) = &frame.regs {
            writeln!(
                w,
                "RAX={:016X} RBX={:016X} RCX={:016X} RDX={:016X} RSI={:016X} RDI={:016X} RSP={:016X} RIP={:016X} EFLAGS={:08X}",
                regs.rax, regs.rbx, regs.rcx, regs.rdx, regs.rsi, regs.rdi, regs.rsp, regs.rip, regs.eflags
            )
            .map_err(|e| e.to_string())?;
        }

        for insn in &frame.disasm {
            let marker = if insn.is_rip { "=>" } else { "  " };
            writeln!(
                w,
                "{marker} {:016X} [{}] {:<30} ; {}",
                insn.address, insn.category_tag, insn.plain_text, insn.explanation
            )
            .map_err(|e| e.to_string())?;
        }
        writeln!(w).map_err(|e| e.to_string())?;
    }

    w.flush().map_err(|e| e.to_string())
}

pub fn default_recordings_dir() -> PathBuf {
    let base = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("Documents").join("AssemView").join("recordings")
}

pub fn default_recording_path(process_name: &str) -> PathBuf {
    let clean_proc: String = process_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(24)
        .collect();
    let clean_proc = if clean_proc.is_empty() {
        "cpu".to_string()
    } else {
        clean_proc
    };
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    default_recordings_dir().join(format!("assemview_{clean_proc}_{secs}.asv"))
}

pub fn list_recent_recordings() -> Vec<PathBuf> {
    let dir = default_recordings_dir();
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<(SystemTime, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|s| s.to_str())
                .map(|ext| ext.eq_ignore_ascii_case("asv"))
                .unwrap_or(false)
        })
        .map(|p| {
            let modified = fs::metadata(&p)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            (modified, p)
        })
        .collect();
    files.sort_by(|a, b| b.0.cmp(&a.0));
    files.into_iter().map(|(_, p)| p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disasm::disassemble_window;

    #[test]
    fn recording_roundtrip_and_text_export() {
        let dir = std::env::temp_dir().join("assemview_rec_test");
        let _ = fs::create_dir_all(&dir);
        let trace_path = dir.join("sample.asv");
        let txt_path = dir.join("sample.txt");

        let code = [0x31u8, 0xC0, 0x48, 0x83, 0xEC, 0x28, 0xC3];
        let (disasm, arcs) =
            disassemble_window(&code, 0x4000, 0x4000, SyntaxMode::Intel, &mut |_| None);
        let mut regs = Registers::default();
        regs.rip = 0x4000;
        regs.rax = 42;
        regs.rsp = 0x7FFF_0000;

        let header = RecordHeader {
            format_version: 1,
            app_version: "0.1.0".to_string(),
            created_ms: 123456,
            target_process: "demo.exe".to_string(),
            target_pid: 999,
            capture_mode: "SINGLE-STEP".to_string(),
            syntax: SyntaxMode::Intel,
            logical_cores: 24,
        };

        let mut writer = TraceWriter::create(&trace_path, &header).unwrap();
        let frame = RecordedFrame {
            index: 0,
            timestamp_ms: 123457,
            pid: 999,
            tid: 1001,
            process_name: "demo.exe".to_string(),
            core: Some(2),
            current_symbol: Some("demo!main".to_string()),
            regs: Some(regs.clone()),
            disasm,
            branch_arcs: arcs,
            stack: vec![StackSlot {
                offset: 0,
                address: 0x7FFF_0000,
                value: 0x14000_1234,
                changed: true,
                annotation: Some("demo!caller".to_string()),
            }],
        };
        assert_eq!(writer.write_frame(&frame).unwrap(), 1);
        drop(writer);

        let loaded = load_recording(&trace_path).unwrap();
        assert_eq!(loaded.header.target_process, "demo.exe");
        assert_eq!(loaded.frames.len(), 1);
        assert_eq!(loaded.frames[0].regs.as_ref().unwrap().rax, 42);
        assert!(!loaded.frames[0].disasm.is_empty());
        assert_eq!(loaded.frames[0].disasm[0].category_tag, "MOVE");

        export_recording_text(&loaded, &txt_path).unwrap();
        let txt = fs::read_to_string(&txt_path).unwrap();
        assert!(txt.contains("demo!main"));
        assert!(txt.contains("Zero out EAX"));

        let _ = fs::remove_dir_all(&dir);
    }
}

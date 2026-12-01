use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyntaxMode {
    Intel,
    Att,
    Nasm,
}

impl SyntaxMode {
    pub fn label(self) -> &'static str {
        match self {
            SyntaxMode::Intel => "Intel",
            SyntaxMode::Att => "AT&T",
            SyntaxMode::Nasm => "NASM",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            SyntaxMode::Intel => SyntaxMode::Att,
            SyntaxMode::Att => SyntaxMode::Nasm,
            SyntaxMode::Nasm => SyntaxMode::Intel,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeId {
    CorsetObsidian,
    TokyoNight,
    CatppuccinMocha,
    GruvboxDark,
    Nord,
    HighContrast,
}

impl ThemeId {
    pub fn label(self) -> &'static str {
        match self {
            ThemeId::CorsetObsidian => "Corset Obsidian",
            ThemeId::TokyoNight => "Tokyo Night",
            ThemeId::CatppuccinMocha => "Catppuccin Mocha",
            ThemeId::GruvboxDark => "Gruvbox Dark",
            ThemeId::Nord => "Nord",
            ThemeId::HighContrast => "High Contrast",
        }
    }

    pub fn cycle(self) -> Self {
        match self {
            ThemeId::CorsetObsidian => ThemeId::TokyoNight,
            ThemeId::TokyoNight => ThemeId::CatppuccinMocha,
            ThemeId::CatppuccinMocha => ThemeId::GruvboxDark,
            ThemeId::GruvboxDark => ThemeId::Nord,
            ThemeId::Nord => ThemeId::HighContrast,
            ThemeId::HighContrast => ThemeId::CorsetObsidian,
        }
    }

    #[allow(dead_code)]
    pub fn all() -> &'static [ThemeId] {
        &[
            ThemeId::CorsetObsidian,
            ThemeId::TokyoNight,
            ThemeId::CatppuccinMocha,
            ThemeId::GruvboxDark,
            ThemeId::Nord,
            ThemeId::HighContrast,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureMode {
    LiveSample {
        pid: u32,
        process_name: String,
    },
    SingleStep {
        pid: u32,
        process_name: String,
        launched: bool,
    },
    SystemEtw,
}

impl CaptureMode {
    #[allow(dead_code)]
    pub fn badge(&self) -> &'static str {
        match self {
            CaptureMode::LiveSample { .. } => "LIVE SAMPLE",
            CaptureMode::SingleStep { .. } => "SINGLE-STEP",
            CaptureMode::SystemEtw => "ALL-CORES ETW",
        }
    }

    pub fn is_single_step(&self) -> bool {
        matches!(self, CaptureMode::SingleStep { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewTab {
    Disassembly,
    Stream,
    Replay,
    FullStack,
}

impl ViewTab {
    pub fn toggle(self) -> Self {
        match self {
            ViewTab::Disassembly => ViewTab::Stream,
            ViewTab::Stream => ViewTab::Disassembly,
            ViewTab::Replay => ViewTab::Disassembly,
            ViewTab::FullStack => ViewTab::Disassembly,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsnCategory {
    ControlFlow,
    CallRet,
    DataMove,
    Arithmetic,
    Bitwise,
    Compare,
    SimdFloat,
    Stack,
    System,
    Nop,
    Other,
}

impl InsnCategory {
    pub fn tag(self) -> &'static str {
        match self {
            InsnCategory::ControlFlow => "FLOW",
            InsnCategory::CallRet => "CALL",
            InsnCategory::DataMove => "MOVE",
            InsnCategory::Arithmetic => "MATH",
            InsnCategory::Bitwise => "BITS",
            InsnCategory::Compare => "CMP ",
            InsnCategory::SimdFloat => "SIMD",
            InsnCategory::Stack => "STCK",
            InsnCategory::System => "SYS ",
            InsnCategory::Nop => "NOP ",
            InsnCategory::Other => "MISC",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            InsnCategory::ControlFlow => "Control Flow",
            InsnCategory::CallRet => "Call / Return",
            InsnCategory::DataMove => "Data Move",
            InsnCategory::Arithmetic => "Arithmetic",
            InsnCategory::Bitwise => "Bitwise / Shift",
            InsnCategory::Compare => "Compare / Test",
            InsnCategory::SimdFloat => "SIMD / Float",
            InsnCategory::Stack => "Stack",
            InsnCategory::System => "System / Trap",
            InsnCategory::Nop => "Padding / NOP",
            InsnCategory::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenKind {
    Mnemonic(InsnCategory),
    Register,
    Number,
    Punctuation,
    Decorator,
    Keyword,
    Label,
    Text,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StyledToken {
    pub text: String,
    pub kind: TokenKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchArc {
    pub from_idx: usize,
    pub to_idx: usize,
    pub lane: usize,
    pub is_backwards: bool,
}

fn default_cat_tag() -> &'static str {
    "MISC"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecodedInsn {
    pub address: u64,
    pub bytes: Vec<u8>,
    pub category: InsnCategory,
    #[serde(skip, default = "default_cat_tag")]
    pub category_tag: &'static str,
    pub tokens: Vec<StyledToken>,
    #[allow(dead_code)]
    pub plain_text: String,
    pub explanation: String,
    pub symbol: Option<String>,
    pub is_rip: bool,
    pub target_addr: Option<u64>,
    pub regs_read: Vec<String>,
    pub regs_written: Vec<String>,
    pub rflags_info: String,
    pub cpu_features: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registers {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub eflags: u32,
    pub xmm: [[u64; 2]; 8],
}

impl Registers {
    pub fn as_gpr_pairs(&self) -> [(&'static str, u64); 17] {
        [
            ("RAX", self.rax),
            ("RBX", self.rbx),
            ("RCX", self.rcx),
            ("RDX", self.rdx),
            ("RSI", self.rsi),
            ("RDI", self.rdi),
            ("RBP", self.rbp),
            ("RSP", self.rsp),
            ("R8 ", self.r8),
            ("R9 ", self.r9),
            ("R10", self.r10),
            ("R11", self.r11),
            ("R12", self.r12),
            ("R13", self.r13),
            ("R14", self.r14),
            ("R15", self.r15),
            ("RIP", self.rip),
        ]
    }

    pub fn cf(&self) -> bool {
        (self.eflags & (1 << 0)) != 0
    }
    pub fn pf(&self) -> bool {
        (self.eflags & (1 << 2)) != 0
    }
    pub fn af(&self) -> bool {
        (self.eflags & (1 << 4)) != 0
    }
    pub fn zf(&self) -> bool {
        (self.eflags & (1 << 6)) != 0
    }
    pub fn sf(&self) -> bool {
        (self.eflags & (1 << 7)) != 0
    }
    #[allow(dead_code)]
    pub fn tf(&self) -> bool {
        (self.eflags & (1 << 8)) != 0
    }
    pub fn if_flag(&self) -> bool {
        (self.eflags & (1 << 9)) != 0
    }
    pub fn df(&self) -> bool {
        (self.eflags & (1 << 10)) != 0
    }
    pub fn of(&self) -> bool {
        (self.eflags & (1 << 11)) != 0
    }

    pub fn flag_badges(&self) -> [(&'static str, bool); 8] {
        [
            ("ZF", self.zf()),
            ("CF", self.cf()),
            ("SF", self.sf()),
            ("OF", self.of()),
            ("PF", self.pf()),
            ("AF", self.af()),
            ("DF", self.df()),
            ("IF", self.if_flag()),
        ]
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StackSlot {
    pub offset: usize,
    pub address: u64,
    pub value: u64,
    pub changed: bool,
    pub annotation: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TraceEntry {
    pub seq: u64,
    pub core: Option<u16>,
    pub pid: u32,
    pub process_name: String,
    #[allow(dead_code)]
    pub tid: u32,
    #[allow(dead_code)]
    pub symbol: Option<String>,
    pub insn: DecodedInsn,
    pub repeat_count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub threads: u32,
    pub cpu_percent: f32,
    pub working_set_kb: u64,
    pub arch: &'static str,
    pub accessible: bool,
    pub excluded_reason: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MemoryTarget {
    FollowRegister(String),
    FixedAddress(u64),
}

impl Default for MemoryTarget {
    fn default() -> Self {
        MemoryTarget::FollowRegister("RSP".to_string())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryDump {
    pub base_addr: u64,
    pub bytes: Vec<u8>,
    pub prev_bytes: Vec<u8>,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegion {
    pub base: u64,
    pub size: u64,
    pub state: String,
    pub region_type: String,
    pub protect: String,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
    pub module: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadSnapshot {
    pub tid: u32,
    pub symbol: Option<String>,
    pub regs: Registers,
    pub disasm: Vec<DecodedInsn>,
    pub stack: Vec<StackSlot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketEntry {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub state: String,
    pub app_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiWindowNode {
    pub hwnd: u64,
    pub parent_hwnd: u64,
    pub depth: usize,
    pub class_name: String,
    pub title: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub visible: bool,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OsiLayerSummary {
    pub layer: u8,
    pub name: String,
    pub title: String,
    pub summary: String,
    pub items: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FullSnapshot {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process_name: String,
    pub image_path: String,
    pub frozen_capture: bool,
    pub handle_count: u32,
    pub gdi_objects: u32,
    pub user_objects: u32,
    pub total_committed_kb: u64,
    pub threads: Vec<ThreadSnapshot>,
    pub memory_regions: Vec<MemoryRegion>,
    pub modules: Vec<ModuleEntry>,
    pub sockets: Vec<SocketEntry>,
    pub windows: Vec<UiWindowNode>,
    pub osi_layers: Vec<OsiLayerSummary>,
    pub ui_screenshot_path: Option<String>,
    pub saved_json_path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchMode {
    Execute,
    Write,
    ReadWrite,
}

impl WatchMode {
    pub fn label(self) -> &'static str {
        match self {
            WatchMode::Execute => "X",
            WatchMode::Write => "W",
            WatchMode::ReadWrite => "RW",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakpointKind {
    SoftwareExec,
    HardwareWatch { mode: WatchMode, size: u8 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakpointInfo {
    pub id: u32,
    pub address: u64,
    pub symbol: Option<String>,
    pub kind: BreakpointKind,
    pub enabled: bool,
    pub hit_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleEntry {
    pub name: String,
    pub base: u64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportEntry {
    pub name: String,
    pub address: u64,
    pub rva: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryHit {
    pub address: u64,
    pub preview: String,
    pub module: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SearchQuery {
    Ascii(String),
    Utf16(String),
    HexPattern(Vec<Option<u8>>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuSnapshot {
    pub mode: CaptureMode,
    pub paused: bool,
    #[allow(dead_code)]
    pub timestamp_ms: u64,
    pub pid: u32,
    pub tid: u32,
    pub process_name: String,
    pub core: Option<u16>,
    pub current_symbol: Option<String>,
    pub regs: Option<Registers>,
    pub prev_regs: Option<Registers>,
    pub disasm: Vec<DecodedInsn>,
    pub branch_arcs: Vec<BranchArc>,
    pub stack: Vec<StackSlot>,
    pub memory_dump: Option<MemoryDump>,
    pub inline_derefs: Vec<String>,
    pub disasm_override_addr: Option<u64>,
    pub core_hits: Vec<u64>,
    pub samples_per_sec: f32,
    pub total_samples: u64,
    pub status_message: Option<String>,
    pub error_message: Option<String>,
}

impl Default for CpuSnapshot {
    fn default() -> Self {
        Self {
            mode: CaptureMode::LiveSample {
                pid: 0,
                process_name: "Waiting...".to_string(),
            },
            paused: false,
            timestamp_ms: 0,
            pid: 0,
            tid: 0,
            process_name: "Waiting...".to_string(),
            core: None,
            current_symbol: None,
            regs: None,
            prev_regs: None,
            disasm: Vec::new(),
            branch_arcs: Vec::new(),
            stack: Vec::new(),
            memory_dump: None,
            inline_derefs: Vec::new(),
            disasm_override_addr: None,
            core_hits: Vec::new(),
            samples_per_sec: 0.0,
            total_samples: 0,
            status_message: Some("Starting CPU capture...".to_string()),
            error_message: None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum EngineCommand {
    AttachSample(u32, String),
    AttachStep(u32, String),
    LaunchProgram {
        path: String,
        args: Vec<String>,
        single_step: bool,
    },
    LaunchDemo {
        single_step: bool,
    },
    StartSystemEtw,
    TogglePause,
    StepOnce,
    RunFree,
    StepOver,
    StepOut,
    SetRateHz(f32),
    SetSyntax(SyntaxMode),
    RefreshProcesses,
    ClearStream,
    StartRecording(Option<String>),
    StopRecording,
    SetMemoryTarget(MemoryTarget),
    DisasmAt(Option<u64>),
    AddSoftwareBreakpoint {
        addr: u64,
        symbol: Option<String>,
    },
    AddHardwareWatchpoint {
        addr: u64,
        mode: WatchMode,
        size: u8,
    },
    RemoveBreakpoint(u32),
    ClearBreakpoints,
    SetRegister {
        name: String,
        value: u64,
    },
    RefreshModules,
    LoadModuleExports {
        module_name: String,
        filter: String,
    },
    RefreshMemoryMap,
    DumpMemoryRegion {
        addr: u64,
        len: usize,
        path: Option<String>,
    },
    WriteMemoryBytes {
        addr: u64,
        bytes: Vec<u8>,
    },
    CaptureFullSnapshot,
    FreezeTarget,
    ThawTarget,
    SearchMemory(SearchQuery),
    RunConsoleCommand(String),
    ToggleHotkey(bool),
    Shutdown,
}

pub struct SharedViewState {
    pub snapshot: CpuSnapshot,
    pub stream: VecDeque<TraceEntry>,
    pub processes: Vec<ProcessInfo>,
    pub syntax: SyntaxMode,
    pub rate_hz: f32,
    pub is_admin: bool,
    pub logical_cores: usize,
    pub recording_path: Option<String>,
    pub recording_frames: u64,
    pub recording_started_ms: Option<u64>,
    pub memory_target: MemoryTarget,
    pub breakpoints: Vec<BreakpointInfo>,
    pub modules: Vec<ModuleEntry>,
    pub selected_module_exports: Vec<ExportEntry>,
    pub memory_regions: Vec<MemoryRegion>,
    pub full_snapshot: Option<FullSnapshot>,
    pub target_frozen: bool,
    pub search_hits: Vec<MemoryHit>,
    pub command_log: VecDeque<String>,
    pub hotkey_enabled: bool,
    pub api_addr: Option<String>,
    pub version: u64,
}

impl SharedViewState {
    pub fn new(syntax: SyntaxMode, rate_hz: f32, is_admin: bool, logical_cores: usize) -> Self {
        Self {
            snapshot: CpuSnapshot::default(),
            stream: VecDeque::with_capacity(2048),
            processes: Vec::new(),
            syntax,
            rate_hz,
            is_admin,
            logical_cores,
            recording_path: None,
            recording_frames: 0,
            recording_started_ms: None,
            memory_target: MemoryTarget::default(),
            breakpoints: Vec::new(),
            modules: Vec::new(),
            selected_module_exports: Vec::new(),
            memory_regions: Vec::new(),
            full_snapshot: None,
            target_frozen: false,
            search_hits: Vec::new(),
            command_log: VecDeque::with_capacity(64),
            hotkey_enabled: false,
            api_addr: None,
            version: 0,
        }
    }
}

# Architecture

AssemView separates capture backends, x86-64 decoding, plain-English translation, and the two UI frontends around a single shared state container.

## Data Flow

```mermaid
flowchart LR
    Sampler["win/sampler.rs (SuspendThread + GetThreadContext)"] --> Engine["engine.rs (Background Engine)"]
    Debugger["win/debugger.rs (Win32 Debug Loop + Trap Flag)"] --> Engine
    Etw["win/etw.rs (ETW SampledProfile All-Cores)"] --> Engine
    Memory["win/memory.rs (RPM + PE Export & Kernel Cache)"] --> Sampler
    Memory --> Debugger
    Memory --> Etw
    Engine --> Disasm["disasm.rs (iced-x86 + Backwards RIP Sync)"]
    Disasm --> Explain["explain.rs (Category Tags + Plain English)"]
    Explain --> State["SharedViewState (Arc<Mutex<...>>)"]
    State --> Gui["gui/mod.rs (eframe / egui glow)"]
    State --> Tui["tui/mod.rs (ratatui TrueColor)"]
```

## Key Design Details

### 1. Backwards-Sync Alignment Around `RIP` (`src/disasm.rs`)

x86-64 instructions are variable length (1 to 15 bytes). Reading `RIP - 64` bytes and decoding blindly from byte 0 almost always lands mid-instruction and produces garbage until the stream happens to re-sync.

To keep pre-`RIP` context accurate without sacrificing `RIP` accuracy:

1. `find_synced_pre_instructions` scans candidate byte offsets before `rip_offset` (up to 64 bytes back) and picks the starting offset whose decoded instruction stream hits `rip` exactly with zero `Code::INVALID` instructions and the longest valid chain.
2. From `rip_offset` forward, decoding always restarts directly at `rip` so the active instruction and following instructions are guaranteed aligned even if the bytes before `rip` cross a function boundary or jump table.

### 2. Thread-Safe Live Sampling (`src/win/sampler.rs`)

`GetThreadContext` on x86-64 requires a 16-byte aligned `CONTEXT` structure; unaligned structs fail or corrupt reads on some Windows builds. AssemView wraps `CONTEXT` in `#[repr(C, align(16))] struct AlignedContext(CONTEXT)`.

Every thread suspension uses an RAII `SuspendGuard(HANDLE)` whose `Drop` unconditionally calls `ResumeThread`, keeping suspend durations to a few microseconds and guaranteeing threads are never left suspended on early errors.

### 3. Single-Step Debugging (`src/win/debugger.rs`)

In single-step mode, a dedicated thread runs `WaitForDebugEvent`. After the initial `EXCEPTION_BREAKPOINT` attach/loader break, it sets bit 8 (`0x100`, Trap Flag) in `CONTEXT.EFlags`. Each executed instruction raises `EXCEPTION_SINGLE_STEP`, captures full GPR/XMM registers, stack slots, and disassembly, and waits on a `Condvar` controlled by `Pause`, `Step Once`, and `Rate Hz` before re-arming the Trap Flag and calling `ContinueDebugEvent`.

### 4. In-Memory and On-Disk PE Symbol Resolution (`src/win/memory.rs`)

To keep the binary self-contained without needing `dbghelp.dll` symbol server downloads:

- **User-mode processes:** `SymbolCache` enumerates loaded modules via `K32EnumProcessModulesEx` and lazily parses each module's DOS/NT PE headers and Export Address Table directly out of target process memory via `ReadProcessMemory`.
- **Kernel-mode ETW hits:** `KernelSymbolCache` enumerates drivers with `K32EnumDeviceDrivers`, translates `\SystemRoot\` paths to `%SystemRoot%`, parses on-disk PE section headers and exports, and reads `.text` machine bytes at the matching file offset.

### 5. Plain-English Explainer (`src/explain.rs`)

`classify_category` assigns one of 11 semantic categories (`ControlFlow`, `CallRet`, `DataMove`, `Arithmetic`, `Bitwise`, `Compare`, `SimdFloat`, `Stack`, `System`, `Nop`, `Other`) so mnemonic colors stay consistent across Intel, AT&T, and NASM syntaxes. `explain_instruction` handles common x86-64 idioms (`xor reg, reg`, `sub rsp, imm`, `test reg, reg`, `endbr64`) and falls back to `iced_x86::InstructionInfoFactory` register read/write metadata so no valid instruction displays a blank description.

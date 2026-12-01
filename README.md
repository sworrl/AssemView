<div align="center">
  <img src="assets/icons/assemview-128.png" alt="AssemView icon" width="112" height="112" />
  <h1>AssemView</h1>
  <p>Live colored x86-64 CPU assembly viewer for Windows, written in Rust.</p>
</div>

AssemView lets you watch real x86-64 instructions running on your CPU in color, with a plain-English explanation next to every instruction and live registers and stack memory updating beside the code.

It ships with both a native desktop GUI (`assemview-gui.exe`, zero console window) and a CLI / 24-bit TrueColor terminal UI (`assemview.exe` with `eframe`/`egui` and `ratatui`).

<div align="center">
  <img src="assets/screenshots/assemview-gui.png" alt="AssemView Corset Obsidian live CPU assembly viewer" width="960" />
</div>

## Full-Stack Freeze Snapshot (OSI L1-L7) & Virtual Memory Map

Click `Snap All (L1-L7)` (or run `snap` in the `SoftICE>` bar) to suspend every thread in the target process (`SuspendThread`), capture registers and disassembly across all threads (L1), query virtual memory regions and loaded DLLs (L2), list TCP/UDP sockets (L3-L4), inspect OS handles, GDI/USER objects, and TLS/render stacks (L5-L6), and walk visible HWND trees plus `PrintWindow` UI surfaces (L7) into a single `.asvsnap.json` file. Open the `MemMap` tab (`map`) to filter `COMMIT`/`RESERVE`, `RX`, `RW`, and `RWX` regions or dump any region to `.bin` plus `.bin.json`.

<div align="center">
  <img src="assets/screenshots/assemview-fullstack-osi.png" alt="AssemView Full-Stack L1-L7 OSI Snapshot and Virtual Memory Map" width="960" />
</div>

## Features

- **Corset Obsidian workstation UI + TrueColor TUI:** Frameless custom titlebar, left command rail with bordered Process Explorer cards (PID, `x64`/`x86` arch, CPU%, RAM, thread count), center code canvas, and tabbed right telemetry dock (`Stack`, `Hex Dump`, `MemMap`, `Modules`, `Search`, `Breaks`). Pass `--tui` for Windows Terminal.
- **Full-Stack Freeze and L1-L7 OSI Snapshot (`Snap All` / `snap`):** Suspend all threads in the target process to capture an atomic snapshot spanning Layer 1 (per-thread registers and x86-64 disassembly), Layer 2 (`VirtualQueryEx` memory map and loaded PE modules), Layers 3-4 (TCP/UDP sockets and port hints), Layers 5-6 (handles, GDI/USER objects, crypto/TLS and renderer stacks), and Layer 7 (HWND/child control hierarchy plus `PrintWindow` PNG preview), saved as `.asvsnap.json` and `_ui.png`.
- **Virtual Memory Map, Raw Region Capture, and Live Patching:** Inspect committed/reserved memory regions (`MemMap` tab, `map`), save regions to `.bin` plus `.bin.json` sidecar (`dump`), walk 64-bit pointer chains, or patch bytes (`e`/`eb`) with automatic `VirtualProtectEx` and `FlushInstructionCache`.
- **Internal HTTP/JSON and Streaming API (`127.0.0.1:17890`):** Query snapshots, registers, disassembly, memory maps, live bytes, pointer chains, search hits, and frozen L1-L7 captures or subscribe to live NDJSON frames (`/api/v1/stream`) from any external script or developer tool. Supports `--headless` mode and custom `--api-port`.
- **Plain-English translation column:** Every decoded instruction gets a readable explanation next to it (`xor eax, eax` becomes `Zero out EAX`, `sub rsp, 0x28` becomes `Reserve 0x28 (40) bytes on stack`, `jne` explains the exact flags), plus live `Ptr/Str` pointer and string dereferencing in the Inspector bar.
- **SoftICE-style live debugger and console:** Set `0xCC` execution breakpoints (`bpx`, click disassembly address or `BP` gutter) and `DR0..DR3` hardware watchpoints (`bpm <addr|reg> [w|rw|x] [1|2|4|8]`), step over (`F10` / `p`), step out (`so`), resume (`G` / `g`), edit registers (`r rax=1`), browse arbitrary addresses (`u mod!func`), or run commands in the `SoftICE>` bar (`:` in TUI).
- **Live Hex Dump, Module Browser, and Memory Search:** Inspect 192 bytes of live memory (`d rsp`, click any register or stack slot) with byte-level change highlighting, list loaded DLLs and PE exports (`mod`, `exp`), and scan committed process memory for ASCII, UTF-16LE, or hex byte patterns with `??` wildcards (`s`).
- **Global Pop-Up Hotkey (`Ctrl+Alt+A`):** Toggle the system-wide hotkey pill or pass `--hotkey` so `Ctrl+Alt+A` restores AssemView and attaches to the foreground window's process.
- **Record and replay traces (`.asv`):** Press `R` (or click `Record Trace`) to save live registers, disassembly, and stack snapshots to `.asv` NDJSON files. Load recordings via `Load .asv (O)`, drag-and-drop, `Recent`, or `--open <FILE>`, scrub frame by frame, search instructions/symbols, and export readable `.txt` reports.
- **Three capture modes:**
  - **Live Process Sample (default, no Admin needed):** Attaches to the busiest accessible process or a target `--pid` / `--process` and samples `RIP`, registers, stack, and surrounding instructions at 0.5 to 60 Hz.
  - **True Single-Step Debug (`--step` or `D` / `L`):** Uses the Win32 debug loop and `EFlags` Trap Flag to step one instruction at a time and watch each register and stack slot change.
  - **All-Cores ETW Hardware Sampler (`--system` or `E`, requires Admin):** Uses Windows ETW `SampledProfile` across all logical cores and resolves both user-mode exports and kernel driver images (`ntoskrnl.exe`, `.sys` files).
- **Syntax and color themes:** Switch between Intel, AT&T, and NASM syntax on the fly, and cycle six color themes (`Corset Obsidian`, `Tokyo Night`, `Catppuccin Mocha`, `Gruvbox Dark`, `Nord`, `High Contrast`).
- **Live register and stack diffs:** General-purpose registers (`RAX`..`R15`, `RIP`), decoded `RFLAGS` badges, collapsible `XMM0..XMM7` lanes, and `[RSP+offset]` stack slots highlight in yellow whenever a value changes.

## Install

### Option 1: Local Windows installer script

Clone the repo and run the installer from PowerShell. It builds `target\release\assemview.exe`, puts it on your PATH, and creates Start Menu and Desktop shortcuts with the custom icons.

```powershell
git clone https://github.com/sworrl/AssemView.git
cd AssemView
.\scripts\install.ps1
```

If you downloaded a release zip from GitHub Releases, extract it and run:

```powershell
.\scripts\install.ps1 -SkipBuild
```

To remove the installed binary and shortcuts later:

```powershell
.\scripts\uninstall.ps1
```

### Option 2: Build from source with Cargo

```powershell
cargo build --release
.\target\release\assemview.exe
```

Or install directly into Cargo's bin folder:

```powershell
cargo install --path .
```

## Quick Start

```powershell
# Native desktop GUI (auto-attaches to the busiest accessible process)
assemview

# 24-bit TrueColor terminal UI
assemview --tui

# Built-in x86-64 demo workload in instruction-by-instruction single-step mode
assemview --demo --step

# Record a trace to file or open a saved .asv recording in Replay Viewer
assemview --demo --step --record trace.asv
assemview --open trace.asv

# Watch a specific process by name or PID
assemview --process notepad.exe
assemview --pid 1234

# Launch any executable and step through it
assemview --launch C:\Windows\System32\notepad.exe --step

# All-cores ETW hardware sampler (run from an elevated Administrator shell)
assemview --system

# Headless capture engine exposing only the local HTTP/JSON + NDJSON API
assemview --pid 1234 --headless --api-port 17890
```

## Local Internal API

Every GUI, TUI, and `--headless` session binds a local HTTP/1.1 API on `127.0.0.1:17890` (`--api-port` to change, `--no-api` to disable). External scripts can read live registers, memory regions, and frozen L1-L7 snapshots or subscribe to real-time NDJSON frames. See [docs/API.md](docs/API.md) for all endpoints.

```powershell
# Health, memory map, live memory read, and atomic L1-L7 snapshot capture
Invoke-RestMethod http://127.0.0.1:17890/api/v1/health
Invoke-RestMethod http://127.0.0.1:17890/api/v1/memory/map | Select-Object -First 10 base, size, protect, module
Invoke-RestMethod "http://127.0.0.1:17890/api/v1/memory/read?addr=0x7FF600001000&len=64"
Invoke-RestMethod -Method Post http://127.0.0.1:17890/api/v1/snapshot/capture
```

```bash
# Subscribe to real-time instruction snapshots as NDJSON
curl -N http://127.0.0.1:17890/api/v1/stream
```

## Instruction Color Tags

| Tag | Category | What it covers |
|---|---|---|
| `FLOW` | Control Flow | Conditional and unconditional jumps (`jmp`, `je`, `jne`, `jg`, `loop`) |
| `CALL` | Call / Return | Function calls and returns (`call`, `ret`) |
| `MOVE` | Data Move | Register/memory copies, address math, conditional moves (`mov`, `lea`, `cmov*`, `xor reg, reg`) |
| `MATH` | Arithmetic | Integer math (`add`, `sub`, `inc`, `dec`, `imul`, `idiv`) |
| `BITS` | Bitwise / Shift | Bit masks, shifts, rotates, bit counting (`and`, `or`, `xor`, `shl`, `shr`, `popcnt`) |
| `CMP ` | Compare / Test | Flag-setting checks (`cmp`, `test`, `cmps*`, `scas*`) |
| `SIMD` | SIMD / Float | SSE/AVX vector and scalar floating-point instructions |
| `STCK` | Stack | Stack frame operations (`push`, `pop`, `leave`, `enter`) |
| `SYS ` | System / Trap | Kernel transitions and CPU queries (`syscall`, `cpuid`, `rdtsc`, `int3`) |
| `NOP ` | Padding / NOP | Alignment padding and CET landing pads (`nop`, `endbr64`) |

## CLI Options

| Flag | Default | Description |
|---|---|---|
| `--gui` | default | Launch the native desktop GUI |
| `--tui` | off | Launch the 24-bit TrueColor terminal UI |
| `--pid <PID>` | auto | Attach to a specific process ID on startup |
| `--process <NAME>` | auto | Attach to the first accessible process matching `NAME` |
| `--launch <PATH>` | none | Launch an executable to inspect |
| `--args <ARGS...>` | none | Arguments passed to `--launch` |
| `--step` | off | Enable true single-step debug mode |
| `--demo` | off | Watch the built-in x86-64 demo workload |
| `--system` | off | Start in Admin all-cores ETW sampling mode |
| `--syntax <MODE>` | `intel` | `intel`, `att`, or `nasm` |
| `--theme <THEME>` | `corset` | `corset`, `tokyo`, `catppuccin`, `gruvbox`, `nord`, or `contrast` |
| `--rate <HZ>` | `10.0` | Sampling or stepping rate from `0.5` to `60.0` Hz |
| `--record <PATH>` | none | Start recording frames to a `.asv` trace file immediately |
| `--open <PATH>` | none | Open a saved `.asv` trace directly in Replay Viewer mode |
| `--hotkey` | off | Enable the global `Ctrl+Alt+A` pop-up hotkey on startup |
| `--api-port <PORT>` | `17890` | Bind the local HTTP/JSON and NDJSON streaming API on `127.0.0.1` |
| `--no-api` | off | Disable the local HTTP internal API server |
| `--headless` | off | Run capture engine and HTTP API without launching GUI or TUI |

## Keyboard Shortcuts

| Key | Action |
|---|---|
| `Space` | Pause / Resume capture (or Play / Pause in Replay mode) |
| `N` | Step one instruction (`t` in Step mode / Replay) or sample once |
| `F10` | Step over next `call` instruction in single-step mode |
| `G` | Resume free execution until a breakpoint or watchpoint hits |
| `R` | Start / Stop recording to a `.asv` file |
| `O` | Open `.asv` recording via native Windows file dialog (GUI) |
| `Left` / `Right` | Scrub previous / next recorded frame in Replay Viewer |
| `P` | Toggle Process Explorer (GUI) or open Process Picker (TUI) |
| `M` | Switch bottom-right pane between Stack and Hex Dump (TUI) |
| `:` | Open SoftICE command prompt (TUI) |
| `Ctrl+Alt+A` | Global pop-up hotkey when enabled: focus window and attach foreground app |
| `L` | Open Launch Program dialog (GUI) |
| `D` | Launch built-in demo workload in single-step mode |
| `E` | Toggle All-Cores ETW hardware sampler (Admin) |
| `V` | Switch between Live Disassembly (around `RIP`) and Execution Stream |
| `S` | Cycle Intel / AT&T / NASM syntax (TUI; button in GUI) |
| `T` | Cycle color theme |
| `H` | Toggle raw machine-code hex bytes column |
| `X` | Toggle plain-English explanation column |
| `+` / `-` | Increase or decrease sampling/stepping rate |
| `?` | Show help overlay (TUI) |
| `Q` / `Esc` | Quit (TUI) or close modal |

## Documentation

- [Usage Guide](docs/USAGE.md): capture modes, UI panels, safety exclusions, and Windows troubleshooting
- [Internal API](docs/API.md): localhost HTTP/JSON endpoints, NDJSON streaming, and client examples
- [Architecture](docs/ARCHITECTURE.md): data pipeline, backwards-sync RIP alignment, PE export parsing, and ETW decoding
- [Icon Set](docs/ICONS.md): bespoke PNG, ICO, and SVG icon catalog and color palette
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [License (MIT)](LICENSE)

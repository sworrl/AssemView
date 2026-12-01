# Usage Guide

This guide covers how AssemView captures instructions on Windows, what each panel shows, and how to handle common Windows permission prompts.

## Choosing a Capture Mode

### 1. Live Process Sample (default)

When you run `assemview` with no flags, it enumerates running processes, picks the busiest accessible process outside the safety exclusion list, and samples its busiest thread at your chosen rate (default 10 Hz).

- Does not require Administrator rights for normal user processes you own.
- Briefly suspends the target thread (`SuspendThread`), reads its 64-bit `CONTEXT` (`GetThreadContext`), resumes it via an RAII guard, and reads 192 bytes of code around `RIP` plus 18 stack qwords at `RSP`.
- Best for watching a running application, game, or compiler without slowing it down.

### 2. True Single-Step Mode (`--step`)

If you want to watch the CPU execute one exact instruction at a time instead of periodic snapshots, use single-step mode:

```powershell
assemview --demo --step
assemview --launch C:\path\to\app.exe --step
```

Or press `D` inside the GUI or TUI to launch the built-in demo workload in single-step mode, or `P` to open the Process Picker and choose `Attach & Step`.

- Uses the Win32 Debug API (`WaitForDebugEvent` / `ContinueDebugEvent`) and sets the x86-64 Trap Flag (`EFlags |= 0x100`).
- Press `Space` to pause on an instruction, then press `N` to advance one instruction at a time and watch registers and stack slots light up in yellow as they change.
- If you attach to an existing process in single-step mode, `DebugSetProcessKillOnExit(0)` is set so closing AssemView detaches cleanly without killing the target process.

### 3. All-Cores ETW Hardware Sampler (`--system`)

Windows ETW `SampledProfile` captures hardware instruction pointer samples across every logical CPU core on the machine, including kernel mode.

```powershell
assemview --system
```

- Requires running AssemView as Administrator. In the GUI, clicking `Relaunch Admin` triggers a UAC prompt and restarts elevated in `--system` mode.
- Shows a live activity bar across all logical cores at the top of the disassembly pane (`C00`..`C23` on a 24-thread CPU).
- Resolves kernel addresses (`>= 0xFFFF800000000000`) against loaded drivers (`ntoskrnl.exe`, `.sys` drivers) and reads the matching `.text` bytes from disk so you can see real kernel assembly alongside user-mode processes.
- Note: ETW `SampledProfile` events provide `RIP`, `PID`, `TID`, and core index, not full register dumps, so the Register and Stack panels stay empty in ETW mode.

## Reading the Interface

### Bespoke Corset Obsidian Workstation Layout

- **Custom Titlebar:** Drag anywhere on the top bar to move the window, double-click to maximize, and view live telemetry capsules (target process, logical core count, sample rate, and active recording or replay status).
- **Left Command Rail:** One-click `Record Trace (R)`, `Load .asv (O)`, `Recent`, and `Launch (L)` buttons at the top, navigation pills (`Live Disassembly`, `Execution Stream`, `Replay Viewer`, `Demo Single-Step`, `All-Cores ETW`), and the live **Process Explorer** below. Click any `Ready` process in the list to watch it live immediately, or click `Step` on a row to attach in single-step mode.
- **Center Workspace:** Displays the context header card, optional recording or replay scrubber bar, colored disassembly or execution stream, and bottom instruction inspector.
- **Right Telemetry Dock:** Shows live `CPU Registers`, `RFLAGS` badges, collapsible `XMM0..XMM7`, and `Live Stack (RSP)`.

## Recording and Replay (`.asv`)

1. **Record a live trace:** Click `Record Trace (R)` (or press `R` in GUI or TUI) to stream every captured frame (registers, stack slots, branch arcs, and decoded instructions) to an NDJSON `.asv` file under `%USERPROFILE%\Documents\AssemView\recordings\`.
2. **Load and inspect a saved file:** Click `Load .asv (O)` or `Recent`, drag and drop any `.asv` file onto the window, or pass `--open path\to\trace.asv` from the command line.
3. **Scrub and search:** Use the timeline slider, `|<`, `<`, `Play/Pause`, `>`, `>|`, or `Left`/`Right` arrows to step forward and backward through recorded frames. Register diffs highlight between adjacent recorded frames just like live stepping. Type an instruction or symbol in `Find Next` to jump straight to matching frames.
4. **Export readable text:** Click `Export .txt` in the Replay bar to save an assembly + plain-English + register dump report.

### Left Pane: Code View

Switch between two tabs with `V` or the tab buttons:

- **Live Disassembly (Around RIP):** Shows up to 12 synced instructions before `RIP`, highlights the current `RIP` row with `=>`, and shows up to 28 instructions ahead. Branch arrows (`v`, `^`, `|`, `>`) in the gutter show local loops and jumps inside the window.
- **Execution Stream:** A chronological river of executed instructions. Tight loops are coalesced onto one line with a repeat counter (`x142`) so the feed stays readable.

Click any row (or use Up/Down in the TUI) to inspect its raw bytes, registers read/written, RFLAGS behavior, CPU ISA extension (`SSE2`, `AVX2`, etc.), and resolved symbol in the bottom bar.

### Right Pane: Registers and Stack

- **CPU Registers:** Displays `RAX`..`R15` and `RIP` in two columns. Any register whose value changed since the prior frame turns yellow with `*`.
- **RFLAGS Badges:** Shows `ZF`, `CF`, `SF`, `OF`, `PF`, `AF`, `DF`, and `IF` in green when set and muted gray when cleared.
- **XMM0..XMM7 (GUI):** Expand the checkbox to inspect 128-bit SIMD lanes in hex and `f64` values.
- **Live Stack (`RSP`):** Shows `[RSP+0x00]` through `[RSP+0x88]`. Return addresses or code pointers resolve to `module!export+0xoff` when possible; printable byte sequences show an inline ASCII preview.

## Safety Exclusions

To keep AssemView from freezing your desktop, terminal, or Windows session, the following processes are never auto-selected and cannot be attached to from the Process Picker:

- `assemview.exe` itself and its parent terminal/console chain up to `explorer.exe`.
- Critical Windows session and kernel pseudo-processes: `System`, `Registry`, `Memory Compression`, `Secure System`, `csrss.exe`, `dwm.exe`, `winlogon.exe`, `wininit.exe`, `smss.exe`, `services.exe`, and `lsass.exe`.

## Troubleshooting

- **"Access Denied (Needs Admin)" in Process Picker:** The process is running elevated, under another user account, or as a Protected Process Light (PPL) service. Normal elevated targets work when you relaunch AssemView as Administrator; PPL anti-cheat or Windows Defender processes (`MsMpEng.exe`) are protected by the kernel even from Admin.
- **"StartTraceW failed (Win32 error 5)" in ETW mode:** ETW kernel/profile tracing requires an elevated Administrator token. Use `Relaunch Admin` in the GUI or run from an Administrator PowerShell window.
- **Blank disassembly in ETW mode for a specific driver:** If a third-party driver's `.sys` file is missing from the reported device driver path or packed, AssemView still resolves the driver name and offset when exports exist, even if machine bytes cannot be read from disk.

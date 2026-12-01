# Changelog

## v0.2.0 (2026-11-30)

SoftICE-inspired debugging workflow additions and Process Explorer upgrade.

- Upgraded Process Explorer cards in the GUI with bordered alternating rows, painted status indicators, `x64`/`x86` architecture tags, working-set RAM usage, thread counts, `PPID` tooltips, proportional CPU bars, and filter counts.
- Added Live Hex + ASCII Memory Dump (`d <addr|reg>`) with byte-level change highlighting and click-to-dump links from CPU Registers and Stack slots.
- Added user-mode `0xCC` execution breakpoints (`bpx <addr|mod!func>`, clickable `BP` gutter badges) and hardware debug-register watchpoints (`bpm <addr|reg> [w|rw|x] [1|2|4|8]` on `DR0..DR3`/`DR7`).
- Added `Step Over (F10)` (`p`), `Step Out` (`so`), `Go (G)` (`g`), live register modification (`r reg=val`), and arbitrary address disassembly (`u <addr|mod!func>` with `Return to RIP`).
- Added persistent `SoftICE>` command console in the GUI (`:` prompt in TUI) supporting `u`, `d`, `bpx`, `bpm`, `bl`, `bc`, `r`, `g`, `t`, `p`, `so`, `s`, `mod`, `exp`, and `help`.
- Added loaded module and PE export browser (`Modules` tab) plus committed-memory search (`Search` tab) for ASCII, UTF-16LE, and hex AoB patterns with `??` wildcards.
- Added `Ptr/Str:` inline pointer and string dereferencing chips in the Inspector bar and a global pop-up hotkey (`Ctrl+Alt+A`, `--hotkey`) that restores AssemView and attaches to the foreground window's process.

## v0.1.0 (2026-11-30)

Initial public release of AssemView for Windows x86-64.

- Added native desktop GUI (`assemview-gui.exe`, `eframe`/`egui` with `glow`) and CLI / 24-bit TrueColor terminal UI (`assemview.exe`, `ratatui`).
- Added bespoke Corset Obsidian frameless workstation UI with custom titlebar, left command rail, always-visible live Process Explorer, context header, and right register/stack telemetry dock.
- Added trace recording to `.asv` NDJSON files, native Windows Open/Save file dialogs, drag-and-drop loading, Replay Viewer with timeline scrubbing and search, and `.txt` report export (`--record` and `--open`).
- Added x86-64 disassembly using `iced-x86` with backwards-sync `RIP` alignment, branch gutter arcs, Intel/AT&T/NASM syntax switching, and plain-English explanations for every instruction.
- Added three live capture modes: Live Process Sampling (`SuspendThread` + `GetThreadContext`), Win32 Trap Flag Single-Step Debugging, and Admin-only All-Cores ETW `SampledProfile` sampling with user and kernel PE symbol resolution.
- Added six color themes (`Corset Obsidian`, `Tokyo Night`, `Catppuccin Mocha`, `Gruvbox Dark`, `Nord`, `High Contrast`).
- Added live general-purpose register diffs, `RFLAGS` badges, `XMM0..XMM7` inspection, and live `[RSP+offset]` stack view.
- Added bespoke PNG, ICO, and SVG icon set embedded into the Windows PE executable and GUI window, plus PowerShell install/uninstall scripts.

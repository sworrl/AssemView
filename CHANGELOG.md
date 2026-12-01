# Changelog

## v0.1.0 (2026-11-30)

Initial public release of AssemView for Windows x86-64.

- Added native desktop GUI (`assemview-gui.exe`, `eframe`/`egui` with `glow`) and CLI / 24-bit TrueColor terminal UI (`assemview.exe`, `ratatui`).
- Added x86-64 disassembly using `iced-x86` with backwards-sync `RIP` alignment, branch gutter arcs, Intel/AT&T/NASM syntax switching, and plain-English explanations for every instruction.
- Added three live capture modes: Live Process Sampling (`SuspendThread` + `GetThreadContext`), Win32 Trap Flag Single-Step Debugging, and Admin-only All-Cores ETW `SampledProfile` sampling with user and kernel PE symbol resolution.
- Added five color themes (`Tokyo Night`, `Catppuccin Mocha`, `Gruvbox Dark`, `Nord`, `High Contrast`).
- Added live general-purpose register diffs, `RFLAGS` badges, `XMM0..XMM7` inspection, and live `[RSP+offset]` stack view.
- Added bespoke PNG, ICO, and SVG icon set embedded into the Windows PE executable and GUI window, plus PowerShell install/uninstall scripts.

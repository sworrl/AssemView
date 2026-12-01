# Contributing to AssemView

Thanks for wanting to help improve AssemView.

## Requirements

- Windows 10 or Windows 11 (x86-64)
- Rust toolchain (`x86_64-pc-windows-gnu` with MinGW-W64 `windres`, or `x86_64-pc-windows-msvc` with Windows SDK `rc.exe`)

## Build and Test

```powershell
cargo fmt --check
cargo test
cargo build --release
```

## Code Layout

- `src/model.rs`: shared snapshot, instruction, register, and command types
- `src/theme.rs`: RGB palettes for both GUI and TUI
- `src/disasm.rs`: `iced-x86` decoding, backwards `RIP` alignment, token coloring, and branch arcs
- `src/explain.rs`: instruction categorization and plain-English translation
- `src/win/`: Windows process enumeration, PE export/kernel symbol resolution, live thread sampling, Trap Flag single-step debugger, and ETW `SampledProfile` consumer
- `src/engine.rs`: background worker coordinating capture modes and sample coalescing
- `src/gui/mod.rs`: `eframe`/`egui` desktop window
- `src/tui/mod.rs`: `ratatui` 24-bit TrueColor terminal UI

## Pull Requests

- Keep changes focused and add unit tests for new instruction explainers, disassembler edge cases, or Windows parsing helpers.
- Verify `cargo test` and `cargo build --release` succeed with zero warnings before opening a PR.

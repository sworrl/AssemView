# Bespoke Icon Set

AssemView includes a custom-designed hardware/syntax icon family built around the default Tokyo Night palette.

## Application & Shortcut Icons

| Asset | Preview | Usage |
|---|---|---|
| `assets/icons/assemview-128.png` | <img src="../assets/icons/assemview-128.png" width="64" height="64" alt="AssemView main icon"/> | Desktop GUI window icon, Windows PE embedded icon (`ICON 1`), Desktop & Start Menu shortcuts |
| `assets/icons/assemview-tui-128.png` | <img src="../assets/icons/assemview-tui-128.png" width="64" height="64" alt="AssemView TUI icon"/> | Terminal UI shortcut icon and PE secondary icon (`ICON 2`) |
| `assets/icons/svg/assemview.svg` | <img src="../assets/icons/svg/assemview.svg" width="64" height="64" alt="AssemView vector icon"/> | Scalable full-color vector mark |
| `assets/icons/svg/assemview-mono.svg` | <img src="../assets/icons/svg/assemview-mono.svg" width="64" height="64" alt="AssemView monochrome icon"/> | Monochrome vector mark (`currentColor`) |
| `assets/icons/svg/assemview-tui.svg` | <img src="../assets/icons/svg/assemview-tui.svg" width="64" height="64" alt="AssemView TUI vector icon"/> | Scalable TUI vector mark |

Available raster sizes in `assets/icons/`:

- `assemview-{16,24,32,48,64,128,256,512}.png` and multi-resolution `assemview.ico` (16 through 256 px)
- `assemview-tui-{16,32,48,64,128,256,512}.png` and multi-resolution `assemview-tui.ico` (16 through 256 px)

## UI & Mode Vector Icons (`assets/icons/svg/`)

| Icon | File | Meaning |
|---|---|---|
| <img src="../assets/icons/svg/mode-live.svg" width="24" height="24"/> | `mode-live.svg` | Live Process Sampling mode |
| <img src="../assets/icons/svg/mode-step.svg" width="24" height="24"/> | `mode-step.svg` | Single-Step Debug mode |
| <img src="../assets/icons/svg/mode-etw.svg" width="24" height="24"/> | `mode-etw.svg` | All-Cores ETW Hardware Sampler mode |
| <img src="../assets/icons/svg/panel-disasm.svg" width="24" height="24"/> | `panel-disasm.svg` | Live Disassembly pane |
| <img src="../assets/icons/svg/panel-stream.svg" width="24" height="24"/> | `panel-stream.svg` | Execution Stream pane |
| <img src="../assets/icons/svg/panel-registers.svg" width="24" height="24"/> | `panel-registers.svg` | CPU Registers pane |
| <img src="../assets/icons/svg/panel-stack.svg" width="24" height="24"/> | `panel-stack.svg` | Live Stack (`RSP`) pane |
| <img src="../assets/icons/svg/action-play.svg" width="24" height="24"/> | `action-play.svg` | Resume capture |
| <img src="../assets/icons/svg/action-pause.svg" width="24" height="24"/> | `action-pause.svg` | Pause capture |
| <img src="../assets/icons/svg/action-step.svg" width="24" height="24"/> | `action-step.svg` | Step one instruction |
| <img src="../assets/icons/svg/action-processes.svg" width="24" height="24"/> | `action-processes.svg` | Open Process Picker |
| <img src="../assets/icons/svg/action-launch.svg" width="24" height="24"/> | `action-launch.svg` | Launch executable |
| <img src="../assets/icons/svg/action-admin.svg" width="24" height="24"/> | `action-admin.svg` | Relaunch as Administrator |
| <img src="../assets/icons/svg/action-theme.svg" width="24" height="24"/> | `action-theme.svg` | Cycle color theme |

## Color Palette

- Obsidian tile background: `#13151F`
- Silicon die surface: `#1A1D2B`
- Highlight row: `#2C3454`
- Gold package pins & active pointer: `#E0AF68`
- Syntax bars: `#7DCFFF` (Data Move), `#FF75A0` (Control Flow), `#9ECE6A` (Arithmetic), `#FF9E64` (Compare), `#BB9AF7` (SIMD), `#73DACA` (Bitwise)

## How Icons Are Embedded

- `assets/assemview.rc` binds `assemview.ico` (resource ID `1`) and `assemview-tui.ico` (resource ID `2`) along with the Windows `VERSIONINFO` block.
- `build.rs` compiles `assets/assemview.rc` via `windres` (MinGW-W64) or `rc.exe` (MSVC) and links the resource object directly into `assemview.exe`.
- `src/gui/mod.rs` embeds `assets/icons/assemview-64.png` at compile time and supplies it to `egui::ViewportBuilder::with_icon` for the window titlebar and taskbar icon.

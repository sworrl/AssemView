pub mod api;
pub mod commands;
pub mod demo_worker;
pub mod disasm;
pub mod engine;
pub mod explain;
pub mod gui;
pub mod model;
pub mod recording;
pub mod theme;
pub mod tui;
pub mod win;

use clap::{Parser, ValueEnum};

use crate::engine::{spawn_engine, InitialTarget};
use crate::model::{EngineCommand, SyntaxMode, ThemeId};
use crate::recording::load_recording;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliSyntax {
    Intel,
    Att,
    Nasm,
}

impl From<CliSyntax> for SyntaxMode {
    fn from(s: CliSyntax) -> Self {
        match s {
            CliSyntax::Intel => SyntaxMode::Intel,
            CliSyntax::Att => SyntaxMode::Att,
            CliSyntax::Nasm => SyntaxMode::Nasm,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTheme {
    Corset,
    Tokyo,
    Catppuccin,
    Gruvbox,
    Nord,
    Contrast,
}

impl From<CliTheme> for ThemeId {
    fn from(t: CliTheme) -> Self {
        match t {
            CliTheme::Corset => ThemeId::CorsetObsidian,
            CliTheme::Tokyo => ThemeId::TokyoNight,
            CliTheme::Catppuccin => ThemeId::CatppuccinMocha,
            CliTheme::Gruvbox => ThemeId::GruvboxDark,
            CliTheme::Nord => ThemeId::Nord,
            CliTheme::Contrast => ThemeId::HighContrast,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "assemview",
    version,
    about = "Live colored x86-64 CPU assembly viewer with plain-English explanations"
)]
struct Cli {
    /// Launch in 24-bit TrueColor terminal UI mode instead of native desktop GUI
    #[arg(long)]
    tui: bool,

    /// Explicitly launch native desktop GUI mode (default)
    #[arg(long)]
    gui: bool,

    /// Attach to a specific process ID on startup
    #[arg(long)]
    pid: Option<u32>,

    /// Attach to the first accessible process matching this name
    #[arg(long)]
    process: Option<String>,

    /// Launch an executable to watch live
    #[arg(long)]
    launch: Option<String>,

    /// Arguments passed to the executable started with --launch
    #[arg(long, num_args = 1..)]
    args: Vec<String>,

    /// Use true instruction-by-instruction single-step debug mode
    #[arg(long)]
    step: bool,

    /// Start watching the built-in demo workload immediately
    #[arg(long)]
    demo: bool,

    /// Start in system-wide all-cores ETW hardware sampling mode (requires Administrator)
    #[arg(long)]
    system: bool,

    /// Assembly display syntax
    #[arg(long, value_enum, default_value_t = CliSyntax::Intel)]
    syntax: CliSyntax,

    /// Color theme
    #[arg(long, value_enum, default_value_t = CliTheme::Corset)]
    theme: CliTheme,

    /// Refresh/step rate in Hz (0.5 to 60.0)
    #[arg(long, default_value_t = 10.0)]
    rate: f32,

    /// Start recording captured frames immediately to a .asv trace file
    #[arg(long)]
    record: Option<String>,

    /// Open a saved .asv recording file directly in Replay Viewer mode
    #[arg(long)]
    open: Option<String>,

    /// Hidden internal flag used for automated OpenGL framebuffer screenshot capture
    #[arg(long, hide = true)]
    screenshot: Option<String>,

    /// Hidden flag to pre-open Full Stack / OSI and MemMap views for screenshot capture
    #[arg(long, hide = true)]
    screenshot_fullstack: bool,

    /// Enable the global SoftICE-style Ctrl+Alt+A pop-up hotkey on startup
    #[arg(long)]
    hotkey: bool,

    /// Port for the local HTTP/JSON & NDJSON internal API server (127.0.0.1)
    #[arg(long, default_value_t = 17890)]
    api_port: u16,

    /// Disable the local HTTP/JSON internal API server
    #[arg(long)]
    no_api: bool,

    /// Run headless (capture engine + internal HTTP API only, without GUI/TUI)
    #[arg(long)]
    headless: bool,

    /// Hidden internal flag used when spawning the built-in demo workload
    #[arg(long, hide = true)]
    internal_demo_worker: bool,
}

pub fn run_app(is_gui_binary: bool) {
    let cli = Cli::parse();

    if cli.internal_demo_worker {
        demo_worker::run();
    }

    let use_tui = cli.tui && !cli.gui && !is_gui_binary;
    if !use_tui && !is_gui_binary {
        win::detach_if_standalone_console();
    }

    win::enable_debug_privilege();

    let initial = if cli.system {
        InitialTarget::SystemEtw
    } else if let Some(path) = cli.launch {
        InitialTarget::Launch {
            path,
            args: cli.args,
            single_step: cli.step,
        }
    } else if cli.demo {
        InitialTarget::Demo {
            single_step: cli.step,
        }
    } else if let Some(pid) = cli.pid {
        InitialTarget::Pid(pid)
    } else if let Some(name) = cli.process {
        InitialTarget::ProcessName(name)
    } else {
        InitialTarget::Auto
    };

    let syntax: SyntaxMode = cli.syntax.into();
    let theme_id: ThemeId = cli.theme.into();
    let initial_recording = match cli.open {
        Some(path) => match load_recording(std::path::Path::new(&path)) {
            Ok(rec) => Some(rec),
            Err(e) => {
                eprintln!("AssemView error opening {path}: {e}");
                std::process::exit(1);
            }
        },
        None => None,
    };

    let engine = spawn_engine(initial, syntax, cli.rate);
    let _api_handle = if !cli.no_api {
        match api::start_api_server(
            cli.api_port,
            std::sync::Arc::clone(&engine.state),
            engine.tx.clone(),
        ) {
            Ok(h) => {
                engine.state.lock().unwrap().api_addr = Some(h.addr.clone());
                Some(h)
            }
            Err(e) => {
                eprintln!("AssemView API warning: {e}");
                None
            }
        }
    } else {
        None
    };

    if cli.hotkey {
        engine.send(EngineCommand::ToggleHotkey(true));
    }
    if let Some(rec_path) = cli.record {
        engine.send(EngineCommand::StartRecording(Some(rec_path)));
    }

    if cli.headless {
        let addr_msg = _api_handle
            .as_ref()
            .map(|h| h.addr.as_str())
            .unwrap_or("disabled");
        println!("AssemView headless engine active. API listening on http://{addr_msg}");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    let res = if use_tui {
        tui::run_tui(engine, theme_id, initial_recording)
    } else {
        gui::run_gui(
            engine,
            theme_id,
            initial_recording,
            cli.screenshot.map(std::path::PathBuf::from),
            cli.screenshot_fullstack,
        )
    };

    if let Err(err) = res {
        eprintln!("AssemView error: {err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn sampler_and_debugger_work_against_live_child() {
        let mut child = Command::new("cmd.exe")
            .args(["/C", "ping -n 3 127.0.0.1 >nul"])
            .spawn()
            .expect("spawn child");
        let pid = child.id();

        std::thread::sleep(Duration::from_millis(80));
        let tids = win::process::list_process_threads(pid);
        assert!(!tids.is_empty());

        let ph = unsafe {
            windows_sys::Win32::System::Threading::OpenProcess(
                windows_sys::Win32::System::Threading::PROCESS_VM_READ
                    | windows_sys::Win32::System::Threading::PROCESS_QUERY_INFORMATION,
                0,
                pid,
            )
        };
        assert!(!ph.is_null());
        let _g = win::SafeHandle(ph);
        let mut sym = win::memory::SymbolCache::new();
        let mem_target = crate::model::MemoryTarget::default();
        let sample = win::sampler::sample_thread(
            ph,
            pid,
            tids[0],
            SyntaxMode::Intel,
            &mut sym,
            &[],
            &mem_target,
            None,
            None,
        )
        .expect("sample_thread should succeed on owned child");
        assert!(sample.regs.rip != 0);
        assert!(!sample.disasm.is_empty());
        assert!(sample.disasm.iter().any(|i| i.is_rip));

        let _ = child.kill();
        let _ = child.wait();

        let control = win::debugger::StepControl::new(false, 60.0, SyntaxMode::Intel, mem_target);
        let ctrl_clone = Arc::clone(&control);
        let frames = Arc::new(Mutex::new(Vec::new()));
        let frames_cb = Arc::clone(&frames);

        let handle = std::thread::spawn(move || {
            win::debugger::run_debugger_loop(
                win::debugger::DebugTarget::LaunchExe {
                    path: "C:\\Windows\\System32\\cmd.exe".to_string(),
                    args: vec!["/C".to_string(), "echo assemview_step_ok >nul".to_string()],
                },
                ctrl_clone,
                move |frame| {
                    let mut guard = frames_cb.lock().unwrap();
                    guard.push((frame.regs.rip, frame.disasm.len(), frame.stack.len()));
                    if guard.len() >= 5 {
                        control.stop.store(true, Ordering::Relaxed);
                        control.notify_all();
                    }
                },
                |_status, _err| {},
            );
        });

        handle.join().expect("debugger thread should join cleanly");
        let captured = frames.lock().unwrap();
        assert!(
            captured.len() >= 2,
            "expected at least 2 single-stepped frames, got {}",
            captured.len()
        );
        assert!(captured.iter().all(|&(rip, dlen, _)| rip != 0 && dlen > 0));
    }
}

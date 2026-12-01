use std::io::{self, Stdout};
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph};
use ratatui::Terminal;

use crate::disasm::{format_arc_gutter, reg_diff_changed};
use crate::engine::EngineHandle;
use crate::model::{
    CaptureMode, CpuSnapshot, DecodedInsn, EngineCommand, ProcessInfo, SyntaxMode, ThemeId,
    TraceEntry, ViewTab,
};
use crate::recording::LoadedRecording;
use crate::theme::Theme;

struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn new() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend)?;
        Ok(Self { terminal })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

pub fn run_tui(
    engine: EngineHandle,
    initial_theme: ThemeId,
    initial_recording: Option<LoadedRecording>,
) -> Result<(), String> {
    let orig_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        orig_hook(info);
    }));

    let mut guard = TerminalGuard::new().map_err(|e| format!("Failed to init terminal: {e}"))?;
    let initial_tab = if initial_recording.is_some() {
        ViewTab::Replay
    } else {
        ViewTab::Disassembly
    };
    let mut app = TuiApp {
        engine,
        theme_id: initial_theme,
        view_tab: initial_tab,
        show_hex: true,
        show_english: true,
        selected_row: 0,
        show_process_picker: false,
        show_help: false,
        proc_filter: String::new(),
        proc_cursor: 0,
        loaded_rec: initial_recording,
        replay_idx: 0,
        replay_playing: false,
        replay_last_step: Instant::now(),
        show_hex_dump: false,
        cmd_mode: false,
        cmd_input: String::new(),
    };

    loop {
        let (
            live_snapshot,
            stream,
            processes,
            syntax,
            rate_hz,
            is_admin,
            logical_cores,
            recording_frames,
            is_recording,
            command_log,
        ) = {
            let st = app.engine.state.lock().unwrap();
            (
                st.snapshot.clone(),
                st.stream.iter().cloned().collect::<Vec<TraceEntry>>(),
                st.processes.clone(),
                st.syntax,
                st.rate_hz,
                st.is_admin,
                st.logical_cores,
                st.recording_frames,
                st.recording_path.is_some(),
                st.command_log.iter().cloned().collect::<Vec<String>>(),
            )
        };

        if app.view_tab == ViewTab::Replay && app.replay_playing {
            if let Some(rec) = &app.loaded_rec {
                let dur = Duration::from_secs_f32((1.0 / rate_hz.max(0.5)).min(2.0));
                if app.replay_last_step.elapsed() >= dur {
                    app.replay_last_step = Instant::now();
                    if app.replay_idx + 1 < rec.frames.len() {
                        app.replay_idx += 1;
                    } else {
                        app.replay_playing = false;
                    }
                }
            }
        }

        let snapshot = if app.view_tab == ViewTab::Replay {
            app.build_replay_snapshot(&live_snapshot)
        } else {
            live_snapshot
        };

        let theme = Theme::for_id(app.theme_id);
        guard
            .terminal
            .draw(|f| {
                app.render(
                    f,
                    &snapshot,
                    &stream,
                    &processes,
                    syntax,
                    rate_hz,
                    is_admin,
                    logical_cores,
                    is_recording,
                    recording_frames,
                    &command_log,
                    &theme,
                );
            })
            .map_err(|e| format!("Terminal draw error: {e}"))?;

        if event::poll(Duration::from_millis(50)).map_err(|e| e.to_string())? {
            if let Event::Key(key) = event::read().map_err(|e| e.to_string())? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    break;
                }
                if app.handle_key(key.code, &processes, syntax, rate_hz, is_recording) {
                    break;
                }
            }
        }
    }

    Ok(())
}

struct TuiApp {
    engine: EngineHandle,
    theme_id: ThemeId,
    view_tab: ViewTab,
    show_hex: bool,
    show_english: bool,
    selected_row: usize,
    show_process_picker: bool,
    show_help: bool,
    proc_filter: String,
    proc_cursor: usize,
    loaded_rec: Option<LoadedRecording>,
    replay_idx: usize,
    replay_playing: bool,
    replay_last_step: Instant,
    show_hex_dump: bool,
    cmd_mode: bool,
    cmd_input: String,
}

impl TuiApp {
    fn build_replay_snapshot(&self, fallback: &CpuSnapshot) -> CpuSnapshot {
        let Some(rec) = &self.loaded_rec else {
            return fallback.clone();
        };
        let Some(frame) = rec.frames.get(self.replay_idx) else {
            return fallback.clone();
        };
        let prev_regs = if self.replay_idx > 0 {
            rec.frames[self.replay_idx - 1].regs.clone()
        } else {
            None
        };
        CpuSnapshot {
            mode: CaptureMode::SingleStep {
                pid: frame.pid,
                process_name: frame.process_name.clone(),
                launched: false,
            },
            paused: !self.replay_playing,
            timestamp_ms: frame.timestamp_ms,
            pid: frame.pid,
            tid: frame.tid,
            process_name: frame.process_name.clone(),
            core: frame.core,
            current_symbol: frame.current_symbol.clone(),
            regs: frame.regs.clone(),
            prev_regs,
            disasm: frame.disasm.clone(),
            disasm_override_addr: None,
            branch_arcs: frame.branch_arcs.clone(),
            stack: frame.stack.clone(),
            memory_dump: None,
            inline_derefs: Vec::new(),
            core_hits: Vec::new(),
            samples_per_sec: 0.0,
            total_samples: rec.frames.len() as u64,
            status_message: Some(format!(
                "REPLAY {}/{} | {}",
                self.replay_idx + 1,
                rec.frames.len(),
                rec.path
            )),
            error_message: None,
        }
    }

    /// Returns true if the user requested to quit.
    fn handle_key(
        &mut self,
        code: KeyCode,
        processes: &[ProcessInfo],
        syntax: SyntaxMode,
        rate_hz: f32,
        is_recording: bool,
    ) -> bool {
        if self.cmd_mode {
            match code {
                KeyCode::Esc => {
                    self.cmd_mode = false;
                }
                KeyCode::Backspace => {
                    self.cmd_input.pop();
                }
                KeyCode::Enter => {
                    let cmd = self.cmd_input.trim().to_string();
                    if !cmd.is_empty() {
                        self.engine.send(EngineCommand::RunConsoleCommand(cmd));
                    }
                    self.cmd_input.clear();
                    self.cmd_mode = false;
                }
                KeyCode::Char(c) if !c.is_control() => {
                    self.cmd_input.push(c);
                }
                _ => {}
            }
            return false;
        }

        if self.show_help {
            if matches!(code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                self.show_help = false;
            }
            return false;
        }

        if self.show_process_picker {
            let filtered = filtered_processes(processes, &self.proc_filter);
            match code {
                KeyCode::Esc => self.show_process_picker = false,
                KeyCode::Up => {
                    self.proc_cursor = self.proc_cursor.saturating_sub(1);
                }
                KeyCode::Down => {
                    if self.proc_cursor + 1 < filtered.len() {
                        self.proc_cursor += 1;
                    }
                }
                KeyCode::Backspace => {
                    self.proc_filter.pop();
                    self.proc_cursor = 0;
                }
                KeyCode::Enter => {
                    if let Some(p) = filtered.get(self.proc_cursor) {
                        if p.accessible && p.excluded_reason.is_none() {
                            self.engine
                                .send(EngineCommand::AttachSample(p.pid, p.name.clone()));
                            self.show_process_picker = false;
                        }
                    }
                }
                KeyCode::Char('S') => {
                    if let Some(p) = filtered.get(self.proc_cursor) {
                        if p.accessible && p.excluded_reason.is_none() {
                            self.engine
                                .send(EngineCommand::AttachStep(p.pid, p.name.clone()));
                            self.show_process_picker = false;
                        }
                    }
                }
                KeyCode::Char('R') => {
                    self.engine.send(EngineCommand::RefreshProcesses);
                }
                KeyCode::Char(c) if !c.is_control() => {
                    self.proc_filter.push(c);
                    self.proc_cursor = 0;
                }
                _ => {}
            }
            return false;
        }

        match code {
            KeyCode::Char('q') | KeyCode::Esc => return true,
            KeyCode::Char(' ') => {
                if self.view_tab == ViewTab::Replay {
                    self.replay_playing = !self.replay_playing;
                    self.replay_last_step = Instant::now();
                } else {
                    self.engine.send(EngineCommand::TogglePause);
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') => {
                if self.view_tab == ViewTab::Replay {
                    if let Some(rec) = &self.loaded_rec {
                        if self.replay_idx + 1 < rec.frames.len() {
                            self.replay_idx += 1;
                        }
                    }
                } else {
                    self.engine.send(EngineCommand::StepOnce);
                }
            }
            KeyCode::Left | KeyCode::Char(',') if self.view_tab == ViewTab::Replay => {
                self.replay_playing = false;
                self.replay_idx = self.replay_idx.saturating_sub(1);
            }
            KeyCode::Right | KeyCode::Char('.') if self.view_tab == ViewTab::Replay => {
                self.replay_playing = false;
                if let Some(rec) = &self.loaded_rec {
                    if self.replay_idx + 1 < rec.frames.len() {
                        self.replay_idx += 1;
                    }
                }
            }
            KeyCode::Home if self.view_tab == ViewTab::Replay => {
                self.replay_playing = false;
                self.replay_idx = 0;
            }
            KeyCode::End if self.view_tab == ViewTab::Replay => {
                self.replay_playing = false;
                if let Some(rec) = &self.loaded_rec {
                    self.replay_idx = rec.frames.len().saturating_sub(1);
                }
            }
            KeyCode::Char('r') | KeyCode::Char('R') => {
                if is_recording {
                    self.engine.send(EngineCommand::StopRecording);
                } else {
                    self.engine.send(EngineCommand::StartRecording(None));
                }
            }
            KeyCode::Char('p') | KeyCode::Char('P') => {
                self.show_process_picker = true;
                self.proc_filter.clear();
                self.proc_cursor = 0;
                self.engine.send(EngineCommand::RefreshProcesses);
            }
            KeyCode::Char('d') | KeyCode::Char('D') => {
                self.engine
                    .send(EngineCommand::LaunchDemo { single_step: true });
            }
            KeyCode::Char('e') | KeyCode::Char('E') => {
                self.engine.send(EngineCommand::StartSystemEtw);
            }
            KeyCode::Char('v') | KeyCode::Char('V') => {
                self.view_tab = self.view_tab.toggle();
                self.selected_row = 0;
            }
            KeyCode::Char('s') => {
                self.engine.send(EngineCommand::SetSyntax(syntax.cycle()));
            }
            KeyCode::Char('t') | KeyCode::Char('T') => {
                self.theme_id = self.theme_id.cycle();
            }
            KeyCode::Char('h') | KeyCode::Char('H') => {
                self.show_hex = !self.show_hex;
            }
            KeyCode::Char('x') | KeyCode::Char('X') => {
                self.show_english = !self.show_english;
            }
            KeyCode::Char('c') => {
                self.engine.send(EngineCommand::ClearStream);
            }
            KeyCode::Char('m') | KeyCode::Char('M') => {
                self.show_hex_dump = !self.show_hex_dump;
            }
            KeyCode::Char(':') => {
                self.cmd_mode = true;
                self.cmd_input.clear();
            }
            KeyCode::Char('+') | KeyCode::Char('=') => {
                self.engine
                    .send(EngineCommand::SetRateHz((rate_hz + 2.0).min(60.0)));
            }
            KeyCode::Char('-') | KeyCode::Char('_') => {
                self.engine
                    .send(EngineCommand::SetRateHz((rate_hz - 2.0).max(0.5)));
            }
            KeyCode::Char('?') => {
                self.show_help = true;
            }
            KeyCode::Up => {
                self.selected_row = self.selected_row.saturating_sub(1);
            }
            KeyCode::Down => {
                self.selected_row = self.selected_row.saturating_add(1);
            }
            _ => {}
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn render(
        &mut self,
        f: &mut ratatui::Frame,
        snapshot: &CpuSnapshot,
        stream: &[TraceEntry],
        processes: &[ProcessInfo],
        syntax: SyntaxMode,
        rate_hz: f32,
        is_admin: bool,
        logical_cores: usize,
        is_recording: bool,
        recording_frames: u64,
        command_log: &[String],
        theme: &Theme,
    ) {
        let size = f.area();
        let bg_block = Block::default().style(Style::default().bg(theme.background.to_ratatui()));
        f.render_widget(bg_block, size);

        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(3),
            ])
            .split(size);

        self.render_header(
            f,
            chunks[0],
            snapshot,
            syntax,
            rate_hz,
            is_admin,
            logical_cores,
            is_recording,
            recording_frames,
            theme,
        );

        let (code_area, right_area) = if size.width >= 130 {
            let cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([
                    Constraint::Length(30),
                    Constraint::Min(50),
                    Constraint::Percentage(32),
                ])
                .split(chunks[1]);
            self.render_process_sidebar_tui(f, cols[0], snapshot, processes, theme);
            (cols[1], cols[2])
        } else {
            let main_cols = Layout::default()
                .direction(Direction::Horizontal)
                .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
                .split(chunks[1]);
            (main_cols[0], main_cols[1])
        };

        match self.view_tab {
            ViewTab::Disassembly | ViewTab::Replay | ViewTab::FullStack => {
                self.render_disasm(f, code_area, snapshot, theme)
            }
            ViewTab::Stream => self.render_stream(f, code_area, stream, theme),
        }

        let right_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(right_area);

        self.render_registers(f, right_rows[0], snapshot, theme);
        if self.show_hex_dump {
            self.render_hex_dump(f, right_rows[1], snapshot, theme);
        } else {
            self.render_stack(f, right_rows[1], snapshot, theme);
        }

        let selected_insn = match self.view_tab {
            ViewTab::Disassembly | ViewTab::Replay | ViewTab::FullStack => snapshot
                .disasm
                .get(
                    self.selected_row
                        .min(snapshot.disasm.len().saturating_sub(1)),
                )
                .or_else(|| snapshot.disasm.iter().find(|i| i.is_rip)),
            ViewTab::Stream => stream.iter().rev().nth(self.selected_row).map(|e| &e.insn),
        };
        self.render_footer(f, chunks[2], selected_insn, command_log, theme);

        if self.show_process_picker {
            self.render_process_popup(f, size, processes, theme);
        }
        if self.show_help {
            self.render_help_popup(f, size, theme);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_header(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        syntax: SyntaxMode,
        rate_hz: f32,
        is_admin: bool,
        logical_cores: usize,
        is_recording: bool,
        recording_frames: u64,
        theme: &Theme,
    ) {
        let (badge, badge_rgb) = if self.view_tab == ViewTab::Replay {
            (" REPLAY ", theme.changed_highlight)
        } else if snapshot.paused {
            (" PAUSED ", theme.badge_paused)
        } else {
            match &snapshot.mode {
                CaptureMode::LiveSample { .. } => (" LIVE SAMPLE ", theme.badge_live),
                CaptureMode::SingleStep { .. } => (" SINGLE-STEP ", theme.badge_step),
                CaptureMode::SystemEtw => (" ALL-CORES ETW ", theme.badge_etw),
            }
        };

        let rec_txt = if is_recording {
            format!(" | REC {recording_frames}")
        } else {
            String::new()
        };

        let core_txt = snapshot
            .core
            .map(|c| format!(" Core#{c:02}"))
            .unwrap_or_default();
        let sym_txt = snapshot
            .current_symbol
            .as_deref()
            .map(|s| format!(" @ {s}"))
            .unwrap_or_default();

        let line1 = Line::from(vec![
            Span::styled(
                badge,
                Style::default()
                    .bg(badge_rgb.to_ratatui())
                    .fg(Color::Rgb(16, 18, 24))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(" "),
            Span::styled(
                format!(
                    "{} (PID {} TID {}{})",
                    snapshot.process_name, snapshot.pid, snapshot.tid, core_txt
                ),
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(sym_txt, Style::default().fg(theme.symbol.to_ratatui())),
            Span::styled(
                format!(
                    " | {} | {:.1}Hz | {} | {} | {:.0} samp/s{}",
                    syntax.label(),
                    rate_hz,
                    self.theme_id.label(),
                    if is_admin { "Admin" } else { "User" },
                    snapshot.samples_per_sec,
                    rec_txt
                ),
                Style::default().fg(if is_recording {
                    theme.rec_red.to_ratatui()
                } else {
                    theme.text_muted.to_ratatui()
                }),
            ),
        ]);

        let line2 = if let Some(err) = &snapshot.error_message {
            Line::from(Span::styled(
                format!("Error: {err}"),
                Style::default().fg(theme.badge_paused.to_ratatui()),
            ))
        } else if !snapshot.core_hits.is_empty() {
            let max_h = snapshot.core_hits.iter().copied().max().unwrap_or(1).max(1);
            let mut spans = vec![Span::styled(
                format!("Cores({logical_cores}): "),
                Style::default().fg(theme.text_muted.to_ratatui()),
            )];
            for (idx, &h) in snapshot.core_hits.iter().enumerate() {
                let ratio = h as f32 / max_h as f32;
                let ch = match (ratio * 4.0).round() as usize {
                    0 => '.',
                    1 => '_',
                    2 => '=',
                    3 => '#',
                    _ => '@',
                };
                let col = if ratio > 0.65 {
                    theme.cat_flow
                } else if h > 0 {
                    theme.cat_move
                } else {
                    theme.flag_off
                };
                spans.push(Span::styled(
                    format!("{idx:02}:{ch} "),
                    Style::default().fg(col.to_ratatui()),
                ));
            }
            Line::from(spans)
        } else {
            Line::from(Span::styled(
                snapshot
                    .status_message
                    .as_deref()
                    .unwrap_or("Watching live CPU instructions"),
                Style::default().fg(theme.text_muted.to_ratatui()),
            ))
        };

        let header = Paragraph::new(vec![line1, line2]).block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(Style::default().fg(theme.border.to_ratatui()))
                .style(Style::default().bg(theme.header_bg.to_ratatui())),
        );
        f.render_widget(header, area);
    }

    fn render_disasm(
        &mut self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        theme: &Theme,
    ) {
        let block = Block::default()
            .title(Span::styled(
                " Live Disassembly (Around RIP) ",
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));

        let inner = block.inner(area);
        f.render_widget(block, area);

        if snapshot.disasm.is_empty() {
            let empty = Paragraph::new(
                "Waiting for live CPU instructions... Press [P] for processes or [D] for demo.",
            )
            .style(Style::default().fg(theme.text_muted.to_ratatui()));
            f.render_widget(empty, inner);
            return;
        }

        if self.selected_row >= snapshot.disasm.len() {
            self.selected_row = snapshot.disasm.iter().position(|i| i.is_rip).unwrap_or(0);
        }

        let items: Vec<ListItem> = snapshot
            .disasm
            .iter()
            .enumerate()
            .map(|(idx, insn)| {
                let gutter = format_arc_gutter(idx, &snapshot.branch_arcs);
                let marker = if insn.is_rip { "=>" } else { "  " };
                let row_bg = if insn.is_rip {
                    theme.rip_row_bg.to_ratatui()
                } else if idx == self.selected_row {
                    theme.selection_bg.to_ratatui()
                } else {
                    theme.panel_bg.to_ratatui()
                };

                let mut spans = vec![
                    Span::styled(
                        format!("{marker}{gutter} "),
                        Style::default().fg(if insn.is_rip {
                            theme.changed_highlight.to_ratatui()
                        } else {
                            theme.cat_flow.to_ratatui()
                        }),
                    ),
                    Span::styled(
                        format!("{:016X} ", insn.address),
                        Style::default().fg(theme.address.to_ratatui()),
                    ),
                ];

                if self.show_hex {
                    spans.push(Span::styled(
                        format!("{} ", fmt_hex_pad(&insn.bytes, 18)),
                        Style::default().fg(theme.hex_bytes.to_ratatui()),
                    ));
                }

                spans.push(Span::styled(
                    format!(" {} ", insn.category_tag),
                    Style::default()
                        .bg(theme.category_color(insn.category).to_ratatui())
                        .fg(Color::Rgb(16, 18, 24))
                        .add_modifier(Modifier::BOLD),
                ));
                spans.push(Span::raw(" "));

                let mut asm_len = 0usize;
                for tok in &insn.tokens {
                    spans.push(Span::styled(
                        tok.text.clone(),
                        Style::default().fg(theme.token_color(tok.kind).to_ratatui()),
                    ));
                    asm_len += tok.text.chars().count();
                }
                if asm_len < 30 {
                    spans.push(Span::raw(" ".repeat(30 - asm_len)));
                }

                if self.show_english {
                    spans.push(Span::styled(
                        format!(" ; {}", insn.explanation),
                        Style::default().fg(theme.explanation.to_ratatui()),
                    ));
                }

                ListItem::new(Line::from(spans)).style(Style::default().bg(row_bg))
            })
            .collect();

        let list = List::new(items);
        f.render_widget(list, inner);
    }

    fn render_stream(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        stream: &[TraceEntry],
        theme: &Theme,
    ) {
        let block = Block::default()
            .title(Span::styled(
                format!(" Execution Stream ({} entries) ", stream.len()),
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let max_rows = inner.height as usize;
        let items: Vec<ListItem> = stream
            .iter()
            .rev()
            .take(max_rows)
            .enumerate()
            .map(|(idx, e)| {
                let row_bg = if idx == self.selected_row {
                    theme.selection_bg.to_ratatui()
                } else {
                    theme.panel_bg.to_ratatui()
                };
                let core_s = e.core.map(|c| format!("C{c:02} ")).unwrap_or_default();
                let mut spans = vec![
                    Span::styled(
                        format!("#{:<5} {core_s}{:<12} ", e.seq, trunc(&e.process_name, 12)),
                        Style::default().fg(theme.text_muted.to_ratatui()),
                    ),
                    Span::styled(
                        format!("{:016X} ", e.insn.address),
                        Style::default().fg(theme.address.to_ratatui()),
                    ),
                    Span::styled(
                        format!(" {} ", e.insn.category_tag),
                        Style::default()
                            .bg(theme.category_color(e.insn.category).to_ratatui())
                            .fg(Color::Rgb(16, 18, 24))
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(" "),
                ];
                let mut asm_len = 0usize;
                for tok in &e.insn.tokens {
                    spans.push(Span::styled(
                        tok.text.clone(),
                        Style::default().fg(theme.token_color(tok.kind).to_ratatui()),
                    ));
                    asm_len += tok.text.chars().count();
                }
                if asm_len < 28 {
                    spans.push(Span::raw(" ".repeat(28 - asm_len)));
                }
                if e.repeat_count > 1 {
                    spans.push(Span::styled(
                        format!(" x{}", e.repeat_count),
                        Style::default()
                            .fg(theme.changed_highlight.to_ratatui())
                            .add_modifier(Modifier::BOLD),
                    ));
                }
                if self.show_english {
                    spans.push(Span::styled(
                        format!(" ; {}", e.insn.explanation),
                        Style::default().fg(theme.explanation.to_ratatui()),
                    ));
                }
                ListItem::new(Line::from(spans)).style(Style::default().bg(row_bg))
            })
            .collect();

        f.render_widget(List::new(items), inner);
    }

    fn render_registers(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        theme: &Theme,
    ) {
        let block = Block::default()
            .title(Span::styled(
                " CPU Registers ",
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let Some(regs) = &snapshot.regs else {
            f.render_widget(
                Paragraph::new("No register state in current mode.")
                    .style(Style::default().fg(theme.text_muted.to_ratatui())),
                inner,
            );
            return;
        };

        let pairs = regs.as_gpr_pairs();
        let mut lines = Vec::with_capacity(11);
        for row in 0..9 {
            let mut spans = Vec::new();
            for col in 0..2 {
                let idx = row + col * 9;
                if let Some(&(name, val)) = pairs.get(idx) {
                    let changed = reg_diff_changed(snapshot.prev_regs.as_ref(), regs, name);
                    let col_rgb = if changed {
                        theme.changed_highlight
                    } else {
                        theme.register
                    };
                    let val_rgb = if changed {
                        theme.changed_highlight
                    } else {
                        theme.text_primary
                    };
                    let star = if changed { '*' } else { ' ' };
                    spans.push(Span::styled(
                        format!("{name}{star}"),
                        Style::default().fg(col_rgb.to_ratatui()),
                    ));
                    spans.push(Span::styled(
                        format!("{val:016X}  "),
                        Style::default().fg(val_rgb.to_ratatui()),
                    ));
                }
            }
            lines.push(Line::from(spans));
        }

        let mut flag_spans = vec![Span::styled(
            format!("FLAGS {:08X} ", regs.eflags),
            Style::default().fg(theme.text_muted.to_ratatui()),
        )];
        for (fname, active) in regs.flag_badges() {
            flag_spans.push(Span::styled(
                format!("[{fname}]"),
                Style::default().fg(if active {
                    theme.flag_on.to_ratatui()
                } else {
                    theme.flag_off.to_ratatui()
                }),
            ));
        }
        lines.push(Line::from(flag_spans));

        f.render_widget(Paragraph::new(lines), inner);
    }

    fn render_stack(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        theme: &Theme,
    ) {
        let block = Block::default()
            .title(Span::styled(
                " Live Stack (RSP) ",
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(area);
        f.render_widget(block, area);

        if snapshot.stack.is_empty() {
            f.render_widget(
                Paragraph::new("No stack memory available.")
                    .style(Style::default().fg(theme.text_muted.to_ratatui())),
                inner,
            );
            return;
        }

        let lines: Vec<Line> = snapshot
            .stack
            .iter()
            .take(inner.height as usize)
            .map(|s| {
                let mut spans = vec![
                    Span::styled(
                        format!("[RSP+{:02X}] ", s.offset),
                        Style::default().fg(theme.cat_stack.to_ratatui()),
                    ),
                    Span::styled(
                        format!("{:016X} ", s.value),
                        Style::default().fg(if s.changed {
                            theme.changed_highlight.to_ratatui()
                        } else {
                            theme.text_primary.to_ratatui()
                        }),
                    ),
                ];
                if let Some(ann) = &s.annotation {
                    spans.push(Span::styled(
                        ann.clone(),
                        Style::default().fg(theme.symbol.to_ratatui()),
                    ));
                }
                Line::from(spans)
            })
            .collect();

        f.render_widget(Paragraph::new(lines), inner);
    }

    fn render_hex_dump(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        theme: &Theme,
    ) {
        let title = match &snapshot.memory_dump {
            Some(dump) => format!(" Hex Dump ({}) [M] ", dump.label),
            None => " Hex Dump [M] ".to_string(),
        };
        let block = Block::default()
            .title(Span::styled(
                title,
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let Some(dump) = &snapshot.memory_dump else {
            f.render_widget(
                Paragraph::new("No hex dump available yet.")
                    .style(Style::default().fg(theme.text_muted.to_ratatui())),
                inner,
            );
            return;
        };

        let mut lines = Vec::new();
        for (row_idx, chunk) in dump
            .bytes
            .chunks(16)
            .take(inner.height as usize)
            .enumerate()
        {
            let addr = dump.base_addr + (row_idx * 16) as u64;
            let mut spans = vec![Span::styled(
                format!("{addr:012X} "),
                Style::default().fg(theme.address.to_ratatui()),
            )];
            let mut ascii = String::with_capacity(16);
            for (i, &b) in chunk.iter().enumerate() {
                let abs_i = row_idx * 16 + i;
                let changed = dump.prev_bytes.get(abs_i).map(|&p| p != b).unwrap_or(false);
                spans.push(Span::styled(
                    format!("{b:02X} "),
                    Style::default().fg(if changed {
                        theme.changed_highlight.to_ratatui()
                    } else {
                        theme.text_primary.to_ratatui()
                    }),
                ));
                let ch = if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                };
                ascii.push(ch);
            }
            spans.push(Span::styled(
                ascii,
                Style::default().fg(theme.symbol.to_ratatui()),
            ));
            lines.push(Line::from(spans));
        }

        f.render_widget(Paragraph::new(lines), inner);
    }

    fn render_footer(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        selected: Option<&DecodedInsn>,
        command_log: &[String],
        theme: &Theme,
    ) {
        let info_line = if let Some(last_cmd) = command_log.last() {
            Line::from(vec![
                Span::styled(
                    "CMD> ",
                    Style::default()
                        .fg(theme.symbol.to_ratatui())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    last_cmd.clone(),
                    Style::default().fg(theme.changed_highlight.to_ratatui()),
                ),
            ])
        } else if let Some(insn) = selected {
            Line::from(vec![
                Span::styled(
                    format!("0x{:016X} [{}] ", insn.address, insn.category.name()),
                    Style::default().fg(theme.changed_highlight.to_ratatui()),
                ),
                Span::styled(
                    format!(
                        "Bytes: {} | Flags: {}",
                        fmt_hex_compact(&insn.bytes),
                        insn.rflags_info
                    ),
                    Style::default().fg(theme.text_muted.to_ratatui()),
                ),
            ])
        } else {
            Line::from(Span::styled(
                "No instruction selected",
                Style::default().fg(theme.text_muted.to_ratatui()),
            ))
        };

        let keys_line = if self.cmd_mode {
            Line::from(vec![
                Span::styled(
                    ": ",
                    Style::default()
                        .fg(theme.changed_highlight.to_ratatui())
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!("{}_  (Enter=Run SoftICE cmd, Esc=Cancel)", self.cmd_input),
                    Style::default().fg(theme.text_primary.to_ratatui()),
                ),
            ])
        } else {
            Line::from(Span::styled(
                "[Space] Pause  [N] Step  [R] Rec  [P] Procs  [M] Dump  [:] Cmd  [V] View  [S] Syntax  [T] Theme  [+/-] Rate  [Q] Quit",
                Style::default().fg(theme.text_primary.to_ratatui()),
            ))
        };

        let footer = Paragraph::new(vec![info_line, keys_line]).block(
            Block::default()
                .borders(Borders::TOP)
                .border_style(Style::default().fg(theme.border.to_ratatui()))
                .style(Style::default().bg(theme.header_bg.to_ratatui())),
        );
        f.render_widget(footer, area);
    }

    fn render_process_sidebar_tui(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        snapshot: &CpuSnapshot,
        processes: &[ProcessInfo],
        theme: &Theme,
    ) {
        let block = Block::default()
            .title(Span::styled(
                format!(" Processes ({}) [P] ", processes.len()),
                Style::default()
                    .fg(theme.text_primary.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let max_rows = inner.height as usize;
        let items: Vec<ListItem> = processes
            .iter()
            .take(max_rows)
            .map(|p| {
                let is_cur = p.pid == snapshot.pid && snapshot.pid != 0;
                let can_attach = p.accessible && p.excluded_reason.is_none();
                let marker = if is_cur { ">" } else { " " };
                let bg = if is_cur {
                    theme.rip_row_bg.to_ratatui()
                } else {
                    theme.panel_bg.to_ratatui()
                };
                let fg = if is_cur {
                    theme.changed_highlight
                } else if can_attach {
                    theme.text_primary
                } else {
                    theme.text_muted
                };
                let line = Line::from(vec![
                    Span::styled(
                        format!("{marker}{:<13}", trunc(&p.name, 13)),
                        Style::default().fg(fg.to_ratatui()),
                    ),
                    Span::styled(
                        format!(" {:>5}", p.pid),
                        Style::default().fg(theme.address.to_ratatui()),
                    ),
                    Span::styled(
                        format!(" {:>4.1}%", p.cpu_percent),
                        Style::default().fg(if p.cpu_percent >= 1.0 {
                            theme.changed_highlight.to_ratatui()
                        } else {
                            theme.text_muted.to_ratatui()
                        }),
                    ),
                ]);
                ListItem::new(line).style(Style::default().bg(bg))
            })
            .collect();

        f.render_widget(List::new(items), inner);
    }

    fn render_process_popup(
        &self,
        f: &mut ratatui::Frame,
        area: Rect,
        processes: &[ProcessInfo],
        theme: &Theme,
    ) {
        let popup = centered_rect(80, 75, area);
        f.render_widget(Clear, popup);

        let block = Block::default()
            .title(Span::styled(
                format!(
                    " Select Process (Filter: '{}' | Enter=Live, Shift+S=Step, Shift+R=Refresh, Esc=Close) ",
                    self.proc_filter
                ),
                Style::default()
                    .fg(theme.changed_highlight.to_ratatui())
                    .add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(popup);
        f.render_widget(block, popup);

        let filtered = filtered_processes(processes, &self.proc_filter);
        let items: Vec<ListItem> = filtered
            .iter()
            .enumerate()
            .map(|(i, p)| {
                let bg = if i == self.proc_cursor {
                    theme.selection_bg.to_ratatui()
                } else {
                    theme.panel_bg.to_ratatui()
                };
                let status = if let Some(r) = p.excluded_reason {
                    r
                } else if p.accessible {
                    "Ready"
                } else {
                    "Needs Admin"
                };
                let col = if p.accessible && p.excluded_reason.is_none() {
                    theme.text_primary
                } else {
                    theme.text_muted
                };
                let line = Line::from(vec![Span::styled(
                    format!(
                        "{:<26} {:>7} {:>6.1}% {:>4}th  {}",
                        trunc(&p.name, 26),
                        p.pid,
                        p.cpu_percent,
                        p.threads,
                        status
                    ),
                    Style::default().fg(col.to_ratatui()),
                )]);
                ListItem::new(line).style(Style::default().bg(bg))
            })
            .collect();

        f.render_widget(List::new(items), inner);
    }

    fn render_help_popup(&self, f: &mut ratatui::Frame, area: Rect, theme: &Theme) {
        let popup = centered_rect(64, 60, area);
        f.render_widget(Clear, popup);

        let block = Block::default()
            .title(" AssemView Help (Esc or ? to close) ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(theme.border.to_ratatui()))
            .style(Style::default().bg(theme.panel_bg.to_ratatui()));
        let inner = block.inner(popup);
        f.render_widget(block, popup);

        let lines = vec![
            Line::from("Space       Pause / Resume capture"),
            Line::from("n           Single-step one instruction (in Step mode) or sample once"),
            Line::from("p           Open Process Picker (Enter=Live, Shift+S=Single-Step)"),
            Line::from("d           Launch built-in demo worker in true Single-Step mode"),
            Line::from("e           Start Admin all-cores ETW hardware sampler"),
            Line::from("v           Toggle Live Disassembly vs Execution Stream"),
            Line::from("s / t       Cycle Assembly Syntax (Intel/AT&T/NASM) / Color Theme"),
            Line::from("h / x       Toggle Raw Hex Bytes / Plain-English Explanation column"),
            Line::from("+ / -       Adjust sampling/stepping rate (0.5 .. 60 Hz)"),
            Line::from("Up / Down   Select instruction row to inspect"),
            Line::from("q / Esc     Quit AssemView"),
        ];
        f.render_widget(
            Paragraph::new(lines).style(Style::default().fg(theme.text_primary.to_ratatui())),
            inner,
        );
    }
}

fn filtered_processes<'a>(processes: &'a [ProcessInfo], filter: &str) -> Vec<&'a ProcessInfo> {
    let q = filter.to_ascii_lowercase();
    processes
        .iter()
        .filter(|p| {
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&q)
                || p.pid.to_string().contains(&q)
        })
        .collect()
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}

fn fmt_hex_compact(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn fmt_hex_pad(bytes: &[u8], width: usize) -> String {
    let s = fmt_hex_compact(bytes);
    if s.len() >= width {
        s.chars().take(width).collect()
    } else {
        format!("{s:<width$}")
    }
}

fn trunc(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{
    self, text::LayoutJob, Align, Color32, ColorImage, CornerRadius, FontFamily, FontId, Frame,
    Key, Margin, RichText, Sense, Stroke, TextFormat, TextureHandle, TextureOptions, Vec2,
    ViewportCommand,
};

use crate::disasm::{format_arc_gutter, reg_diff_changed};
use crate::engine::EngineHandle;
use crate::model::{
    CaptureMode, CpuSnapshot, DecodedInsn, EngineCommand, SyntaxMode, ThemeId, TraceEntry, ViewTab,
};
use crate::recording::{
    default_recordings_dir, export_recording_text, list_recent_recordings, load_recording,
    LoadedRecording,
};
use crate::theme::Theme;
use crate::win::{open_recording_dialog, relaunch_as_admin, save_recording_dialog};

const APP_ICON_PNG: &[u8] = include_bytes!("../../assets/icons/assemview-64.png");

fn load_window_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

fn load_brand_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    let color_img = ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("assemview_brand", color_img, TextureOptions::LINEAR))
}

pub fn run_gui(
    engine: EngineHandle,
    initial_theme: ThemeId,
    initial_recording: Option<LoadedRecording>,
    screenshot_out: Option<std::path::PathBuf>,
) -> Result<(), String> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("AssemView - Live CPU Assembly Viewer")
        .with_inner_size([1560.0, 920.0])
        .with_min_inner_size([1120.0, 680.0])
        .with_decorations(false)
        .with_resizable(true);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "AssemView",
        options,
        Box::new(move |cc| {
            let app =
                AssemGuiApp::new(cc, engine, initial_theme, initial_recording, screenshot_out);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("Failed to start GUI window: {e}"))
}

struct AssemGuiApp {
    engine: EngineHandle,
    brand_tex: Option<TextureHandle>,
    theme_id: ThemeId,
    view_tab: ViewTab,
    show_process_sidebar: bool,
    only_ready_procs: bool,
    show_hex: bool,
    show_english: bool,
    show_xmm: bool,
    selected_addr: Option<u64>,
    show_launch_modal: bool,
    show_recent_modal: bool,
    proc_filter: String,
    launch_path: String,
    launch_args: String,
    launch_step: bool,
    ui_notice: Option<String>,
    // Replay state
    loaded_rec: Option<LoadedRecording>,
    replay_idx: usize,
    replay_playing: bool,
    replay_hz: f32,
    replay_last_step: Instant,
    replay_search: String,
    recent_files: Vec<std::path::PathBuf>,
    screenshot_out: Option<std::path::PathBuf>,
    screenshot_requested: bool,
    started_at: Instant,
}

impl AssemGuiApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        engine: EngineHandle,
        theme_id: ThemeId,
        initial_recording: Option<LoadedRecording>,
        screenshot_out: Option<std::path::PathBuf>,
    ) -> Self {
        apply_egui_theme(&cc.egui_ctx, &Theme::for_id(theme_id));
        let brand_tex = load_brand_texture(&cc.egui_ctx);
        let initial_tab = if initial_recording.is_some() {
            ViewTab::Replay
        } else {
            ViewTab::Disassembly
        };
        Self {
            engine,
            brand_tex,
            theme_id,
            view_tab: initial_tab,
            show_process_sidebar: true,
            only_ready_procs: false,
            show_hex: true,
            show_english: true,
            show_xmm: false,
            selected_addr: None,
            show_launch_modal: false,
            show_recent_modal: false,
            proc_filter: String::new(),
            launch_path: String::from("C:\\Windows\\System32\\notepad.exe"),
            launch_args: String::new(),
            launch_step: true,
            ui_notice: None,
            loaded_rec: initial_recording,
            replay_idx: 0,
            replay_playing: false,
            replay_hz: 8.0,
            replay_last_step: Instant::now(),
            replay_search: String::new(),
            recent_files: list_recent_recordings(),
            screenshot_out,
            screenshot_requested: false,
            started_at: Instant::now(),
        }
    }

    fn open_file_via_dialog(&mut self) {
        let dir = default_recordings_dir();
        let init = if dir.exists() {
            Some(dir.as_path())
        } else {
            None
        };
        if let Some(path) = open_recording_dialog(init) {
            self.load_trace_path(&path);
        }
    }

    fn load_trace_path(&mut self, path: &Path) {
        match load_recording(path) {
            Ok(rec) => {
                self.ui_notice = Some(format!(
                    "Loaded {} ({} frames)",
                    path.file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("trace.asv"),
                    rec.frames.len()
                ));
                self.loaded_rec = Some(rec);
                self.replay_idx = 0;
                self.replay_playing = false;
                self.view_tab = ViewTab::Replay;
                self.selected_addr = None;
            }
            Err(e) => {
                self.ui_notice = Some(e);
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        for f in dropped {
            if let Some(path) = f.path {
                self.load_trace_path(&path);
                break;
            }
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context, is_recording: bool) {
        if ctx.wants_keyboard_input() {
            return;
        }
        ctx.input(|i| {
            if i.key_pressed(Key::Space) {
                if self.view_tab == ViewTab::Replay {
                    self.replay_playing = !self.replay_playing;
                    self.replay_last_step = Instant::now();
                } else {
                    self.engine.send(EngineCommand::TogglePause);
                }
            }
            if i.key_pressed(Key::N) {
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
            if i.key_pressed(Key::ArrowLeft) && self.view_tab == ViewTab::Replay {
                self.replay_playing = false;
                self.replay_idx = self.replay_idx.saturating_sub(1);
            }
            if i.key_pressed(Key::ArrowRight) && self.view_tab == ViewTab::Replay {
                self.replay_playing = false;
                if let Some(rec) = &self.loaded_rec {
                    if self.replay_idx + 1 < rec.frames.len() {
                        self.replay_idx += 1;
                    }
                }
            }
            if i.key_pressed(Key::R) {
                if is_recording {
                    self.engine.send(EngineCommand::StopRecording);
                    self.recent_files = list_recent_recordings();
                } else {
                    self.engine.send(EngineCommand::StartRecording(None));
                }
            }
            if i.key_pressed(Key::O) {
                self.open_file_via_dialog();
            }
            if i.key_pressed(Key::P) {
                self.show_process_sidebar = !self.show_process_sidebar;
                if self.show_process_sidebar {
                    self.engine.send(EngineCommand::RefreshProcesses);
                }
            }
            if i.key_pressed(Key::L) {
                self.show_launch_modal = !self.show_launch_modal;
            }
            if i.key_pressed(Key::D) {
                self.view_tab = ViewTab::Disassembly;
                self.engine
                    .send(EngineCommand::LaunchDemo { single_step: true });
            }
            if i.key_pressed(Key::E) {
                self.view_tab = ViewTab::Disassembly;
                self.engine.send(EngineCommand::StartSystemEtw);
            }
            if i.key_pressed(Key::V) {
                self.view_tab = self.view_tab.toggle();
            }
            if i.key_pressed(Key::H) {
                self.show_hex = !self.show_hex;
            }
            if i.key_pressed(Key::X) {
                self.show_english = !self.show_english;
            }
            if i.key_pressed(Key::T) {
                self.theme_id = self.theme_id.cycle();
                apply_egui_theme(ctx, &Theme::for_id(self.theme_id));
            }
            if i.key_pressed(Key::Escape) {
                self.show_launch_modal = false;
                self.show_recent_modal = false;
            }
        });
    }
}

fn apply_egui_theme(ctx: &egui::Context, theme: &Theme) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = theme.panel_bg.to_egui();
    visuals.panel_fill = theme.background.to_egui();
    visuals.extreme_bg_color = theme.code_bg.to_egui();
    visuals.faint_bg_color = theme.header_bg.to_egui();
    visuals.widgets.noninteractive.bg_fill = theme.panel_bg.to_egui();
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, theme.border.to_egui());
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, theme.text_primary.to_egui());
    visuals.widgets.inactive.bg_fill = theme.header_bg.to_egui();
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, theme.border.to_egui());
    visuals.widgets.hovered.bg_fill = theme.selection_bg.to_egui();
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, theme.accent_border.to_egui());
    visuals.selection.bg_fill = theme.accent_bg.to_egui();
    visuals.selection.stroke = Stroke::new(1.0_f32, theme.accent_border.to_egui());
    visuals.window_corner_radius = CornerRadius::same(8);
    ctx.set_visuals(visuals);
}

impl eframe::App for AssemGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_dropped_files(ctx);

        let (
            live_snapshot,
            stream,
            processes,
            syntax,
            rate_hz,
            is_admin,
            logical_cores,
            recording_path,
            recording_frames,
            recording_started_ms,
        ) = {
            let st = self.engine.state.lock().unwrap();
            (
                st.snapshot.clone(),
                st.stream.iter().cloned().collect::<Vec<TraceEntry>>(),
                st.processes.clone(),
                st.syntax,
                st.rate_hz,
                st.is_admin,
                st.logical_cores,
                st.recording_path.clone(),
                st.recording_frames,
                st.recording_started_ms,
            )
        };

        let is_recording = recording_path.is_some();
        self.handle_shortcuts(ctx, is_recording);

        if let Some(out_path) = self.screenshot_out.clone() {
            let captured_img = ctx.input(|i| {
                i.events.iter().find_map(|ev| match ev {
                    egui::Event::Screenshot { image, .. } => Some(Arc::clone(image)),
                    _ => None,
                })
            });
            if let Some(img) = captured_img {
                if let Some(parent) = out_path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let [w, h] = img.size;
                let _ = image::save_buffer(
                    &out_path,
                    img.as_raw(),
                    w as u32,
                    h as u32,
                    image::ColorType::Rgba8,
                );
                ctx.send_viewport_cmd(ViewportCommand::Close);
            } else if !self.screenshot_requested
                && ((live_snapshot.total_samples >= 12 && !live_snapshot.disasm.is_empty())
                    || self.started_at.elapsed() >= Duration::from_secs(4))
            {
                self.screenshot_requested = true;
                ctx.send_viewport_cmd(ViewportCommand::Screenshot(Default::default()));
            }
        }

        // Advance replay playback if playing
        if self.view_tab == ViewTab::Replay && self.replay_playing {
            if let Some(rec) = &self.loaded_rec {
                let step_dur = Duration::from_secs_f32((1.0 / self.replay_hz.max(0.5)).min(2.0));
                if self.replay_last_step.elapsed() >= step_dur {
                    self.replay_last_step = Instant::now();
                    if self.replay_idx + 1 < rec.frames.len() {
                        self.replay_idx += 1;
                    } else {
                        self.replay_playing = false;
                    }
                }
            }
        }

        // Compute active snapshot (Replay frame or Live snapshot)
        let active_snapshot = if self.view_tab == ViewTab::Replay {
            self.build_replay_snapshot(&live_snapshot)
        } else {
            live_snapshot.clone()
        };

        let theme = Theme::for_id(self.theme_id);

        if !active_snapshot.paused || self.replay_playing || is_recording {
            ctx.request_repaint_after(Duration::from_millis(33));
        }

        // 1. Custom Frameless Corset Titlebar (40px)
        self.render_custom_titlebar(
            ctx,
            &active_snapshot,
            is_recording,
            recording_frames,
            logical_cores,
            rate_hz,
            &theme,
        );

        // 2. Bottom Corset Status Bar (26px)
        self.render_status_bar(
            ctx,
            &active_snapshot,
            syntax,
            rate_hz,
            is_recording,
            recording_path.as_deref(),
            recording_frames,
            &theme,
        );

        // 3. Left Bespoke Command Rail + Process Explorer
        egui::SidePanel::left("corset_left_rail")
            .default_width(292.0)
            .min_width(240.0)
            .max_width(430.0)
            .frame(
                Frame::new()
                    .fill(theme.panel_bg.to_egui())
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                self.render_left_rail(
                    ui,
                    &active_snapshot,
                    &processes,
                    stream.len(),
                    is_admin,
                    is_recording,
                    recording_frames,
                    &theme,
                );
            });

        // 4. Right Telemetry Dock (CPU Registers + Live Stack)
        egui::SidePanel::right("corset_right_dock")
            .default_width(410.0)
            .min_width(330.0)
            .max_width(580.0)
            .frame(
                Frame::new()
                    .fill(theme.panel_bg.to_egui())
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                self.render_registers_panel(ui, &active_snapshot, &theme);
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                self.render_stack_panel(ui, &active_snapshot, &theme);
            });

        // 5. Bottom Instruction Inspector Strip
        let inspected = self.find_inspected_insn(&active_snapshot, &stream);
        egui::TopBottomPanel::bottom("inspector_panel")
            .frame(
                Frame::new()
                    .fill(theme.header_bg.to_egui())
                    .inner_margin(Margin::symmetric(12, 6))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                self.render_inspector(ui, inspected.as_ref(), &theme);
            });

        // 6. Center Main Workspace
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme.background.to_egui())
                    .inner_margin(Margin::same(10)),
            )
            .show(ctx, |ui| {
                self.render_context_header_card(
                    ui,
                    ctx,
                    &active_snapshot,
                    syntax,
                    rate_hz,
                    is_admin,
                    &theme,
                );

                if is_recording || self.view_tab == ViewTab::Replay {
                    ui.add_space(6.0);
                    self.render_recording_or_replay_card(
                        ui,
                        is_recording,
                        recording_path.as_deref(),
                        recording_frames,
                        recording_started_ms,
                        &theme,
                    );
                }

                if !active_snapshot.core_hits.is_empty() && self.view_tab != ViewTab::Replay {
                    ui.add_space(6.0);
                    self.render_core_bars(ui, &active_snapshot.core_hits, logical_cores, &theme);
                }

                if let Some(err) = active_snapshot
                    .error_message
                    .as_ref()
                    .or(self.ui_notice.as_ref())
                {
                    ui.add_space(4.0);
                    Frame::new()
                        .fill(theme.accent_bg.to_egui())
                        .corner_radius(4.0)
                        .stroke(Stroke::new(1.0_f32, theme.accent_border.to_egui()))
                        .inner_margin(Margin::symmetric(8, 4))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(err)
                                    .monospace()
                                    .small()
                                    .color(theme.text_primary.to_egui()),
                            );
                        });
                }

                ui.add_space(6.0);

                // Deep Code Canvas
                Frame::new()
                    .fill(theme.code_bg.to_egui())
                    .corner_radius(8.0)
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui()))
                    .inner_margin(Margin::same(8))
                    .show(ui, |ui| match self.view_tab {
                        ViewTab::Disassembly | ViewTab::Replay => {
                            self.render_disasm_view(ui, &active_snapshot, &theme)
                        }
                        ViewTab::Stream => self.render_stream_view(ui, &stream, &theme),
                    });
            });

        if self.show_launch_modal {
            self.render_launch_modal(ctx, &theme);
        }
        if self.show_recent_modal {
            self.render_recent_modal(ctx, &theme);
        }
    }
}

impl AssemGuiApp {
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
            branch_arcs: frame.branch_arcs.clone(),
            stack: frame.stack.clone(),
            core_hits: Vec::new(),
            samples_per_sec: self.replay_hz,
            total_samples: rec.frames.len() as u64,
            status_message: Some(format!(
                "Replaying {} (frame {}/{})",
                rec.path,
                self.replay_idx + 1,
                rec.frames.len()
            )),
            error_message: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_custom_titlebar(
        &self,
        ctx: &egui::Context,
        snapshot: &CpuSnapshot,
        is_recording: bool,
        recording_frames: u64,
        logical_cores: usize,
        rate_hz: f32,
        theme: &Theme,
    ) {
        egui::TopBottomPanel::top("corset_titlebar")
            .exact_height(40.0)
            .frame(
                Frame::new()
                    .fill(theme.panel_bg.to_egui())
                    .inner_margin(Margin::symmetric(12, 6))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Brand cluster
                    if let Some(tex) = &self.brand_tex {
                        ui.add(egui::Image::new((tex.id(), Vec2::splat(22.0))));
                    }
                    ui.label(
                        RichText::new("AssemView")
                            .strong()
                            .size(15.5)
                            .color(theme.text_primary.to_egui()),
                    );
                    pill_badge(
                        ui,
                        "CORSET",
                        theme.accent_bg,
                        theme.accent_border,
                        theme.accent_border,
                    );

                    ui.add_space(6.0);

                    // Telemetry capsules
                    let target_dot_col = if self.view_tab == ViewTab::Replay {
                        theme.changed_highlight
                    } else if snapshot.paused {
                        theme.accent_border
                    } else {
                        theme.badge_live
                    };
                    capsule_pill(
                        ui,
                        &format!("{} · PID {}", snapshot.process_name, snapshot.pid),
                        theme.header_bg,
                        theme.border,
                        target_dot_col,
                    );

                    capsule_pill(
                        ui,
                        &format!("{logical_cores} CORES"),
                        theme.header_bg,
                        theme.border,
                        theme.register,
                    );

                    capsule_pill(
                        ui,
                        &format!("{rate_hz:.1} Hz"),
                        theme.header_bg,
                        theme.border,
                        theme.symbol,
                    );

                    if is_recording {
                        capsule_pill(
                            ui,
                            &format!("REC · {recording_frames} frames"),
                            theme.accent_bg,
                            theme.rec_red,
                            theme.rec_red,
                        );
                    } else if self.view_tab == ViewTab::Replay {
                        if let Some(rec) = &self.loaded_rec {
                            capsule_pill(
                                ui,
                                &format!("REPLAY · {}/{}", self.replay_idx + 1, rec.frames.len()),
                                theme.accent_bg,
                                theme.changed_highlight,
                                theme.changed_highlight,
                            );
                        }
                    }

                    // Drag fill + custom window buttons on far right
                    let right_w = 108.0;
                    let avail = (ui.available_width() - right_w).max(20.0);
                    let (drag_rect, drag_resp) =
                        ui.allocate_exact_size(Vec2::new(avail, 26.0), Sense::click_and_drag());
                    let _ = drag_rect;
                    if drag_resp.drag_started() {
                        ctx.send_viewport_cmd(ViewportCommand::StartDrag);
                    }
                    if drag_resp.double_clicked() {
                        let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                        ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                    }

                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let close_btn = egui::Button::new(
                            RichText::new(" X ")
                                .monospace()
                                .color(theme.text_primary.to_egui()),
                        )
                        .fill(theme.header_bg.to_egui());
                        if ui.add(close_btn).clicked() {
                            ctx.send_viewport_cmd(ViewportCommand::Close);
                        }
                        if ui.button(RichText::new(" [] ").monospace()).clicked() {
                            let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
                            ctx.send_viewport_cmd(ViewportCommand::Maximized(!is_max));
                        }
                        if ui.button(RichText::new(" _ ").monospace()).clicked() {
                            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
                        }
                    });
                });
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn render_status_bar(
        &self,
        ctx: &egui::Context,
        snapshot: &CpuSnapshot,
        syntax: SyntaxMode,
        rate_hz: f32,
        is_recording: bool,
        recording_path: Option<&str>,
        recording_frames: u64,
        theme: &Theme,
    ) {
        egui::TopBottomPanel::bottom("corset_status_bar")
            .exact_height(26.0)
            .frame(
                Frame::new()
                    .fill(theme.panel_bg.to_egui())
                    .inner_margin(Margin::symmetric(12, 4))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let left_txt = if let Some(path) = recording_path {
                        let fname = Path::new(path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(path);
                        format!("Recording: {fname} ({recording_frames} frames)")
                    } else if self.view_tab == ViewTab::Replay {
                        let fname = self
                            .loaded_rec
                            .as_ref()
                            .and_then(|r| Path::new(&r.path).file_name())
                            .and_then(|s| s.to_str())
                            .unwrap_or("trace.asv");
                        format!("Replay: {fname}")
                    } else {
                        format!(
                            "{} | {} (PID {} TID {})",
                            snapshot.mode.badge(),
                            snapshot.process_name,
                            snapshot.pid,
                            snapshot.tid
                        )
                    };
                    ui.label(
                        RichText::new(left_txt)
                            .monospace()
                            .small()
                            .color(theme.text_muted.to_egui()),
                    );

                    ui.separator();

                    let (status_txt, status_col) = if is_recording {
                        ("[REC] Recording Active", theme.rec_red)
                    } else if self.view_tab == ViewTab::Replay {
                        if self.replay_playing {
                            ("[PLAY] Replaying", theme.changed_highlight)
                        } else {
                            ("[PAUSE] Replay Paused", theme.text_muted)
                        }
                    } else if snapshot.paused {
                        ("[PAUSE] Paused", theme.accent_border)
                    } else {
                        ("[LIVE] Ready", theme.badge_live)
                    };
                    ui.label(
                        RichText::new(status_txt)
                            .monospace()
                            .small()
                            .color(status_col.to_egui()),
                    );

                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{} · {} · {:.1} Hz · {:.1} samp/s",
                                self.theme_id.label(),
                                syntax.label(),
                                rate_hz,
                                snapshot.samples_per_sec
                            ))
                            .monospace()
                            .small()
                            .color(theme.text_muted.to_egui()),
                        );
                    });
                });
            });
    }

    #[allow(clippy::too_many_arguments)]
    fn render_left_rail(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &CpuSnapshot,
        processes: &[crate::model::ProcessInfo],
        stream_len: usize,
        is_admin: bool,
        is_recording: bool,
        recording_frames: u64,
        theme: &Theme,
    ) {
        // Primary Corset CTA: Record Trace
        let rec_btn = if is_recording {
            egui::Button::new(
                RichText::new(format!("[STOP] Stop Recording ({recording_frames})"))
                    .strong()
                    .color(Color32::WHITE),
            )
            .fill(theme.rec_red.to_egui())
            .stroke(Stroke::new(1.0_f32, theme.rec_red.to_egui()))
            .corner_radius(6.0)
            .min_size(Vec2::new(ui.available_width(), 32.0))
        } else {
            egui::Button::new(
                RichText::new("[REC] Record Trace (R)")
                    .strong()
                    .color(theme.text_primary.to_egui()),
            )
            .fill(theme.accent_bg.to_egui())
            .stroke(Stroke::new(1.0_f32, theme.accent_border.to_egui()))
            .corner_radius(6.0)
            .min_size(Vec2::new(ui.available_width(), 32.0))
        };
        if ui.add(rec_btn).clicked() {
            if is_recording {
                self.engine.send(EngineCommand::StopRecording);
                self.recent_files = list_recent_recordings();
            } else {
                self.engine.send(EngineCommand::StartRecording(None));
            }
        }

        ui.add_space(4.0);
        ui.columns(3, |cols| {
            if cols[0]
                .add_sized(
                    [cols[0].available_width(), 26.0],
                    egui::Button::new("Load .asv (O)"),
                )
                .clicked()
            {
                self.open_file_via_dialog();
            }
            if cols[1]
                .add_sized(
                    [cols[1].available_width(), 26.0],
                    egui::Button::new("Recent"),
                )
                .clicked()
            {
                self.recent_files = list_recent_recordings();
                self.show_recent_modal = true;
            }
            if cols[2]
                .add_sized(
                    [cols[2].available_width(), 26.0],
                    egui::Button::new("Launch (L)"),
                )
                .clicked()
            {
                self.show_launch_modal = true;
            }
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);

        // Navigation items (Corset rail style)
        if rail_nav_item(
            ui,
            "Live Disassembly",
            "RIP",
            self.view_tab == ViewTab::Disassembly,
            theme,
        ) {
            self.view_tab = ViewTab::Disassembly;
        }
        if rail_nav_item(
            ui,
            "Execution Stream",
            &stream_len.to_string(),
            self.view_tab == ViewTab::Stream,
            theme,
        ) {
            self.view_tab = ViewTab::Stream;
        }
        let replay_badge = self
            .loaded_rec
            .as_ref()
            .map(|r| format!("{}/{}", self.replay_idx + 1, r.frames.len()))
            .unwrap_or_else(|| "Empty".to_string());
        if rail_nav_item(
            ui,
            "Replay Viewer",
            &replay_badge,
            self.view_tab == ViewTab::Replay,
            theme,
        ) {
            if self.loaded_rec.is_some() {
                self.view_tab = ViewTab::Replay;
            } else {
                self.open_file_via_dialog();
            }
        }

        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);

        if rail_nav_item(
            ui,
            "Demo Single-Step (D)",
            "STEP",
            snapshot.mode.is_single_step() && self.view_tab != ViewTab::Replay,
            theme,
        ) {
            self.view_tab = ViewTab::Disassembly;
            self.engine
                .send(EngineCommand::LaunchDemo { single_step: true });
        }
        if rail_nav_item(
            ui,
            "All-Cores ETW (E)",
            if is_admin { "LIVE" } else { "ADMIN" },
            matches!(snapshot.mode, CaptureMode::SystemEtw) && self.view_tab != ViewTab::Replay,
            theme,
        ) {
            self.view_tab = ViewTab::Disassembly;
            self.engine.send(EngineCommand::StartSystemEtw);
        }

        if !is_admin {
            ui.add_space(3.0);
            if ui
                .button(
                    RichText::new("Relaunch as Admin (Unlock All Procs & ETW)")
                        .small()
                        .color(theme.changed_highlight.to_egui()),
                )
                .clicked()
            {
                match relaunch_as_admin(&["--system"]) {
                    Ok(()) => ui.ctx().send_viewport_cmd(ViewportCommand::Close),
                    Err(e) => self.ui_notice = Some(e),
                }
            }
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);

        // Live Process Explorer (always visible)
        self.render_process_sidebar(ui, snapshot, processes, is_admin, theme);
    }

    #[allow(clippy::too_many_arguments)]
    fn render_context_header_card(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        snapshot: &CpuSnapshot,
        syntax: SyntaxMode,
        rate_hz: f32,
        _is_admin: bool,
        theme: &Theme,
    ) {
        Frame::new()
            .fill(theme.header_bg.to_egui())
            .corner_radius(8.0)
            .stroke(Stroke::new(1.0_f32, theme.border.to_egui()))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let core_txt = snapshot
                        .core
                        .map(|c| format!(" · Core #{c:02}"))
                        .unwrap_or_default();
                    ui.label(
                        RichText::new(format!(
                            "{} (PID {} · TID {}{})",
                            snapshot.process_name, snapshot.pid, snapshot.tid, core_txt
                        ))
                        .strong()
                        .size(14.5)
                        .color(theme.text_primary.to_egui()),
                    );

                    if let Some(sym) = &snapshot.current_symbol {
                        ui.label(
                            RichText::new(format!("@ {sym}"))
                                .monospace()
                                .color(theme.symbol.to_egui()),
                        );
                    }
                });

                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    let pause_lbl = if self.view_tab == ViewTab::Replay {
                        if self.replay_playing {
                            "Pause Replay"
                        } else {
                            "Play Replay"
                        }
                    } else if snapshot.paused {
                        "Resume (Space)"
                    } else {
                        "Pause (Space)"
                    };
                    if ui.button(pause_lbl).clicked() {
                        if self.view_tab == ViewTab::Replay {
                            self.replay_playing = !self.replay_playing;
                            self.replay_last_step = Instant::now();
                        } else {
                            self.engine.send(EngineCommand::TogglePause);
                        }
                    }

                    if ui
                        .button(RichText::new("Step (N)").color(
                            if snapshot.mode.is_single_step() {
                                theme.changed_highlight.to_egui()
                            } else {
                                theme.text_primary.to_egui()
                            },
                        ))
                        .clicked()
                    {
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

                    if ui.button(format!("Syntax: {}", syntax.label())).clicked() {
                        self.engine.send(EngineCommand::SetSyntax(syntax.cycle()));
                    }

                    let mut new_rate = rate_hz;
                    if ui
                        .add(
                            egui::DragValue::new(&mut new_rate)
                                .range(0.5..=60.0)
                                .speed(0.5)
                                .suffix(" Hz")
                                .fixed_decimals(1),
                        )
                        .changed()
                    {
                        self.engine.send(EngineCommand::SetRateHz(new_rate));
                    }

                    if ui
                        .button(format!("Theme: {}", self.theme_id.label()))
                        .clicked()
                    {
                        self.theme_id = self.theme_id.cycle();
                        apply_egui_theme(ctx, &Theme::for_id(self.theme_id));
                    }

                    ui.checkbox(&mut self.show_hex, "Hex");
                    ui.checkbox(&mut self.show_english, "English");
                });
            });
    }

    fn render_recording_or_replay_card(
        &mut self,
        ui: &mut egui::Ui,
        is_recording: bool,
        recording_path: Option<&str>,
        recording_frames: u64,
        recording_started_ms: Option<u64>,
        theme: &Theme,
    ) {
        if is_recording {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            let elapsed_s = recording_started_ms
                .map(|s| now_ms.saturating_sub(s) as f32 / 1000.0)
                .unwrap_or(0.0);

            Frame::new()
                .fill(theme.accent_bg.to_egui())
                .corner_radius(6.0)
                .stroke(Stroke::new(1.0_f32, theme.rec_red.to_egui()))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "[REC] RECORDING  |  {} frames  |  {:.1}s  |  {}",
                                recording_frames,
                                elapsed_s,
                                recording_path.unwrap_or("")
                            ))
                            .monospace()
                            .color(theme.text_primary.to_egui()),
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Stop & Save").clicked() {
                                self.engine.send(EngineCommand::StopRecording);
                                self.recent_files = list_recent_recordings();
                            }
                        });
                    });
                });
        }

        if self.view_tab == ViewTab::Replay {
            let Some(rec) = self.loaded_rec.clone() else {
                return;
            };
            let total = rec.frames.len();
            Frame::new()
                .fill(theme.header_bg.to_egui())
                .corner_radius(6.0)
                .stroke(Stroke::new(1.0_f32, theme.accent_border.to_egui()))
                .inner_margin(Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("|<").clicked() {
                            self.replay_playing = false;
                            self.replay_idx = 0;
                        }
                        if ui.button("<").clicked() {
                            self.replay_playing = false;
                            self.replay_idx = self.replay_idx.saturating_sub(1);
                        }
                        if ui
                            .button(if self.replay_playing { "Pause" } else { "Play" })
                            .clicked()
                        {
                            self.replay_playing = !self.replay_playing;
                            self.replay_last_step = Instant::now();
                        }
                        if ui.button(">").clicked() {
                            self.replay_playing = false;
                            if self.replay_idx + 1 < total {
                                self.replay_idx += 1;
                            }
                        }
                        if ui.button(">|").clicked() {
                            self.replay_playing = false;
                            self.replay_idx = total.saturating_sub(1);
                        }

                        if total > 0 {
                            let mut pos = self.replay_idx + 1;
                            let resp = ui.add(
                                egui::Slider::new(&mut pos, 1..=total)
                                    .text(format!("/ {total}"))
                                    .clamping(egui::SliderClamping::Always),
                            );
                            if resp.changed() {
                                self.replay_playing = false;
                                self.replay_idx = pos.saturating_sub(1);
                            }
                        }

                        ui.add(
                            egui::DragValue::new(&mut self.replay_hz)
                                .range(0.5..=60.0)
                                .speed(0.5)
                                .suffix(" Hz")
                                .fixed_decimals(1),
                        );

                        ui.separator();

                        ui.add(
                            egui::TextEdit::singleline(&mut self.replay_search)
                                .desired_width(135.0)
                                .hint_text("Find insn / sym..."),
                        );
                        if ui.button("Find Next").clicked() && !self.replay_search.is_empty() {
                            let q = self.replay_search.to_ascii_lowercase();
                            let start = (self.replay_idx + 1).min(total);
                            let found = (start..total).chain(0..start).find(|&idx| {
                                let f = &rec.frames[idx];
                                f.current_symbol
                                    .as_deref()
                                    .map(|s| s.to_ascii_lowercase().contains(&q))
                                    .unwrap_or(false)
                                    || f.disasm.iter().any(|ins| {
                                        ins.is_rip
                                            && (ins.plain_text.to_ascii_lowercase().contains(&q)
                                                || ins
                                                    .explanation
                                                    .to_ascii_lowercase()
                                                    .contains(&q))
                                    })
                            });
                            if let Some(hit) = found {
                                self.replay_playing = false;
                                self.replay_idx = hit;
                            } else {
                                self.ui_notice = Some(format!(
                                    "No recorded frame matching \"{}\"",
                                    self.replay_search
                                ));
                            }
                        }

                        if ui.button("Export .txt").clicked() {
                            let def_name = "assemview_export.txt";
                            let dir = default_recordings_dir();
                            let init = if dir.exists() {
                                Some(dir.as_path())
                            } else {
                                None
                            };
                            if let Some(out) = save_recording_dialog(init, def_name, true) {
                                match export_recording_text(&rec, &out) {
                                    Ok(()) => {
                                        self.ui_notice = Some(format!(
                                            "Exported text report to {}",
                                            out.display()
                                        ));
                                    }
                                    Err(e) => self.ui_notice = Some(e),
                                }
                            }
                        }

                        if ui.button("Back to Live").clicked() {
                            self.replay_playing = false;
                            self.view_tab = ViewTab::Disassembly;
                        }
                    });
                });
        }
    }

    fn find_inspected_insn(
        &self,
        snapshot: &CpuSnapshot,
        stream: &[TraceEntry],
    ) -> Option<DecodedInsn> {
        if let Some(addr) = self.selected_addr {
            if let Some(found) = snapshot.disasm.iter().find(|i| i.address == addr) {
                return Some(found.clone());
            }
            if let Some(found) = stream.iter().rev().find(|e| e.insn.address == addr) {
                return Some(found.insn.clone());
            }
        }
        snapshot
            .disasm
            .iter()
            .find(|i| i.is_rip)
            .or_else(|| snapshot.disasm.first())
            .cloned()
    }

    fn render_core_bars(
        &self,
        ui: &mut egui::Ui,
        core_hits: &[u64],
        logical_cores: usize,
        theme: &Theme,
    ) {
        let max_hit = core_hits.iter().copied().max().unwrap_or(1).max(1);
        Frame::new()
            .fill(theme.panel_bg.to_egui())
            .corner_radius(6.0)
            .inner_margin(Margin::symmetric(10, 5))
            .stroke(Stroke::new(1.0_f32, theme.border.to_egui()))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("All-Cores Activity ({logical_cores}):"))
                            .monospace()
                            .small()
                            .color(theme.text_muted.to_egui()),
                    );
                    for (idx, &hits) in core_hits.iter().enumerate() {
                        let ratio = (hits as f32 / max_hit as f32).clamp(0.0, 1.0);
                        let color = if ratio > 0.65 {
                            theme.cat_flow.to_egui()
                        } else if ratio > 0.25 {
                            theme.cat_call.to_egui()
                        } else if hits > 0 {
                            theme.cat_move.to_egui()
                        } else {
                            theme.flag_off.to_egui()
                        };
                        let bars = match (ratio * 4.0).round() as usize {
                            0 => ".",
                            1 => "_",
                            2 => "=",
                            3 => "#",
                            _ => "@",
                        };
                        ui.label(
                            RichText::new(format!("C{idx:02}:{bars}"))
                                .monospace()
                                .small()
                                .color(color),
                        );
                    }
                });
            });
    }

    fn render_disasm_view(&mut self, ui: &mut egui::Ui, snapshot: &CpuSnapshot, theme: &Theme) {
        if snapshot.disasm.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new(
                        "Waiting for live instructions... Pick a process, Demo (D), or Load .asv (O).",
                    )
                    .monospace()
                    .color(theme.text_muted.to_egui()),
                );
            });
            return;
        }

        egui::ScrollArea::both()
            .id_salt("disasm_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (idx, insn) in snapshot.disasm.iter().enumerate() {
                    let is_selected = self.selected_addr == Some(insn.address);
                    let row_bg = if insn.is_rip {
                        theme.rip_row_bg.to_egui()
                    } else if is_selected {
                        theme.selection_bg.to_egui()
                    } else {
                        Color32::TRANSPARENT
                    };

                    let gutter = format_arc_gutter(idx, &snapshot.branch_arcs);

                    let resp = Frame::new()
                        .fill(row_bg)
                        .corner_radius(3.0)
                        .inner_margin(Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let marker = if insn.is_rip { "=>" } else { "  " };
                                ui.label(
                                    RichText::new(format!("{marker}{gutter}"))
                                        .monospace()
                                        .color(if insn.is_rip {
                                            theme.changed_highlight.to_egui()
                                        } else {
                                            theme.cat_flow.to_egui()
                                        }),
                                );

                                ui.label(
                                    RichText::new(format!("{:016X}", insn.address))
                                        .monospace()
                                        .color(theme.address.to_egui()),
                                );

                                if self.show_hex {
                                    let hex_str = format_hex_padded(&insn.bytes, 17);
                                    ui.label(
                                        RichText::new(hex_str)
                                            .monospace()
                                            .color(theme.hex_bytes.to_egui()),
                                    );
                                }

                                let cat_col = theme.category_color(insn.category).to_egui();
                                Frame::new()
                                    .fill(cat_col)
                                    .corner_radius(3.0)
                                    .inner_margin(Margin::symmetric(4, 0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(insn.category_tag)
                                                .monospace()
                                                .small()
                                                .strong()
                                                .color(Color32::from_rgb(14, 13, 20)),
                                        );
                                    });

                                let asm_job = build_asm_layout_job(insn, theme, 28);
                                ui.label(asm_job);

                                if self.show_english {
                                    ui.label(
                                        RichText::new(format!("; {}", insn.explanation))
                                            .monospace()
                                            .color(theme.explanation.to_egui()),
                                    );
                                }
                            });
                        });

                    if resp.response.interact(Sense::click()).clicked() {
                        self.selected_addr = Some(insn.address);
                    }
                }
            });
    }

    fn render_stream_view(&mut self, ui: &mut egui::Ui, stream: &[TraceEntry], theme: &Theme) {
        if stream.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("Execution stream is empty.")
                        .monospace()
                        .color(theme.text_muted.to_egui()),
                );
            });
            return;
        }

        egui::ScrollArea::both()
            .id_salt("stream_scroll")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for entry in stream.iter().rev().take(350).rev() {
                    let is_selected = self.selected_addr == Some(entry.insn.address);
                    let row_bg = if is_selected {
                        theme.selection_bg.to_egui()
                    } else {
                        Color32::TRANSPARENT
                    };

                    let resp = Frame::new()
                        .fill(row_bg)
                        .corner_radius(3.0)
                        .inner_margin(Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let core_txt =
                                    entry.core.map(|c| format!("C{c:02} ")).unwrap_or_default();
                                ui.label(
                                    RichText::new(format!(
                                        "#{:<5} {core_txt}{:<14}",
                                        entry.seq,
                                        truncate_str(&entry.process_name, 14)
                                    ))
                                    .monospace()
                                    .color(theme.text_muted.to_egui()),
                                );

                                ui.label(
                                    RichText::new(format!("{:016X}", entry.insn.address))
                                        .monospace()
                                        .color(theme.address.to_egui()),
                                );

                                let cat_col = theme.category_color(entry.insn.category).to_egui();
                                Frame::new()
                                    .fill(cat_col)
                                    .corner_radius(3.0)
                                    .inner_margin(Margin::symmetric(4, 0))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(entry.insn.category_tag)
                                                .monospace()
                                                .small()
                                                .strong()
                                                .color(Color32::from_rgb(14, 13, 20)),
                                        );
                                    });

                                let asm_job = build_asm_layout_job(&entry.insn, theme, 28);
                                ui.label(asm_job);

                                if entry.repeat_count > 1 {
                                    ui.label(
                                        RichText::new(format!("x{}", entry.repeat_count))
                                            .monospace()
                                            .strong()
                                            .color(theme.changed_highlight.to_egui()),
                                    );
                                }

                                if self.show_english {
                                    ui.label(
                                        RichText::new(format!("; {}", entry.insn.explanation))
                                            .monospace()
                                            .color(theme.explanation.to_egui()),
                                    );
                                }
                            });
                        });
                    if resp.response.interact(Sense::click()).clicked() {
                        self.selected_addr = Some(entry.insn.address);
                    }
                }
            });
    }

    fn render_registers_panel(&mut self, ui: &mut egui::Ui, snapshot: &CpuSnapshot, theme: &Theme) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("CPU Registers")
                    .strong()
                    .color(theme.text_primary.to_egui()),
            );
            ui.label(
                RichText::new("(yellow = changed)")
                    .small()
                    .color(theme.text_muted.to_egui()),
            );
        });

        let Some(regs) = &snapshot.regs else {
            ui.label(
                RichText::new("No register snapshot yet (ETW mode shows RIP only).")
                    .monospace()
                    .color(theme.text_muted.to_egui()),
            );
            return;
        };

        let pairs = regs.as_gpr_pairs();
        Frame::new()
            .fill(theme.code_bg.to_egui())
            .corner_radius(6.0)
            .stroke(Stroke::new(1.0_f32, theme.border.to_egui()))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::Grid::new("reg_grid")
                    .num_columns(2)
                    .spacing([12.0, 3.0])
                    .show(ui, |ui| {
                        for row in 0..9 {
                            for col in 0..2 {
                                let idx = row + col * 9;
                                if let Some(&(name, val)) = pairs.get(idx) {
                                    let changed =
                                        reg_diff_changed(snapshot.prev_regs.as_ref(), regs, name);
                                    let col_rgb = if changed {
                                        theme.changed_highlight
                                    } else {
                                        theme.register
                                    };
                                    let star = if changed { "*" } else { " " };
                                    ui.label(
                                        RichText::new(format!("{name}{star} {:016X}", val))
                                            .monospace()
                                            .color(col_rgb.to_egui()),
                                    );
                                }
                            }
                            ui.end_row();
                        }
                    });
            });

        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("RFLAGS {:08X}:", regs.eflags))
                    .monospace()
                    .small()
                    .color(theme.text_muted.to_egui()),
            );
            for (fname, active) in regs.flag_badges() {
                let col = if active {
                    theme.flag_on.to_egui()
                } else {
                    theme.flag_off.to_egui()
                };
                Frame::new()
                    .fill(if active {
                        theme.selection_bg.to_egui()
                    } else {
                        theme.code_bg.to_egui()
                    })
                    .corner_radius(3.0)
                    .inner_margin(Margin::symmetric(5, 1))
                    .show(ui, |ui| {
                        ui.label(RichText::new(fname).monospace().small().color(col));
                    });
            }
        });

        ui.add_space(4.0);
        ui.checkbox(&mut self.show_xmm, "Show XMM0..XMM7 (SIMD / Float)");
        if self.show_xmm {
            egui::ScrollArea::vertical()
                .id_salt("xmm_scroll")
                .max_height(130.0)
                .show(ui, |ui| {
                    for (i, pair) in regs.xmm.iter().enumerate() {
                        let f0 = f64::from_bits(pair[0]);
                        let f1 = f64::from_bits(pair[1]);
                        ui.label(
                            RichText::new(format!(
                                "XMM{i}: {:016X}_{:016X}  (f64: {:.3}, {:.3})",
                                pair[1], pair[0], f1, f0
                            ))
                            .monospace()
                            .small()
                            .color(theme.cat_simd.to_egui()),
                        );
                    }
                });
        }
    }

    fn render_stack_panel(&self, ui: &mut egui::Ui, snapshot: &CpuSnapshot, theme: &Theme) {
        ui.label(
            RichText::new("Live Stack (RSP)")
                .strong()
                .color(theme.text_primary.to_egui()),
        );

        if snapshot.stack.is_empty() {
            ui.label(
                RichText::new("No stack memory available in current capture mode.")
                    .monospace()
                    .color(theme.text_muted.to_egui()),
            );
            return;
        }

        Frame::new()
            .fill(theme.code_bg.to_egui())
            .corner_radius(6.0)
            .stroke(Stroke::new(1.0_f32, theme.border.to_egui()))
            .inner_margin(Margin::same(8))
            .show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("stack_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for slot in &snapshot.stack {
                            let val_col = if slot.changed {
                                theme.changed_highlight.to_egui()
                            } else {
                                theme.text_primary.to_egui()
                            };
                            let ann = slot.annotation.as_deref().unwrap_or("");
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("[RSP+{:02X}]", slot.offset))
                                        .monospace()
                                        .color(theme.cat_stack.to_egui()),
                                );
                                ui.label(
                                    RichText::new(format!("{:016X}", slot.value))
                                        .monospace()
                                        .color(val_col),
                                );
                                if !ann.is_empty() {
                                    ui.label(
                                        RichText::new(ann)
                                            .monospace()
                                            .color(theme.symbol.to_egui()),
                                    );
                                }
                            });
                        }
                    });
            });
    }

    fn render_inspector(&self, ui: &mut egui::Ui, insn: Option<&DecodedInsn>, theme: &Theme) {
        let Some(insn) = insn else {
            ui.label(
                RichText::new("Click any instruction to inspect bytes, flags, and CPU features.")
                    .monospace()
                    .color(theme.text_muted.to_egui()),
            );
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("0x{:016X}", insn.address))
                    .monospace()
                    .strong()
                    .color(theme.changed_highlight.to_egui()),
            );
            ui.label(
                RichText::new(format!("[{}]", insn.category.name()))
                    .monospace()
                    .color(theme.category_color(insn.category).to_egui()),
            );
            ui.label(
                RichText::new(format!(
                    "Bytes({}): {}",
                    insn.bytes.len(),
                    format_hex_compact(&insn.bytes)
                ))
                .monospace()
                .color(theme.hex_bytes.to_egui()),
            );
            if !insn.regs_read.is_empty() {
                ui.label(
                    RichText::new(format!("Reads: {}", insn.regs_read.join(",")))
                        .monospace()
                        .color(theme.register.to_egui()),
                );
            }
            if !insn.regs_written.is_empty() {
                ui.label(
                    RichText::new(format!("Writes: {}", insn.regs_written.join(",")))
                        .monospace()
                        .color(theme.number.to_egui()),
                );
            }
            ui.label(
                RichText::new(format!("Flags: {}", insn.rflags_info))
                    .monospace()
                    .color(theme.text_muted.to_egui()),
            );
            if !insn.cpu_features.is_empty() {
                ui.label(
                    RichText::new(format!("ISA: {}", insn.cpu_features))
                        .monospace()
                        .color(theme.keyword.to_egui()),
                );
            }
            if let Some(sym) = &insn.symbol {
                ui.label(
                    RichText::new(format!("Symbol: {sym}"))
                        .monospace()
                        .color(theme.symbol.to_egui()),
                );
            }
        });
    }

    fn render_process_sidebar(
        &mut self,
        ui: &mut egui::Ui,
        snapshot: &CpuSnapshot,
        processes: &[crate::model::ProcessInfo],
        _is_admin: bool,
        theme: &Theme,
    ) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Process Explorer ({})", processes.len()))
                    .strong()
                    .color(theme.text_primary.to_egui()),
            );
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("Refresh").clicked() {
                    self.engine.send(EngineCommand::RefreshProcesses);
                }
            });
        });

        ui.add_space(4.0);
        ui.add(
            egui::TextEdit::singleline(&mut self.proc_filter)
                .desired_width(f32::INFINITY)
                .hint_text("Filter name or PID..."),
        );
        ui.checkbox(&mut self.only_ready_procs, "Ready only");
        ui.separator();

        let q = self.proc_filter.to_ascii_lowercase();
        egui::ScrollArea::vertical()
            .id_salt("proc_sidebar_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for p in processes.iter().filter(|p| {
                    let matches_q = q.is_empty()
                        || p.name.to_ascii_lowercase().contains(&q)
                        || p.pid.to_string().contains(&q);
                    let matches_ready =
                        !self.only_ready_procs || (p.accessible && p.excluded_reason.is_none());
                    matches_q && matches_ready
                }) {
                    let is_current = p.pid == snapshot.pid && snapshot.pid != 0;
                    let can_attach = p.accessible && p.excluded_reason.is_none();
                    let row_bg = if is_current {
                        theme.accent_bg.to_egui()
                    } else {
                        Color32::TRANSPARENT
                    };

                    Frame::new()
                        .fill(row_bg)
                        .corner_radius(4.0)
                        .inner_margin(Margin::symmetric(5, 3))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let marker = if is_current { "=>" } else { "  " };
                                let name_col = if is_current {
                                    theme.changed_highlight.to_egui()
                                } else if can_attach {
                                    theme.text_primary.to_egui()
                                } else {
                                    theme.text_muted.to_egui()
                                };

                                let label_resp = ui
                                    .add(
                                        egui::Label::new(
                                            RichText::new(format!(
                                                "{marker} {}",
                                                truncate_str(&p.name, 15)
                                            ))
                                            .monospace()
                                            .color(name_col),
                                        )
                                        .sense(Sense::click()),
                                    )
                                    .on_hover_text(if let Some(reason) = p.excluded_reason {
                                        format!("{} (PID {}): {}", p.name, p.pid, reason)
                                    } else if p.accessible {
                                        format!(
                                            "{} (PID {} | {} threads) - Click to watch live",
                                            p.name, p.pid, p.threads
                                        )
                                    } else {
                                        format!(
                                            "{} (PID {}): Access Denied (needs Admin or protected PPL)",
                                            p.name, p.pid
                                        )
                                    });

                                if can_attach && label_resp.clicked() {
                                    self.view_tab = ViewTab::Disassembly;
                                    self.engine
                                        .send(EngineCommand::AttachSample(p.pid, p.name.clone()));
                                }

                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if can_attach {
                                        if ui.small_button("Step").clicked() {
                                            self.view_tab = ViewTab::Disassembly;
                                            self.engine.send(EngineCommand::AttachStep(
                                                p.pid,
                                                p.name.clone(),
                                            ));
                                        }
                                    } else {
                                        let tag = if p.excluded_reason.is_some() {
                                            "Sys"
                                        } else {
                                            "Lock"
                                        };
                                        ui.label(
                                            RichText::new(tag)
                                                .monospace()
                                                .small()
                                                .color(theme.text_muted.to_egui()),
                                        );
                                    }

                                    ui.label(
                                        RichText::new(format!("{:>4.1}%", p.cpu_percent))
                                            .monospace()
                                            .small()
                                            .color(if p.cpu_percent >= 1.0 {
                                                theme.changed_highlight.to_egui()
                                            } else {
                                                theme.text_muted.to_egui()
                                            }),
                                    );
                                    ui.label(
                                        RichText::new(format!("{:>5}", p.pid))
                                            .monospace()
                                            .small()
                                            .color(theme.address.to_egui()),
                                    );
                                });
                            });
                        });
                }
            });
    }

    fn render_launch_modal(&mut self, ctx: &egui::Context, _theme: &Theme) {
        let mut open = self.show_launch_modal;
        egui::Window::new("Launch Program to Watch")
            .open(&mut open)
            .default_size([520.0, 220.0])
            .show(ctx, |ui| {
                ui.label("Executable Path:");
                ui.text_edit_singleline(&mut self.launch_path);
                ui.add_space(4.0);
                ui.label("Arguments (space-separated):");
                ui.text_edit_singleline(&mut self.launch_args);
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.radio_value(
                        &mut self.launch_step,
                        true,
                        "Single-Step (Instruction-by-Instruction)",
                    );
                    ui.radio_value(&mut self.launch_step, false, "Live Sample");
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Launch Program").clicked() {
                        let args: Vec<String> = self
                            .launch_args
                            .split_whitespace()
                            .map(|s| s.to_string())
                            .collect();
                        self.view_tab = ViewTab::Disassembly;
                        self.engine.send(EngineCommand::LaunchProgram {
                            path: self.launch_path.clone(),
                            args,
                            single_step: self.launch_step,
                        });
                        self.show_launch_modal = false;
                    }
                    if ui.button("Launch Built-in Demo (Step)").clicked() {
                        self.view_tab = ViewTab::Disassembly;
                        self.engine
                            .send(EngineCommand::LaunchDemo { single_step: true });
                        self.show_launch_modal = false;
                    }
                    if ui.button("Launch Built-in Demo (Live)").clicked() {
                        self.view_tab = ViewTab::Disassembly;
                        self.engine
                            .send(EngineCommand::LaunchDemo { single_step: false });
                        self.show_launch_modal = false;
                    }
                });
            });
        self.show_launch_modal = open;
    }

    fn render_recent_modal(&mut self, ctx: &egui::Context, theme: &Theme) {
        let mut open = self.show_recent_modal;
        let mut picked: Option<std::path::PathBuf> = None;
        egui::Window::new("Saved CPU Trace Recordings")
            .open(&mut open)
            .default_size([560.0, 340.0])
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "Folder: {}",
                            default_recordings_dir().to_string_lossy()
                        ))
                        .small()
                        .monospace()
                        .color(theme.text_muted.to_egui()),
                    );
                    if ui.button("Browse...").clicked() {
                        self.open_file_via_dialog();
                        self.show_recent_modal = false;
                    }
                });
                ui.separator();

                if self.recent_files.is_empty() {
                    ui.label(
                        RichText::new(
                            "No .asv recordings found yet. Click 'Record Trace (R)' to record one.",
                        )
                        .monospace()
                        .color(theme.text_muted.to_egui()),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .max_height(250.0)
                        .show(ui, |ui| {
                            for p in &self.recent_files {
                                let name = p
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("trace.asv");
                                if ui
                                    .button(
                                        RichText::new(name)
                                            .monospace()
                                            .color(theme.symbol.to_egui()),
                                    )
                                    .clicked()
                                {
                                    picked = Some(p.clone());
                                }
                            }
                        });
                }
            });
        self.show_recent_modal = open;
        if let Some(p) = picked {
            self.load_trace_path(&p);
            self.show_recent_modal = false;
        }
    }
}

fn rail_nav_item(ui: &mut egui::Ui, label: &str, badge: &str, active: bool, theme: &Theme) -> bool {
    let fill = if active {
        theme.accent_bg.to_egui()
    } else {
        Color32::TRANSPARENT
    };
    let stroke = if active {
        Stroke::new(1.0_f32, theme.accent_border.to_egui())
    } else {
        Stroke::NONE
    };
    let text_col = if active {
        theme.text_primary.to_egui()
    } else {
        theme.text_muted.to_egui()
    };

    let resp = Frame::new()
        .fill(fill)
        .stroke(stroke)
        .corner_radius(6.0)
        .inner_margin(Margin::symmetric(8, 5))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(label).color(text_col));
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    ui.label(RichText::new(badge).monospace().small().color(if active {
                        theme.accent_border.to_egui()
                    } else {
                        theme.text_muted.to_egui()
                    }));
                });
            });
        })
        .response
        .interact(Sense::click());
    resp.clicked()
}

fn pill_badge(
    ui: &mut egui::Ui,
    text: &str,
    bg: crate::theme::Rgb,
    border: crate::theme::Rgb,
    fg: crate::theme::Rgb,
) {
    Frame::new()
        .fill(bg.to_egui())
        .stroke(Stroke::new(1.0_f32, border.to_egui()))
        .corner_radius(4.0)
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(
                RichText::new(text)
                    .monospace()
                    .small()
                    .strong()
                    .color(fg.to_egui()),
            );
        });
}

fn capsule_pill(
    ui: &mut egui::Ui,
    text: &str,
    bg: crate::theme::Rgb,
    border: crate::theme::Rgb,
    fg: crate::theme::Rgb,
) {
    Frame::new()
        .fill(bg.to_egui())
        .stroke(Stroke::new(1.0_f32, border.to_egui()))
        .corner_radius(10.0)
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                let (dot_rect, _) = ui.allocate_exact_size(Vec2::splat(7.0), Sense::hover());
                ui.painter()
                    .circle_filled(dot_rect.center(), 3.2, fg.to_egui());
                ui.label(RichText::new(text).monospace().small().color(fg.to_egui()));
            });
        });
}

fn build_asm_layout_job(insn: &DecodedInsn, theme: &Theme, pad_width: usize) -> LayoutJob {
    let mut job = LayoutJob::default();
    let font = FontId::new(13.5, FontFamily::Monospace);

    let mut written = 0usize;
    for tok in &insn.tokens {
        let col = theme.token_color(tok.kind).to_egui();
        job.append(
            &tok.text,
            0.0,
            TextFormat {
                font_id: font.clone(),
                color: col,
                ..Default::default()
            },
        );
        written += tok.text.chars().count();
    }

    if written < pad_width {
        let spaces = " ".repeat(pad_width - written);
        job.append(
            &spaces,
            0.0,
            TextFormat {
                font_id: font,
                color: theme.text_primary.to_egui(),
                ..Default::default()
            },
        );
    }

    job
}

fn format_hex_padded(bytes: &[u8], width: usize) -> String {
    let s = format_hex_compact(bytes);
    if s.len() >= width {
        s.chars().take(width).collect()
    } else {
        format!("{s:<width$}")
    }
}

fn format_hex_compact(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(8)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('~');
        out
    }
}

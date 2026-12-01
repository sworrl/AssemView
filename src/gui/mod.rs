use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{
    self, text::LayoutJob, Align, Color32, FontFamily, FontId, Frame, Key, Margin, RichText,
    Stroke, TextFormat,
};

use crate::disasm::{format_arc_gutter, reg_diff_changed};
use crate::engine::EngineHandle;
use crate::model::{
    CaptureMode, CpuSnapshot, DecodedInsn, EngineCommand, ThemeId, TraceEntry, ViewTab,
};
use crate::theme::Theme;
use crate::win::relaunch_as_admin;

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

pub fn run_gui(engine: EngineHandle, initial_theme: ThemeId) -> Result<(), String> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("AssemView - Live CPU Assembly Viewer")
        .with_inner_size([1520.0, 900.0])
        .with_min_inner_size([1100.0, 640.0]);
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
            let app = AssemGuiApp::new(cc, engine, initial_theme);
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| format!("Failed to start GUI window: {e}"))
}

struct AssemGuiApp {
    engine: EngineHandle,
    theme_id: ThemeId,
    view_tab: ViewTab,
    show_hex: bool,
    show_english: bool,
    show_xmm: bool,
    selected_addr: Option<u64>,
    show_process_sidebar: bool,
    only_ready_procs: bool,
    show_launch_modal: bool,
    proc_filter: String,
    launch_path: String,
    launch_args: String,
    launch_step: bool,
    ui_notice: Option<String>,
}

impl AssemGuiApp {
    fn new(cc: &eframe::CreationContext<'_>, engine: EngineHandle, theme_id: ThemeId) -> Self {
        apply_egui_theme(&cc.egui_ctx, &Theme::for_id(theme_id));
        Self {
            engine,
            theme_id,
            view_tab: ViewTab::Disassembly,
            show_hex: true,
            show_english: true,
            show_xmm: false,
            selected_addr: None,
            show_process_sidebar: true,
            only_ready_procs: false,
            show_launch_modal: false,
            proc_filter: String::new(),
            launch_path: String::from("C:\\Windows\\System32\\notepad.exe"),
            launch_args: String::new(),
            launch_step: true,
            ui_notice: None,
        }
    }

    fn handle_shortcuts(&mut self, ctx: &egui::Context) {
        if ctx.wants_keyboard_input() {
            return;
        }
        ctx.input(|i| {
            if i.key_pressed(Key::Space) {
                self.engine.send(EngineCommand::TogglePause);
            }
            if i.key_pressed(Key::N) {
                self.engine.send(EngineCommand::StepOnce);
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
                self.engine
                    .send(EngineCommand::LaunchDemo { single_step: true });
            }
            if i.key_pressed(Key::E) {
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
            }
        });
    }
}

fn apply_egui_theme(ctx: &egui::Context, theme: &Theme) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = theme.panel_bg.to_egui();
    visuals.panel_fill = theme.background.to_egui();
    visuals.extreme_bg_color = theme.background.to_egui();
    visuals.faint_bg_color = theme.header_bg.to_egui();
    visuals.widgets.noninteractive.bg_fill = theme.panel_bg.to_egui();
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, theme.border.to_egui());
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, theme.text_primary.to_egui());
    visuals.widgets.inactive.bg_fill = theme.header_bg.to_egui();
    visuals.widgets.hovered.bg_fill = theme.selection_bg.to_egui();
    visuals.selection.bg_fill = theme.selection_bg.to_egui();
    ctx.set_visuals(visuals);
}

impl eframe::App for AssemGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_shortcuts(ctx);

        let (snapshot, stream, processes, syntax, rate_hz, is_admin, logical_cores) = {
            let st = self.engine.state.lock().unwrap();
            (
                st.snapshot.clone(),
                st.stream.iter().cloned().collect::<Vec<TraceEntry>>(),
                st.processes.clone(),
                st.syntax,
                st.rate_hz,
                st.is_admin,
                st.logical_cores,
            )
        };

        let theme = Theme::for_id(self.theme_id);

        if !snapshot.paused {
            ctx.request_repaint_after(Duration::from_millis(33));
        }

        // Top toolbar
        egui::TopBottomPanel::top("top_bar")
            .frame(
                Frame::new()
                    .fill(theme.header_bg.to_egui())
                    .inner_margin(Margin::symmetric(10, 7))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    let (badge_text, badge_color) = if snapshot.paused {
                        ("PAUSED", theme.badge_paused)
                    } else {
                        match &snapshot.mode {
                            CaptureMode::LiveSample { .. } => ("LIVE SAMPLE", theme.badge_live),
                            CaptureMode::SingleStep { .. } => ("SINGLE-STEP", theme.badge_step),
                            CaptureMode::SystemEtw => ("ALL-CORES ETW", theme.badge_etw),
                        }
                    };

                    Frame::new()
                        .fill(badge_color.to_egui())
                        .corner_radius(4.0)
                        .inner_margin(Margin::symmetric(8, 3))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(badge_text)
                                    .strong()
                                    .monospace()
                                    .color(Color32::from_rgb(16, 18, 24)),
                            );
                        });

                    ui.add_space(6.0);
                    let core_txt = snapshot
                        .core
                        .map(|c| format!(" | Core #{c:02}"))
                        .unwrap_or_default();
                    ui.label(
                        RichText::new(format!(
                            "{}  (PID {} | TID {}{})",
                            snapshot.process_name, snapshot.pid, snapshot.tid, core_txt
                        ))
                        .strong()
                        .monospace()
                        .color(theme.text_primary.to_egui()),
                    );

                    if let Some(sym) = &snapshot.current_symbol {
                        ui.label(
                            RichText::new(format!("@ {sym}"))
                                .monospace()
                                .color(theme.symbol.to_egui()),
                        );
                    }

                    ui.separator();

                    let pause_lbl = if snapshot.paused {
                        "Resume (Space)"
                    } else {
                        "Pause (Space)"
                    };
                    if ui.button(pause_lbl).clicked() {
                        self.engine.send(EngineCommand::TogglePause);
                    }

                    let step_btn = egui::Button::new(RichText::new("Step (N)").color(
                        if snapshot.mode.is_single_step() {
                            theme.changed_highlight.to_egui()
                        } else {
                            theme.text_primary.to_egui()
                        },
                    ));
                    if ui.add(step_btn).clicked() {
                        self.engine.send(EngineCommand::StepOnce);
                    }

                    let proc_btn = egui::Button::new(RichText::new("Processes (P)").color(
                        if self.show_process_sidebar {
                            theme.symbol.to_egui()
                        } else {
                            theme.text_primary.to_egui()
                        },
                    ));
                    if ui.add(proc_btn).clicked() {
                        self.show_process_sidebar = !self.show_process_sidebar;
                        if self.show_process_sidebar {
                            self.engine.send(EngineCommand::RefreshProcesses);
                        }
                    }

                    if ui.button("Launch .exe (L)").clicked() {
                        self.show_launch_modal = true;
                    }

                    if ui.button("Demo Step (D)").clicked() {
                        self.engine
                            .send(EngineCommand::LaunchDemo { single_step: true });
                    }

                    if ui.button("All-Cores ETW (E)").clicked() {
                        self.engine.send(EngineCommand::StartSystemEtw);
                    }

                    if !is_admin {
                        if ui
                            .button(
                                RichText::new("Relaunch Admin")
                                    .color(theme.changed_highlight.to_egui()),
                            )
                            .clicked()
                        {
                            match relaunch_as_admin(&["--system"]) {
                                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                                Err(e) => self.ui_notice = Some(e),
                            }
                        }
                    }

                    ui.separator();

                    if ui.button(format!("Syntax: {}", syntax.label())).clicked() {
                        self.engine.send(EngineCommand::SetSyntax(syntax.cycle()));
                    }

                    let mut new_rate = rate_hz;
                    ui.label(RichText::new("Hz:").color(theme.text_muted.to_egui()));
                    if ui
                        .add(
                            egui::DragValue::new(&mut new_rate)
                                .range(0.5..=60.0)
                                .speed(0.5)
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

                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "{:.1} samp/s | {} total",
                                snapshot.samples_per_sec, snapshot.total_samples
                            ))
                            .monospace()
                            .color(theme.text_muted.to_egui()),
                        );
                    });
                });

                if let Some(err) = snapshot.error_message.as_ref().or(self.ui_notice.as_ref()) {
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("Notice: {err}"))
                            .monospace()
                            .color(theme.badge_paused.to_egui()),
                    );
                } else if let Some(msg) = &snapshot.status_message {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(msg)
                            .monospace()
                            .small()
                            .color(theme.text_muted.to_egui()),
                    );
                }
            });

        // Left side pane: Live Process List
        if self.show_process_sidebar {
            egui::SidePanel::left("process_sidebar_panel")
                .default_width(275.0)
                .min_width(210.0)
                .max_width(420.0)
                .frame(
                    Frame::new()
                        .fill(theme.panel_bg.to_egui())
                        .inner_margin(Margin::same(8))
                        .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
                )
                .show(ctx, |ui| {
                    self.render_process_sidebar(ui, &snapshot, &processes, is_admin, &theme);
                });
        }

        // Right side pane: Registers + Live Stack
        egui::SidePanel::right("registers_stack_panel")
            .default_width(450.0)
            .min_width(340.0)
            .frame(
                Frame::new()
                    .fill(theme.panel_bg.to_egui())
                    .inner_margin(Margin::same(10))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                self.render_registers_panel(ui, &snapshot, &theme);
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(6.0);
                self.render_stack_panel(ui, &snapshot, &theme);
            });

        // Bottom inspector strip
        let inspected = self.find_inspected_insn(&snapshot, &stream);
        egui::TopBottomPanel::bottom("inspector_panel")
            .frame(
                Frame::new()
                    .fill(theme.header_bg.to_egui())
                    .inner_margin(Margin::symmetric(10, 6))
                    .stroke(Stroke::new(1.0_f32, theme.border.to_egui())),
            )
            .show(ctx, |ui| {
                self.render_inspector(ui, inspected.as_ref(), &theme);
            });

        // Central code panel
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(theme.background.to_egui())
                    .inner_margin(Margin::same(10)),
            )
            .show(ctx, |ui| {
                if !snapshot.core_hits.is_empty() {
                    self.render_core_bars(ui, &snapshot.core_hits, logical_cores, &theme);
                    ui.add_space(6.0);
                }

                ui.horizontal(|ui| {
                    if ui
                        .selectable_label(
                            self.view_tab == ViewTab::Disassembly,
                            RichText::new("Live Disassembly (Around RIP)").strong(),
                        )
                        .clicked()
                    {
                        self.view_tab = ViewTab::Disassembly;
                    }
                    if ui
                        .selectable_label(
                            self.view_tab == ViewTab::Stream,
                            RichText::new(format!("Execution Stream ({} entries)", stream.len()))
                                .strong(),
                        )
                        .clicked()
                    {
                        self.view_tab = ViewTab::Stream;
                    }
                    if self.view_tab == ViewTab::Stream && ui.small_button("Clear").clicked() {
                        self.engine.send(EngineCommand::ClearStream);
                    }
                });

                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                match self.view_tab {
                    ViewTab::Disassembly => self.render_disasm_view(ui, &snapshot, &theme),
                    ViewTab::Stream => self.render_stream_view(ui, &stream, &theme),
                }
            });

        if self.show_launch_modal {
            self.render_launch_modal(ctx, &theme);
        }
    }
}

impl AssemGuiApp {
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
            .corner_radius(4.0)
            .inner_margin(Margin::symmetric(8, 5))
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
                        "Waiting for live instructions... Pick a process (P), Demo (D), or All-Cores ETW (E).",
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
                                                .color(Color32::from_rgb(16, 18, 24)),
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

                    if resp.response.interact(egui::Sense::click()).clicked() {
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
                                                .color(Color32::from_rgb(16, 18, 24)),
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
                    if resp.response.interact(egui::Sense::click()).clicked() {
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
        egui::Grid::new("reg_grid")
            .num_columns(2)
            .spacing([14.0, 3.0])
            .show(ui, |ui| {
                for row in 0..9 {
                    for col in 0..2 {
                        let idx = row + col * 9;
                        if let Some(&(name, val)) = pairs.get(idx) {
                            let changed = reg_diff_changed(snapshot.prev_regs.as_ref(), regs, name);
                            let name_col = if changed {
                                theme.changed_highlight.to_egui()
                            } else {
                                theme.register.to_egui()
                            };
                            let val_col = if changed {
                                theme.changed_highlight.to_egui()
                            } else {
                                theme.text_primary.to_egui()
                            };
                            let star = if changed { "*" } else { " " };
                            ui.label(
                                RichText::new(format!("{name}{star} {:016X}", val))
                                    .monospace()
                                    .color(if changed { val_col } else { name_col }),
                            );
                        }
                    }
                    ui.end_row();
                }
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
                        theme.background.to_egui()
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
                .max_height(140.0)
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
                            ui.label(RichText::new(ann).monospace().color(theme.symbol.to_egui()));
                        }
                    });
                }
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
        is_admin: bool,
        theme: &Theme,
    ) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Processes ({})", processes.len()))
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
        ui.horizontal(|ui| {
            ui.checkbox(&mut self.only_ready_procs, "Ready only");
            if !is_admin {
                ui.label(
                    RichText::new("(Admin unlocks more)")
                        .small()
                        .color(theme.text_muted.to_egui()),
                );
            }
        });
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
                        theme.rip_row_bg.to_egui()
                    } else {
                        Color32::TRANSPARENT
                    };

                    Frame::new()
                        .fill(row_bg)
                        .corner_radius(3.0)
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
                                                truncate_str(&p.name, 16)
                                            ))
                                            .monospace()
                                            .color(name_col),
                                        )
                                        .sense(egui::Sense::click()),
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
                                    self.engine
                                        .send(EngineCommand::AttachSample(p.pid, p.name.clone()));
                                }

                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if can_attach {
                                        if ui.small_button("Step").clicked() {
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
                        self.engine.send(EngineCommand::LaunchProgram {
                            path: self.launch_path.clone(),
                            args,
                            single_step: self.launch_step,
                        });
                        self.show_launch_modal = false;
                    }
                    if ui.button("Launch Built-in Demo (Step)").clicked() {
                        self.engine
                            .send(EngineCommand::LaunchDemo { single_step: true });
                        self.show_launch_modal = false;
                    }
                    if ui.button("Launch Built-in Demo (Live)").clicked() {
                        self.engine
                            .send(EngineCommand::LaunchDemo { single_step: false });
                        self.show_launch_modal = false;
                    }
                });
            });
        self.show_launch_modal = open;
    }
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

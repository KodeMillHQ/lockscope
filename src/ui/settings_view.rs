//! The Settings window: Appearance (theme, text size), About, Open Source License.
//! Drawn over the app as a modal; Esc or the Close button leaves it.

use super::*;
use crate::licenses::{self, Licenses};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum SettingsPage {
    Appearance,
    About,
    Licenses,
}

impl SettingsPage {
    const ALL: [SettingsPage; 3] = [SettingsPage::Appearance, SettingsPage::About, SettingsPage::Licenses];

    fn label(self) -> &'static str {
        match self {
            Self::Appearance => "Appearance",
            Self::About => "About",
            Self::Licenses => "Open Source License",
        }
    }
}

const DIALOG_W: f32 = 980.0;
const DIALOG_H: f32 = 540.0;
const NAV_W: f32 = 190.0;

/// The smallest window, in logical pixels. Bigger text wants more room, but never more than a
/// laptop screen can give, so the minimum grows with the size up to a cap.
pub(super) fn min_window_for(zoom: u32) -> Vec2 {
    let z = zoom as f32 / 100.0;
    Vec2::new((960.0 * z).min(1280.0), (600.0 * z).min(800.0))
}

impl ProcessApp {
    pub(super) fn open_settings(&mut self) {
        self.settings_open = true;
    }

    /// Apply new settings now, and remember them (only in the real app, never in tests).
    pub(super) fn apply_settings(&mut self, ctx: &Context, new: Settings) {
        let old = self.settings;
        self.settings = new;
        if old.theme != new.theme {
            set_theme(new.theme);
            apply_theme(ctx);
        }
        if old.zoom != new.zoom {
            ctx.set_zoom_factor(new.zoom as f32 / 100.0);
            ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(min_window_for(new.zoom)));
        }
        if self.persist && old != new {
            new.save();
        }
    }

    /// Ctrl+, opens the window; Ctrl+plus, Ctrl+minus and Ctrl+0 change the text size.
    pub(super) fn settings_keys(&mut self, ctx: &Context) {
        let command = |key: Key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, key));
        let command_shift = |key: Key| ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, key));
        if command(Key::Comma) {
            self.open_settings();
        }
        let bigger = command(Key::Plus) | command(Key::Equals) | command_shift(Key::Plus) | command_shift(Key::Equals);
        let smaller = command(Key::Minus);
        let reset = command(Key::Num0);
        let next = if reset {
            Settings { zoom: 100, ..self.settings }
        } else if bigger {
            self.settings.bigger()
        } else if smaller {
            self.settings.smaller()
        } else {
            return;
        };
        self.apply_settings(ctx, next);
    }

    fn licenses(&mut self) -> &Licenses {
        self.licenses.get_or_insert_with(licenses::load)
    }
}

pub(super) fn show(ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    let screen = ctx.content_rect();
    let w = DIALOG_W.min(screen.width() - 40.0).max(300.0);
    let h = DIALOG_H.min(screen.height() - 40.0).max(240.0);
    let modal = egui::Modal::new(Id::unique("settings-modal"))
        .backdrop_color(Color32::from_black_alpha(if THEME.with(|t| t.get()) == Theme::Light { 90 } else { 150 }))
        .frame(Frame::new().fill(colors.panel).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(14)).inner_margin(Margin::ZERO))
        .show(ctx, |ui| {
            ui.set_width(w);
            ui.set_height(h);
            ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
            let mut close = false;
            ui.allocate_ui_with_layout(Vec2::new(w, 48.0), Layout::left_to_right(Align::Center), |ui| {
                ui.add_space(18.0);
                ui.label(RichText::new("Settings").size(17.0).strong().color(colors.text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_space(12.0);
                    if ui.button("Close").on_hover_text("Esc").clicked() {
                        close = true;
                    }
                });
            });
            ui.separator();
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.allocate_ui_with_layout(Vec2::new(NAV_W, h - 60.0), Layout::top_down(Align::Min), |ui| {
                    ui.add_space(8.0);
                    for page in SettingsPage::ALL {
                        let on = app.settings_page == page;
                        let text = RichText::new(page.label()).color(if on { Color32::WHITE } else { colors.muted });
                        let button = egui::Button::new(if on { text.strong() } else { text })
                            .fill(if on { colors.sel } else { Color32::TRANSPARENT })
                            .min_size(Vec2::new(NAV_W - 20.0, 30.0));
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            if ui.add(button).clicked() {
                                app.settings_page = page;
                            }
                        });
                    }
                });
                ui.separator();
                let page_w = (w - NAV_W - 24.0).max(120.0);
                ui.allocate_ui_with_layout(Vec2::new(page_w, h - 60.0), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(page_w);
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 6.0);
                    Frame::new().inner_margin(Margin::symmetric(18, 8)).show(ui, |ui| {
                        ui.set_width((page_w - 36.0).max(80.0));
                        match app.settings_page {
                            SettingsPage::Appearance => appearance(ui, ctx, app, colors),
                            SettingsPage::About => about(ui, ctx, app, colors),
                            SettingsPage::Licenses => licenses_page(ui, app, colors, (h - 150.0).max(150.0)),
                        }
                    });
                });
            });
            close
        });
    if modal.inner || modal.should_close() {
        app.settings_open = false;
    }
}

/// The toolbar's Settings button. The cog is painted: the bundled fonts have no gear glyph.
pub(super) fn gear_button(ui: &mut Ui, colors: &Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::click());
    let fill = if response.hovered() { colors.btn_hover } else { colors.btn };
    ui.painter().rect_filled(rect, CornerRadius::same(8), fill);
    let c = rect.center();
    let ink = colors.text;
    for i in 0..8 {
        let a = i as f32 * std::f32::consts::TAU / 8.0;
        let dir = Vec2::new(a.cos(), a.sin());
        ui.painter().line_segment([c + dir * 6.0, c + dir * 8.6], Stroke::new(2.4, ink));
    }
    ui.painter().circle_stroke(c, 5.6, Stroke::new(2.0, ink));
    ui.painter().circle_stroke(c, 2.0, Stroke::new(1.6, ink));
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn heading(ui: &mut Ui, colors: &Palette, title: &str, sub: &str) {
    ui.label(RichText::new(title).size(17.0).strong().color(colors.text));
    ui.label(RichText::new(sub).size(13.0).color(colors.muted));
    ui.add_space(8.0);
}

fn section(ui: &mut Ui, colors: &Palette, text: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(text.to_uppercase()).size(11.5).color(colors.muted));
    ui.add_space(2.0);
}

fn appearance(ui: &mut Ui, ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    heading(ui, colors, "Appearance", "Changes apply immediately and are remembered.");
    section(ui, colors, "Theme");
    let mut next = app.settings;
    ui.horizontal_wrapped(|ui| {
        for theme in [Theme::Dark, Theme::Light] {
            if theme_card(ui, theme, app.settings.theme == theme, colors).clicked() {
                next.theme = theme;
            }
        }
    });
    ui.add_space(14.0);
    section(ui, colors, "Text size · scales the whole window, like browser zoom");
    ui.horizontal_wrapped(|ui| {
        for step in ZOOM_STEPS {
            let on = app.settings.zoom == step;
            let text = RichText::new(format!("{step}%")).color(if on { Color32::WHITE } else { colors.muted });
            let button = egui::Button::new(if on { text.strong() } else { text })
                .fill(if on { colors.sel } else { Color32::TRANSPARENT })
                .stroke(Stroke::new(1.0, if on { colors.accent } else { colors.line }));
            if ui.add(button).clicked() {
                next.zoom = step;
            }
        }
    });
    ui.add_space(8.0);
    Frame::new().fill(colors.well).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("Sample").strong());
            ui.label(RichText::new("firefox").monospace());
            ui.label("12.4%");
            ui.label("1.9 GB");
        });
        ui.label(RichText::new(format!("This is how the list text reads at {}%. Ctrl + plus, Ctrl + minus and Ctrl + 0 do the same from anywhere.", app.settings.zoom)).color(colors.muted));
    });
    ui.add_space(10.0);
    if ui.link("Reset to defaults (Dark, 100%)").clicked() {
        next = Settings::default();
    }
    if next != app.settings {
        app.apply_settings(ctx, next);
    }
}

/// A small picture of the theme above its name. Painted from that theme's own colours.
fn theme_card(ui: &mut Ui, theme: Theme, on: bool, colors: &Palette) -> egui::Response {
    let preview = palette_for(theme);
    let (rect, response) = ui.allocate_exact_size(Vec2::new(200.0, 118.0), Sense::click());
    let painter = ui.painter();
    painter.rect_stroke(rect, CornerRadius::same(12), Stroke::new(2.0, if on { colors.accent } else { colors.line }), StrokeKind::Inside);
    let pic = Rect::from_min_size(rect.min + Vec2::splat(8.0), Vec2::new(rect.width() - 16.0, 84.0));
    painter.rect_filled(pic, CornerRadius::same(7), preview.bg);
    painter.rect_stroke(pic, CornerRadius::same(7), Stroke::new(1.0, preview.line), StrokeKind::Inside);
    painter.rect_filled(Rect::from_min_size(pic.min + Vec2::new(1.0, 1.0), Vec2::new(pic.width() - 2.0, 16.0)), CornerRadius { nw: 6, ne: 6, sw: 0, se: 0 }, preview.panel);
    for (i, (frac, fill)) in [(0.7, preview.sel), (0.9, preview.line), (0.55, preview.line)].into_iter().enumerate() {
        let bar = Rect::from_min_size(pic.min + Vec2::new(10.0, 28.0 + i as f32 * 12.0), Vec2::new((pic.width() - 20.0) * frac, 6.0));
        painter.rect_filled(bar, CornerRadius::same(3), fill);
    }
    let label = if theme == Theme::Dark { "Dark" } else { "Light" };
    painter.text(Pos2::new(rect.left() + 12.0, rect.bottom() - 14.0), Align2::LEFT_CENTER, label, FontId::proportional(14.0), colors.text);
    if on {
        painter.circle_filled(Pos2::new(rect.right() - 16.0, rect.bottom() - 14.0), 4.5, colors.accent);
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// What to paste into a bug report. No file names, no user names.
fn details(app: &ProcessApp) -> String {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_else(|_| "unknown".into());
    let session = std::env::var("XDG_SESSION_TYPE").unwrap_or_else(|_| "unknown".into());
    format!(
        "Lockscope {}\nKernel {}\nSession {}\nTheme {}, text size {}%\n",
        env!("CARGO_PKG_VERSION"),
        kernel,
        session,
        if app.settings.theme == Theme::Dark { "dark" } else { "light" },
        app.settings.zoom
    )
}

fn about(ui: &mut Ui, ctx: &Context, app: &mut ProcessApp, colors: &Palette) {
    ui.horizontal_top(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(76.0), Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, CornerRadius::same(18), Color32::from_rgb(20, 90, 85));
        for (i, frac) in [0.7, 0.45, 0.6].into_iter().enumerate() {
            let bar = Rect::from_min_size(rect.min + Vec2::new(14.0, 22.0 + i as f32 * 14.0), Vec2::new((rect.width() - 28.0) * frac, 7.0));
            painter.rect_filled(bar, CornerRadius::same(3), Color32::from_rgb(191, 243, 238));
        }
        ui.vertical(|ui| {
            ui.label(RichText::new("Lockscope").size(22.0).strong().color(colors.text));
            ui.label(RichText::new(format!("Version {} · by KodeMill", env!("CARGO_PKG_VERSION"))).color(colors.muted));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Open Source License").clicked() {
                    app.settings_page = SettingsPage::Licenses;
                }
                if ui.button("Keyboard shortcuts").on_hover_text("?").clicked() {
                    app.settings_open = false;
                    app.help_open = true;
                }
                if ui.button("kodemill.com").on_hover_text(format!("Opens {} in your browser", WEBSITE)).clicked() {
                    app.open_website();
                }
            });
        });
    });
    ui.add_space(10.0);
    let settings_path = Settings::path()
        .map(|p| {
            let shown = p.display().to_string();
            match std::env::var("HOME") {
                Ok(home) if !home.is_empty() && shown.starts_with(&home) => format!("~{}", &shown[home.len()..]),
                _ => shown,
            }
        })
        .unwrap_or_else(|| "not available".into());
    let facts: [(&str, String); 6] = [
        ("What it does", "Shows the processes, files, ports, users and graphs of this computer, and tells you who is holding a file or drive.".into()),
        ("What it reads", "Local /proc only (including /proc/net for the Network tab), plus /etc/group, /run/utmp and /var/log/lastlog for the Users view, and the user names the process list has always used. Checking a mistyped path also lists that path's folder to suggest the near match. It writes nothing except its own settings, column choices and window size.".into()),
        ("What it can change", "One thing: ending a process with SIGTERM, after you confirm. The kodemill.com link only asks your browser to open the website.".into()),
        ("Licence", "MIT".into()),
        ("Settings file", settings_path),
        ("Built with", "Rust, egui / eframe 0.38 (OpenGL)".into()),
    ];
    egui::Grid::new("about-facts").num_columns(2).spacing([14.0, 8.0]).show(ui, |ui| {
        for (label, value) in facts {
            ui.label(RichText::new(label).color(colors.muted));
            ui.add(egui::Label::new(RichText::new(value).color(colors.text)).wrap());
            ui.end_row();
        }
    });
    ui.add_space(12.0);
    Frame::new().fill(colors.well).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(RichText::new("Version, kernel and display server, for bug reports.").size(12.5).color(colors.muted));
            if ui.button("Copy details").clicked() {
                ctx.copy_text(details(app));
                app.copied_at = Some(Instant::now());
            }
            if app.copied_at.is_some_and(|at| at.elapsed() < Duration::from_secs(3)) {
                ui.label(RichText::new("Copied").color(colors.ok));
            }
        });
    });
}

fn declared(license: &str) -> &'static str {
    if license.contains(" AND ") {
        "Several licences apply, each to part of the package. Where one part offers a choice (OR), you may use it under either."
    } else if license.contains(" OR ") || license.contains('/') {
        "Offered under a choice of licences; you may use it under any one of them."
    } else {
        ""
    }
}

fn licenses_page(ui: &mut Ui, app: &mut ProcessApp, colors: &Palette, body_h: f32) {
    let (count, kinds) = {
        let l = app.licenses();
        (l.packages.len(), l.kinds())
    };
    heading(
        ui,
        colors,
        "Open Source License",
        &format!("{count} packages are used to build Lockscope or are part of it, under {kinds} kinds of licence. Each package's own licence text and notices are reproduced below."),
    );
    // The list takes up to 300 points, less on a small window; below that the text still gets room.
    let list_w = (ui.available_width() * 0.4).clamp(140.0, 300.0);
    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(Vec2::new(list_w, body_h), Layout::top_down(Align::Min), |ui| {
            ui.set_width(list_w);
            ui.add(TextEdit::singleline(&mut app.lic_query).hint_text("Search package or licence").desired_width(list_w));
            let query = app.lic_query.clone();
            let mut pick = None;
            let selected = app.lic_sel;
            let licenses = app.licenses.get_or_insert_with(licenses::load);
            let app_row = licenses.app.clone();
            if let Some(a) = &app_row {
                if lic_row(ui, &format!("{} {}", a.name, a.version), &a.license, selected.is_none(), colors).clicked() {
                    pick = Some(None);
                }
                ui.separator();
            }
            let matches = licenses.matching(&query);
            if matches.is_empty() {
                ui.label(RichText::new("No package matches that search.").color(colors.muted));
            }
            ui.spacing_mut().item_spacing.y = 2.0;
            ScrollArea::vertical().id_salt("lic-list").auto_shrink([false, false]).max_height(body_h - 80.0).show_rows(ui, 26.0, matches.len(), |ui, range| {
                for (index, p) in &matches[range] {
                    if lic_row(ui, &format!("{} {}", p.name, p.version), &p.license, selected == Some(*index), colors).clicked() {
                        pick = Some(Some(*index));
                    }
                }
            });
            if let Some(p) = pick {
                app.lic_sel = p;
            }
        });
        ui.add_space(10.0);
        let text_w = ui.available_width().max(60.0);
        ui.allocate_ui_with_layout(Vec2::new(text_w, body_h), Layout::top_down(Align::Min), |ui| {
        Frame::new().fill(colors.well).stroke(Stroke::new(1.0, colors.line)).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(12, 10)).show(ui, |ui| {
            ui.set_width((text_w - 26.0).max(34.0));
            ui.set_height((body_h - 22.0).max(60.0));
            let sel = app.lic_sel;
            let l = app.licenses();
            let package = match sel {
                None => l.app.clone(),
                Some(i) => l.packages.get(i).cloned(),
            };
            let Some(package) = package else { return };
            ui.label(RichText::new(format!("{} {}", package.name, package.version)).strong().size(15.0).color(colors.text));
            ui.label(RichText::new(format!("Declared licence: {}", package.license)).size(12.5).color(colors.muted));
            let note = declared(&package.license);
            if !note.is_empty() {
                ui.label(RichText::new(note).size(12.5).color(colors.muted));
            }
            ui.add_space(4.0);
            let room = ui.available_height().max(40.0);
            // Licence files are already wrapped by their authors: keep their lines and scroll sideways.
            ScrollArea::both().id_salt("lic-text").auto_shrink([false, false]).min_scrolled_height(40.0).max_height(room).show(ui, |ui| {
                for (t, files) in &package.texts {
                    let text = &l.texts[*t];
                    ui.label(RichText::new(format!("File: {files}")).size(12.0).color(colors.accent));
                    ui.add(egui::Label::new(RichText::new(&text.body).monospace().size(11.5).color(colors.text)).extend().selectable(true));
                    ui.add_space(12.0);
                }
            });
        });
        });
    });
}

fn lic_row(ui: &mut Ui, name: &str, license: &str, on: bool, colors: &Palette) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
    if on {
        ui.painter().rect_filled(rect, CornerRadius::same(6), colors.sel);
    } else if response.hovered() {
        ui.painter().rect_filled(rect, CornerRadius::same(6), colors.btn);
    }
    let name_color = if on { Color32::WHITE } else { colors.text };
    let lic_color = if on { Color32::from_rgb(212, 241, 238) } else { colors.muted };
    let clip = ui.painter().with_clip_rect(rect.shrink2(Vec2::new(4.0, 0.0)));
    let lic_galley = clip.layout_no_wrap(license.to_string(), FontId::proportional(11.5), lic_color);
    let lic_w = lic_galley.size().x.min(rect.width() * 0.45);
    clip.text(rect.left_center() + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, name, FontId::proportional(13.0), name_color);
    let lic_clip = ui.painter().with_clip_rect(Rect::from_min_max(Pos2::new(rect.right() - lic_w - 6.0, rect.top()), rect.max));
    lic_clip.galley(Pos2::new(rect.right() - lic_w - 6.0, rect.center().y - lic_galley.size().y / 2.0), lic_galley, lic_color);
    response
}

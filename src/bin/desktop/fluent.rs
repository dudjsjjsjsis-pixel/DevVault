//! Local styling for DevVault, using Windows Fluent typography and geometry.

use std::{env, fs, path::PathBuf, sync::Arc};

use eframe::egui::{
    self, Align2, Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId,
    Frame, Id, Margin, RichText, Stroke, StrokeKind, TextStyle, Theme, ThemePreference, Ui,
    epaint::Shadow, style::WidgetVisuals, vec2,
};

const SEMIBOLD: &str = "devvault-semi";
const ICONS: &str = "devvault-icons";

use super::i18n::{Language, Text as T};

#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub shell: Color32,
    pub canvas: Color32,
    pub surface: Color32,
    pub input: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_text: Color32,
    pub selected: Color32,
    pub control: Color32,
    pub hover: Color32,
    pub warning: Color32,
}

impl Palette {
    pub fn get(ctx: &Context) -> Self {
        Self::for_theme(ctx.theme())
    }

    fn for_theme(theme: Theme) -> Self {
        let rgb = Color32::from_rgb;
        let gray = Color32::from_gray;
        match theme {
            Theme::Dark => Self {
                dark: true,
                shell: gray(32),
                canvas: gray(39),
                surface: gray(46),
                input: gray(36),
                border: gray(67),
                text: gray(248),
                muted: gray(187),
                accent: rgb(96, 205, 255),
                accent_hover: rgb(118, 213, 255),
                accent_text: gray(22),
                selected: gray(55),
                control: gray(53),
                hover: gray(63),
                warning: rgb(255, 189, 143),
            },
            Theme::Light => Self {
                dark: false,
                shell: gray(243),
                canvas: gray(249),
                surface: Color32::WHITE,
                input: Color32::WHITE,
                border: gray(219),
                text: gray(27),
                muted: gray(85),
                accent: rgb(0, 95, 184),
                accent_hover: rgb(0, 77, 155),
                accent_text: Color32::WHITE,
                selected: gray(232),
                control: Color32::WHITE,
                hover: gray(240),
                warning: rgb(128, 49, 21),
            },
        }
    }
}

pub fn app_icon() -> egui::IconData {
    // Paint the app's lock tile analytically so it stays sharp at taskbar sizes.
    const SIDE: usize = 64;
    let mut rgba = Vec::with_capacity(SIDE * SIDE * 4);
    for y in 0..SIDE {
        for x in 0..SIDE {
            let mut channels = [0_u32; 3];
            let mut coverage = 0;
            for oy in [0.17, 0.50, 0.83] {
                for ox in [0.17, 0.50, 0.83] {
                    let px = (x as f32 + ox) / SIDE as f32 - 0.5;
                    let py = (y as f32 + oy) / SIDE as f32 - 0.5;
                    if !rounded_tile(px, py, 0.44, 0.44, 0.18) {
                        continue;
                    }
                    let core = 31.0 + (0.5 - py) * 32.0;
                    let arch_y = py + 0.105;
                    let radius = px.hypot(arch_y);
                    let arch = (arch_y < 0.0 && (0.092..=0.14).contains(&radius))
                        || ((0.092..=0.14).contains(&px.abs()) && (0.0..=0.11).contains(&arch_y));
                    let body = rounded_tile(px, py - 0.103, 0.199, 0.145, 0.044);
                    let keyhole = px.hypot(py - 0.082) < 0.031
                        || (px.abs() < 0.012 && (0.080..=0.149).contains(&py));
                    let color = if (body && !keyhole) || arch {
                        [245.0; 3]
                    } else if !rounded_tile(px, py, 0.423, 0.423, 0.162) {
                        [105.0; 3]
                    } else {
                        [core; 3]
                    };
                    coverage += 1;
                    for (total, channel) in channels.iter_mut().zip(color) {
                        *total += channel as u32;
                    }
                }
            }
            rgba.extend(channels.map(|c| (c / coverage.max(1)) as u8));
            rgba.push((coverage * 255 / 9) as u8);
        }
    }
    egui::IconData {
        rgba,
        width: SIDE as u32,
        height: SIDE as u32,
    }
}

fn rounded_tile(x: f32, y: f32, half_width: f32, half_height: f32, radius: f32) -> bool {
    let a = (x.abs() - (half_width - radius)).max(0.0);
    let b = (y.abs() - (half_height - radius)).max(0.0);
    a * a + b * b <= radius * radius
}

fn custom_family(name: &str) -> FontFamily {
    FontFamily::Name(name.into())
}

fn set_font(fonts: &mut FontDefinitions, name: &str, bytes: Vec<u8>) {
    fonts
        .font_data
        .insert(name.to_owned(), Arc::new(FontData::from_owned(bytes)));
}

pub fn install(ctx: &Context) {
    let directory = env::var_os("WINDIR").map(|path| PathBuf::from(path).join("Fonts"));
    let read = |file: &str| fs::read(directory.as_ref()?.join(file)).ok();
    let mut fonts = FontDefinitions::default();
    if let Some(bytes) = read("SegUIVar.ttf").or_else(|| read("segoeui.ttf")) {
        set_font(&mut fonts, "devvault-segoe", bytes);
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "devvault-segoe".into());
    }
    let mut bold = fonts.families[&FontFamily::Proportional].clone();
    if let Some(bytes) = read("seguisb.ttf") {
        set_font(&mut fonts, SEMIBOLD, bytes);
        bold.insert(0, SEMIBOLD.into());
    }
    fonts.families.insert(custom_family(SEMIBOLD), bold);

    let icons = read("SegoeIcons.ttf");
    ctx.data_mut(|data| data.insert_temp(Id::new(ICONS), icons.is_some()));
    if let Some(bytes) = icons {
        set_font(&mut fonts, ICONS, bytes);
        fonts
            .families
            .insert(custom_family(ICONS), vec![ICONS.into()]);
    }
    ctx.set_fonts(fonts);

    for theme in [Theme::Light, Theme::Dark] {
        let p = Palette::for_theme(theme);
        let mut visuals = if theme == Theme::Dark {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.panel_fill = p.canvas;
        visuals.window_fill = p.surface;
        visuals.extreme_bg_color = p.input;
        visuals.faint_bg_color = p.hover;
        visuals.hyperlink_color = p.accent;
        visuals.warn_fg_color = p.warning;
        visuals.selection.bg_fill = p.selected;
        visuals.selection.stroke = Stroke::new(1.0_f32, p.accent);
        visuals.weak_text_color = Some(p.muted);
        let widget = |fill, border| WidgetVisuals {
            bg_fill: fill,
            weak_bg_fill: fill,
            bg_stroke: Stroke::new(1.0_f32, border),
            corner_radius: CornerRadius::same(4),
            fg_stroke: Stroke::new(1.0_f32, p.text),
            expansion: 0.0,
        };
        visuals.widgets.noninteractive = widget(p.surface, p.border);
        visuals.widgets.inactive = widget(p.control, p.border);
        visuals.widgets.hovered = widget(p.hover, p.border);
        visuals.widgets.active = widget(p.selected, p.accent);
        visuals.widgets.open = widget(p.surface, p.border);

        let mut style = egui::Style {
            visuals,
            ..egui::Style::default()
        };
        style.spacing.item_spacing = vec2(8.0, 8.0);
        style.spacing.interact_size = vec2(52.0, 34.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        for (name, size, family) in [
            (TextStyle::Small, 12.0, FontFamily::Proportional),
            (TextStyle::Body, 14.0, FontFamily::Proportional),
            (TextStyle::Button, 14.0, FontFamily::Proportional),
            (TextStyle::Heading, 32.0, custom_family(SEMIBOLD)),
            (TextStyle::Monospace, 13.0, FontFamily::Monospace),
        ] {
            style.text_styles.insert(name, FontId::new(size, family));
        }
        ctx.set_style_of(theme, style);
    }
    ctx.set_theme(ThemePreference::System);
}

#[derive(Clone, Copy)]
pub enum Glyph {
    Lock,
    Open,
    Add,
    Restore,
    Entries,
    Profiles,
    Copy,
}

fn glyph(glyph: Glyph) -> char {
    match glyph {
        Glyph::Lock => '\u{e72e}',
        Glyph::Open => '\u{e838}',
        Glyph::Add => '\u{e710}',
        Glyph::Restore => '\u{e81c}',
        Glyph::Entries => '\u{e8a5}',
        Glyph::Profiles => '\u{e8d7}',
        Glyph::Copy => '\u{e8c8}',
    }
}

fn has_icons(ctx: &Context) -> bool {
    ctx.data(|data| data.get_temp::<bool>(Id::new(ICONS)).unwrap_or(false))
}

fn icon(ui: &Ui, item: Glyph, size: f32, color: Color32) -> RichText {
    if has_icons(ui.ctx()) {
        RichText::new(glyph(item).to_string())
            .font(FontId::new(size, custom_family(ICONS)))
            .color(color)
    } else {
        RichText::new("•").size(size).color(color)
    }
}

pub fn brand(ui: &mut Ui, p: Palette, language: Language) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(40.0, 40.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 8, p.selected);
        ui.painter().rect_stroke(
            rect.shrink(1.0),
            7,
            Stroke::new(1.0_f32, p.border),
            StrokeKind::Inside,
        );
        let (mark, family) = if has_icons(ui.ctx()) {
            (glyph(Glyph::Lock), custom_family(ICONS))
        } else {
            ('D', FontFamily::Proportional)
        };
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            mark,
            FontId::new(18.0, family),
            p.text,
        );
        ui.vertical(|ui| {
            ui.label(heading("DevVault", 19.0));
            ui.label(
                RichText::new(language.text(T::LocalVault))
                    .small()
                    .color(p.muted),
            );
        });
    });
}

pub fn heading(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, custom_family(SEMIBOLD)))
}

pub fn nav(ui: &mut Ui, p: Palette, label: &str, item: Glyph, selected: bool) -> bool {
    let button = egui::Button::selectable(
        selected,
        (
            icon(ui, item, 16.0, p.text),
            RichText::new(label).color(p.text),
        ),
    )
    .min_size(vec2(ui.available_width(), 38.0))
    .corner_radius(4)
    .right_text("");
    let response = ui.add(button);
    // The Segoe icon is decorative, not part of the navigation name.
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
    });
    if selected {
        let indicator = egui::Rect::from_center_size(
            egui::pos2(response.rect.left() + 3.0, response.rect.center().y),
            vec2(3.0, 17.0),
        );
        ui.painter().rect_filled(indicator, 2, p.accent);
    }
    response.clicked()
}

pub fn card<R>(ui: &mut Ui, p: Palette, content: impl FnOnce(&mut Ui) -> R) -> R {
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(8)
        .inner_margin(Margin::same(19))
        .shadow(Shadow {
            offset: [0, 2],
            blur: 8,
            spread: 0,
            color: Color32::from_black_alpha(if p.dark { 32 } else { 12 }),
        })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            content(ui)
        })
        .inner
}

pub fn page(ui: &mut Ui, p: Palette, title: &str, subtitle: &str) {
    ui.label(heading(title, 32.0));
    ui.label(RichText::new(subtitle).color(p.muted));
    ui.add_space(13.0);
}

pub fn item(ui: &mut Ui, p: Palette, glyph: Glyph, label: &str) {
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(vec2(28.0, 28.0), egui::Sense::hover());
        ui.painter().rect_filled(rect, 5, p.selected);
        let (mark, family) = if has_icons(ui.ctx()) {
            (self::glyph(glyph), custom_family(ICONS))
        } else {
            ('·', FontFamily::Proportional)
        };
        ui.painter().text(
            rect.center(),
            Align2::CENTER_CENTER,
            mark,
            FontId::new(14.0, family),
            p.text,
        );
        ui.add(egui::Label::new(heading(label, 14.0)).truncate())
            .on_hover_text(label);
    });
}

pub fn input(edit: egui::TextEdit<'_>) -> egui::TextEdit<'_> {
    edit.margin(Margin::symmetric(9, 6))
        .min_size(vec2(0.0, 32.0))
        .desired_width(f32::INFINITY)
}

pub fn secret_eye(ui: &mut Ui, p: Palette, showing: bool, hint: &str) -> egui::Response {
    let response = ui.add(
        egui::Button::new("")
            .min_size(vec2(34.0, 28.0))
            .corner_radius(4),
    );
    response
        .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), hint));
    let c = response.rect.center();
    let color = if showing || response.hovered() || response.has_focus() {
        p.accent
    } else {
        p.text
    };
    let stroke = Stroke::new(1.5_f32, color);
    for bow in [-6.5, 6.5] {
        ui.painter()
            .add(egui::epaint::CubicBezierShape::from_points_stroke(
                [
                    c + vec2(-8.5, 0.0),
                    c + vec2(-3.6, bow),
                    c + vec2(3.6, bow),
                    c + vec2(8.5, 0.0),
                ],
                false,
                Color32::TRANSPARENT,
                stroke,
            ));
    }
    ui.painter().circle_stroke(c, 2.2, stroke);
    if showing {
        let diagonal = [c + vec2(-8.0, 6.5), c + vec2(8.0, -6.5)];
        let fill = if response.hovered() {
            p.hover
        } else {
            p.control
        };
        ui.painter()
            .line_segment(diagonal, Stroke::new(3.8_f32, fill));
        ui.painter().line_segment(diagonal, stroke);
    }
    response.on_hover_text(hint)
}

pub fn choose_language(ui: &mut Ui, active: Language) -> Option<Language> {
    ui.horizontal(|ui| {
        let mut choice = None;
        for language in Language::ALL {
            if ui
                .selectable_label(active == language, language.name())
                .clicked()
                && active != language
            {
                choice = Some(language);
            }
        }
        choice
    })
    .inner
}

pub fn choose_theme(ui: &mut Ui, mode: &mut ThemePreference, language: Language) {
    let before = *mode;
    let label = |mode| {
        language.text(match mode {
            ThemePreference::System => T::ThemeSystem,
            ThemePreference::Light => T::ThemeLight,
            ThemePreference::Dark => T::ThemeDark,
        })
    };
    egui::ComboBox::from_id_salt("app-theme")
        .selected_text(label(*mode))
        .width(ui.available_width().min(168.0))
        .show_ui(ui, |ui| {
            for value in [
                ThemePreference::System,
                ThemePreference::Light,
                ThemePreference::Dark,
            ] {
                ui.selectable_value(mode, value, label(value));
            }
        })
        .response
        .on_hover_text(language.text(T::Theme));
    if *mode != before {
        ui.ctx().set_theme(*mode);
        ui.ctx()
            .send_viewport_cmd(egui::ViewportCommand::SetTheme(match mode {
                ThemePreference::System => egui::SystemTheme::SystemDefault,
                ThemePreference::Light => egui::SystemTheme::Light,
                ThemePreference::Dark => egui::SystemTheme::Dark,
            }));
    }
}

pub fn primary(ui: &mut Ui, p: Palette, enabled: bool, label: &str) -> bool {
    ui.scope(|ui| {
        if !enabled {
            ui.visuals_mut().disabled_alpha = 1.0;
            ui.add_enabled(
                false,
                egui::Button::new(heading(label, 14.0).color(p.muted))
                    .fill(p.selected)
                    .stroke(Stroke::new(1.0_f32, p.border)),
            );
            return false;
        }
        let widgets = &mut ui.visuals_mut().widgets;
        for (visuals, color) in [
            (&mut widgets.inactive, p.accent),
            (&mut widgets.hovered, p.accent_hover),
            (&mut widgets.active, p.accent_hover),
        ] {
            visuals.bg_fill = color;
            visuals.weak_bg_fill = color;
            visuals.bg_stroke = Stroke::NONE;
            visuals.fg_stroke.color = p.accent_text;
        }
        widgets.active.bg_stroke = Stroke::new(2.0_f32, p.accent_text);
        ui.button(heading(label, 14.0)).clicked()
    })
    .inner
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(color: Color32) -> f32 {
        let linear = |value: u8| {
            let srgb = f32::from(value) / 255.0;
            if srgb <= 0.04045 {
                srgb / 12.92
            } else {
                ((srgb + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * linear(color.r()) + 0.7152 * linear(color.g()) + 0.0722 * linear(color.b())
    }

    #[test]
    fn readable_text_and_action_colors_in_both_palettes() {
        for theme in [Theme::Light, Theme::Dark] {
            let p = Palette::for_theme(theme);
            for (fg, bg) in [
                (p.text, p.surface),
                (p.text, p.selected),
                (p.muted, p.canvas),
                (p.muted, p.surface),
                (p.muted, p.selected),
                (p.accent_text, p.accent),
                (p.accent_text, p.accent_hover),
                (p.warning, p.surface),
            ] {
                let (a, b) = (luminance(fg), luminance(bg));
                let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(ratio >= 4.5, "{theme:?} contrast too low: {ratio:.2}");
            }
        }
    }

    #[test]
    fn surfaces_do_not_pick_up_action_accent_colors() {
        for theme in [Theme::Light, Theme::Dark] {
            let p = Palette::for_theme(theme);
            for color in [
                p.shell, p.canvas, p.surface, p.input, p.border, p.selected, p.control, p.hover,
            ] {
                assert_eq!(color.r(), color.g());
                assert_eq!(color.g(), color.b());
            }
            assert_ne!(p.accent.r(), p.accent.b());
        }
    }

    #[test]
    fn taskbar_icon_has_transparent_corners_and_a_visible_lock() {
        let icon = app_icon();
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        assert_eq!(icon.rgba[3], 0);
        let body = (40 * 64 + 38) * 4;
        assert!(icon.rgba[body] > 180 && icon.rgba[body + 3] == 255);
        let keyhole = (37 * 64 + 32) * 4;
        assert!(icon.rgba[keyhole] < 80);
    }
}

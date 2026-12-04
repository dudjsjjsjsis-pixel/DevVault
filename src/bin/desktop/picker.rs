use eframe::egui;

use super::{
    Action, fluent,
    i18n::{Language, Text as T},
};

#[derive(Clone, Copy)]
pub enum Target {
    Open,
    Create,
    ChangePassword,
    RestoreSource,
    RestoreDestination,
    BackupDestination,
}

pub fn field(
    ui: &mut egui::Ui,
    language: Language,
    label: T,
    value: &mut String,
    target: Target,
) -> Option<Action> {
    let field_name = language.text(label);
    let label = ui.label(field_name);
    if !cfg!(windows) {
        ui.add(fluent::input(egui::TextEdit::singleline(value)))
            .labelled_by(label.id);
        return None;
    }
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 34.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            const BUTTON_WIDTH: f32 = 88.0;
            let input_width = ui.available_width() - BUTTON_WIDTH - ui.spacing().item_spacing.x;
            ui.allocate_ui(egui::vec2(input_width.max(0.0), 32.0), |ui| {
                ui.add(fluent::input(egui::TextEdit::singleline(value)))
                    .labelled_by(label.id);
            });
            let caption = language.text(T::BrowseFile);
            let pick = ui.add(egui::Button::new(caption).min_size(egui::vec2(BUTTON_WIDTH, 32.0)));
            pick.widget_info(|| {
                egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,
                    ui.is_enabled(),
                    format!("{caption}: {field_name}"),
                )
            });
            pick.clicked().then_some(Action::Browse(target))
        },
    )
    .inner
}

#[cfg(windows)]
pub struct Pending {
    pub target: Target,
    pub result: std::sync::mpsc::Receiver<Option<std::path::PathBuf>>,
}

#[cfg(windows)]
impl Pending {
    pub fn start(
        target: Target,
        value: &str,
        language: Language,
        frame: &eframe::Frame,
        ctx: egui::Context,
    ) -> std::io::Result<Self> {
        use std::{path::Path, sync::mpsc, thread};

        let save = matches!(
            target,
            Target::Create | Target::RestoreDestination | Target::BackupDestination
        );
        let mut dialog = rfd::FileDialog::new()
            .set_parent(frame)
            .set_title(language.text(if save {
                T::SelectNewVaultFile
            } else {
                T::SelectVaultFile
            }))
            .add_filter("KDBX", &["kdbx"]);
        let path = Path::new(value.trim());
        if let Some(parent) = path.parent().filter(|path| path.is_absolute()) {
            dialog = dialog.set_directory(parent);
        }
        if save && let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            dialog = dialog.set_file_name(name);
        }

        let (sender, result) = mpsc::channel();
        // Do not block the event loop: an open vault can still lock on idle.
        thread::Builder::new()
            .name("devvault-file-picker".into())
            .spawn(move || {
                let selected = if save {
                    dialog.save_file()
                } else {
                    dialog.pick_file()
                };
                let _ = sender.send(selected);
                ctx.request_repaint();
            })?;
        Ok(Self { target, result })
    }
}

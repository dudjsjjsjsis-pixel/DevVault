use std::time::{Duration, Instant};

use devvault::{EntryId, EntrySummary, Vault, VaultError};
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use super::{
    Action, field,
    fluent::{self, Glyph, Palette},
    i18n::{Language, Text as T},
    password, take_secret,
};

pub struct Draft {
    pub id: Option<EntryId>,
    pub title: String,
    pub value: Zeroizing<String>,
    pub replace_value: bool,
    reveal_until: Option<Instant>,
}

const REVEAL_DURATION: Duration = Duration::from_secs(20);
const CONCEALED: &str = "••••••••••••";

impl Draft {
    pub fn new() -> Self {
        Self {
            id: None,
            title: String::new(),
            value: Zeroizing::default(),
            replace_value: true,
            reveal_until: None,
        }
    }

    pub fn for_entry(entry: EntrySummary) -> Self {
        Self {
            id: Some(entry.id),
            title: entry.title,
            value: Zeroizing::default(),
            replace_value: false,
            reveal_until: None,
        }
    }

    pub fn apply(&mut self, vault: &mut Vault) -> Result<(), VaultError> {
        self.reveal_until = None;
        let value = take_secret(&mut self.value);
        let title = self.title.trim();
        if let Some(id) = self.id {
            vault.edit_secret(id, title, self.replace_value.then_some(&value))
        } else {
            vault.add_secret(title, &value).map(|_| ())
        }
    }
}

pub fn draw(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    vault: &Vault,
    filter: &mut String,
    editor: &mut Option<Draft>,
) -> Option<Action> {
    if let Some(editor) = editor {
        return draw_editor(ui, p, language, vault, editor);
    }
    let t = |key| language.text(key);
    fluent::page(ui, p, t(T::Entries), t(T::EntriesHint));
    if fluent::primary(ui, p, true, t(T::NewEntry)) {
        return Some(Action::NewEntry);
    }
    fluent::card(ui, p, |ui| {
        let mut entries = vault.entries();
        entries.sort_unstable_by(|a, b| {
            a.title
                .cmp(&b.title)
                .then_with(|| a.id.uuid().cmp(&b.id.uuid()))
        });
        ui.label(fluent::heading(
            format!("{} · {}", t(T::VaultCount), entries.len()),
            18.0,
        ));
        ui.add(fluent::input(egui::TextEdit::singleline(filter)).hint_text(t(T::SearchTitle)));
        let query = filter.to_lowercase();
        let mut found = false;
        let mut action = None;
        for entry in entries
            .into_iter()
            .filter(|entry| entry.title.to_lowercase().contains(&query))
        {
            if found {
                ui.separator();
            }
            found = true;
            let id = entry.id;
            let name = if entry.title.is_empty() {
                t(T::Untitled)
            } else {
                &entry.title
            };
            ui.push_id(id.uuid(), |ui| {
                ui.horizontal(|ui| {
                    let column = (ui.available_width() - 106.0).max(44.0);
                    ui.allocate_ui_with_layout(
                        egui::vec2(column, 34.0),
                        egui::Layout::left_to_right(egui::Align::Center),
                        |ui| fluent::item(ui, p, Glyph::Entries, name),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(t(T::Edit))
                            .on_hover_text(format!("{name}\nID: {id}"))
                            .clicked()
                        {
                            action = Some(Action::EditEntry(id));
                        }
                    });
                });
            });
        }
        if !found {
            ui.weak(t(if query.is_empty() {
                T::NoEntries
            } else {
                T::NoMatches
            }));
        }
        action
    })
}

fn draw_editor(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    vault: &Vault,
    draft: &mut Draft,
) -> Option<Action> {
    let t = |key| language.text(key);
    let editing = draft.id.is_some();
    fluent::page(
        ui,
        p,
        t(if editing { T::EditEntry } else { T::NewEntry }),
        t(if editing {
            T::EditEntryHint
        } else {
            T::NewEntryHint
        }),
    );
    fluent::card(ui, p, |ui| {
        ui.label(fluent::heading(t(T::EntrySettings), 18.0));
        field(ui, t(T::Title), &mut draft.title, t(T::ExampleTitle));
        if let Some(id) = draft.id {
            draw_current_value(
                ui,
                p,
                language,
                vault,
                id,
                &mut draft.reveal_until,
                Instant::now(),
            );
        }
        if editing
            && ui
                .checkbox(&mut draft.replace_value, t(T::ReplaceSecret))
                .changed()
            && !draft.replace_value
        {
            draft.value.zeroize();
        }
        if draft.replace_value {
            password(
                ui,
                t(if editing { T::NewValue } else { T::SecretType }),
                "entry-value",
                &mut draft.value,
                language,
            );
        } else {
            ui.weak(t(T::KeepValue));
        }
        ui.add_space(5.0);
        let ready =
            !draft.title.trim().is_empty() && (!draft.replace_value || !draft.value.is_empty());
        ui.horizontal_wrapped(|ui| {
            let save = fluent::primary(ui, p, ready, t(T::SaveEntry));
            let cancel = ui.button(t(T::Cancel)).clicked();
            if save {
                Some(Action::SaveEntry)
            } else if cancel {
                Some(Action::CancelEntry)
            } else {
                None
            }
        })
        .inner
    })
}

fn draw_current_value(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    vault: &Vault,
    id: EntryId,
    reveal_until: &mut Option<Instant>,
    now: Instant,
) -> egui::Response {
    let focused = ui.input(|input| input.focused);
    if !focused || reveal_until.is_some_and(|until| now >= until) {
        *reveal_until = None;
    }
    ui.label(language.text(T::CurrentValue));
    egui::Frame::new()
        .fill(p.input)
        .stroke(egui::Stroke::new(1.0_f32, p.border))
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(8, 4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                let showing = reveal_until.is_some();
                let hint = language.text(if showing {
                    T::HideSecret
                } else {
                    T::RevealSecret
                });
                let eye = fluent::secret_eye(ui, p, showing, hint);
                if focused && eye.clicked() {
                    *reveal_until = (!showing).then_some(now + REVEAL_DURATION);
                    ui.ctx().request_repaint();
                }
                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_min_height(28.0);
                    ui.add_space(4.0);
                    if let Some(until) = *reveal_until {
                        ui.ctx()
                            .request_repaint_after(until.saturating_duration_since(now));
                        // Never populate the replacement field or make a hidden text widget.
                        if let Some(secret) = vault
                            .secret(id)
                            .filter(|value| !value.expose_secret().is_empty())
                        {
                            egui::ScrollArea::vertical()
                                .id_salt(("revealed-value", id.uuid()))
                                .max_height(108.0)
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    // Paint an intentional visual reveal without
                                    // publishing the value as an accessibility label.
                                    let galley = ui.painter().layout(
                                        secret.expose_secret().to_owned(),
                                        egui::TextStyle::Monospace.resolve(ui.style()),
                                        p.text,
                                        ui.available_width(),
                                    );
                                    let (rect, _) =
                                        ui.allocate_exact_size(galley.size(), egui::Sense::hover());
                                    ui.painter().galley(rect.min, galley, p.text);
                                });
                        } else {
                            ui.weak(language.text(T::NoStoredValue));
                        }
                    } else {
                        ui.label(egui::RichText::new(CONCEALED).monospace().color(p.muted));
                    }
                });
                eye
            })
            .inner
        })
        .inner
}

#[cfg(test)]
mod tests {
    use super::*;
    use devvault::Secret;

    fn has_text(output: &egui::FullOutput, wanted: &str) -> bool {
        fn contains(shape: &egui::Shape, wanted: &str) -> bool {
            match shape {
                egui::Shape::Text(text) => text.galley.text() == wanted,
                egui::Shape::Vec(shapes) => shapes.iter().any(|shape| contains(shape, wanted)),
                _ => false,
            }
        }
        output
            .shapes
            .iter()
            .any(|shape| contains(&shape.shape, wanted))
    }

    #[test]
    fn eye_click_shows_only_the_selected_value_and_hides_again() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reveal.kdbx");
        let password = Secret::new("synthetic reveal master password".into());
        let mut vault = Vault::create(&path, &password).unwrap();
        let selected = "synthetic key line 1\nsynthetic key line 2";
        let not_selected = "synthetic unrelated secret";
        let id = vault
            .add_secret("Selected", &Secret::new(selected.into()))
            .unwrap();
        vault
            .add_secret("Unrelated", &Secret::new(not_selected.into()))
            .unwrap();
        vault.save().unwrap();
        let original = std::fs::read(&path).unwrap();
        let mut draft = Draft::for_entry(vault.entry_summary(id).unwrap());
        let ctx = egui::Context::default();
        fluent::install(&ctx);
        #[cfg(windows)]
        ctx.enable_accesskit();
        let start = Instant::now();

        let render = |draft: &mut Draft, now, focused, events| {
            let raw = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(420.0, 220.0),
                )),
                focused,
                events,
                ..Default::default()
            };
            let mut eye = None;
            let output = ctx.run(raw, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    eye = Some(draw_current_value(
                        ui,
                        Palette::get(ctx),
                        Language::English,
                        &vault,
                        id,
                        &mut draft.reveal_until,
                        now,
                    ));
                });
            });
            (output, eye.unwrap())
        };
        let click = |draft: &mut Draft, now, pos| {
            for pressed in [true, false] {
                render(
                    draft,
                    now,
                    true,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: egui::Modifiers::NONE,
                        },
                    ],
                );
            }
            render(draft, now, true, vec![egui::Event::PointerGone]).0
        };
        let (masked, eye) = render(&mut draft, start, true, vec![]);
        assert!(has_text(&masked, CONCEALED));
        assert!(!has_text(&masked, selected));
        assert!(has_text(&masked, "Current value"));
        let pos = eye.rect.center();

        let revealed = click(&mut draft, start, pos);
        assert!(has_text(&revealed, selected));
        assert!(!has_text(&revealed, not_selected));
        #[cfg(windows)]
        {
            let tree = format!("{:?}", revealed.platform_output.accesskit_update.unwrap());
            assert!(!tree.contains("synthetic key line"));
        }
        assert!(draft.value.is_empty() && !draft.replace_value);

        let manually_hidden = click(&mut draft, start, pos);
        assert!(has_text(&manually_hidden, CONCEALED));
        assert!(!has_text(&manually_hidden, selected));

        ctx.memory_mut(|memory| memory.request_focus(eye.id));
        let (keyboard_reveal, _) = render(
            &mut draft,
            start,
            true,
            vec![egui::Event::Key {
                key: egui::Key::Space,
                physical_key: Some(egui::Key::Space),
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(has_text(&keyboard_reveal, selected));
        let (blurred, _) = render(
            &mut draft,
            start,
            false,
            vec![egui::Event::WindowFocused(false)],
        );
        assert!(!has_text(&blurred, selected));
        let (refocused, _) = render(
            &mut draft,
            start,
            true,
            vec![egui::Event::WindowFocused(true)],
        );
        assert!(has_text(&refocused, CONCEALED));

        assert!(has_text(&click(&mut draft, start, pos), selected));
        let (expired, _) = render(&mut draft, start + REVEAL_DURATION, true, vec![]);
        assert!(has_text(&expired, CONCEALED));
        assert!(!has_text(&expired, selected));
        assert!(draft.reveal_until.is_none());
        assert!(std::fs::read(path).unwrap() == original);
    }
}

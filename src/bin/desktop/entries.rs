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
}

impl Draft {
    pub fn new() -> Self {
        Self {
            id: None,
            title: String::new(),
            value: Zeroizing::default(),
            replace_value: true,
        }
    }

    pub fn for_entry(entry: EntrySummary) -> Self {
        Self {
            id: Some(entry.id),
            title: entry.title,
            value: Zeroizing::default(),
            replace_value: false,
        }
    }

    pub fn apply(&mut self, vault: &mut Vault) -> Result<(), VaultError> {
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
        return draw_editor(ui, p, language, editor);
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
        if editing
            && ui
                .checkbox(&mut draft.replace_value, t(T::ReplaceSecret))
                .changed()
            && !draft.replace_value
        {
            draft.value.zeroize();
        }
        if draft.replace_value {
            ui.label(t(if editing { T::NewValue } else { T::SecretType }));
            password(ui, "entry-value", &mut draft.value, language);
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

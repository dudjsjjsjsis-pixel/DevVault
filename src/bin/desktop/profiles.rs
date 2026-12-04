use std::{ffi::OsString, path::PathBuf};

use devvault::{EntryId, EntrySummary, Vault, launch::Grant, profile::ProfileSpec};
use eframe::egui;

use super::{
    Action, field,
    fluent::{self, Palette},
    i18n::{Language, Text as T},
    messages::Problem,
};

#[derive(Default)]
pub enum ProfileScreen {
    #[default]
    List,
    Editor(Editor),
    ConfirmDelete(String),
}

pub struct Editor {
    pub original: Option<String>,
    pub name: String,
    pub program: String,
    pub directory: String,
    pub args: Vec<String>,
    pub grants: Vec<GrantRow>,
}

#[derive(Default)]
pub struct GrantRow {
    pub variable: String,
    pub entry: Option<EntryId>,
}

impl Editor {
    pub fn new() -> Self {
        Self {
            original: None,
            name: String::new(),
            program: String::new(),
            directory: String::new(),
            args: Vec::new(),
            grants: vec![GrantRow::default()],
        }
    }

    pub fn from_spec(spec: ProfileSpec) -> Self {
        Self {
            original: Some(spec.name.clone()),
            name: spec.name,
            program: spec.program.to_string_lossy().into_owned(),
            directory: spec.directory.to_string_lossy().into_owned(),
            args: spec
                .args
                .into_iter()
                .map(|arg| arg.to_string_lossy().into_owned())
                .collect(),
            grants: spec
                .grants
                .into_iter()
                .map(|grant| GrantRow {
                    variable: grant.variable,
                    entry: Some(grant.entry),
                })
                .collect(),
        }
    }

    pub fn save_to(&self, vault: &mut Vault) -> Result<(), Problem> {
        let grants = self
            .grants
            .iter()
            .map(|row| {
                Ok(Grant {
                    variable: row.variable.trim().to_owned(),
                    entry: row.entry.ok_or(Problem::Text(T::ChooseGrantEntries))?,
                })
            })
            .collect::<Result<Vec<_>, Problem>>()?;
        let spec = ProfileSpec {
            name: self.name.trim().to_owned(),
            program: PathBuf::from(self.program.trim()),
            directory: PathBuf::from(self.directory.trim()),
            args: self.args.iter().map(OsString::from).collect(),
            grants,
        };
        match &self.original {
            Some(name) => vault.update_profile(name, spec),
            None => vault.add_profile(
                &spec.name,
                &spec.program,
                &spec.directory,
                spec.args,
                spec.grants,
            ),
        }
        .map_err(Problem::Profile)
    }
}

pub fn draw(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    vault: &Vault,
    screen: &mut ProfileScreen,
) -> Option<Action> {
    match screen {
        ProfileScreen::List => draw_list(ui, p, language, vault),
        ProfileScreen::Editor(editor) => draw_editor(ui, p, language, vault, editor),
        ProfileScreen::ConfirmDelete(name) => {
            let t = |key| language.text(key);
            fluent::page(ui, p, t(T::DeletePass), t(T::DeletePassHint));
            fluent::card(ui, p, |ui| {
                let question = match language {
                    Language::Russian => format!("Удалить «{name}»?"),
                    Language::English => format!("Delete “{name}”?"),
                };
                ui.label(fluent::heading(question, 18.0));
                ui.horizontal_wrapped(|ui| {
                    let cancel = ui.button(t(T::Cancel)).clicked();
                    let remove = ui
                        .button(egui::RichText::new(t(T::DeletePass)).color(p.warning))
                        .clicked();
                    if cancel {
                        Some(Action::CancelProfile)
                    } else if remove {
                        Some(Action::DeleteProfile)
                    } else {
                        None
                    }
                })
                .inner
            })
        }
    }
}

fn draw_list(ui: &mut egui::Ui, p: Palette, language: Language, vault: &Vault) -> Option<Action> {
    let t = |key| language.text(key);
    fluent::page(ui, p, t(T::Passes), t(T::PassesHint));
    let profiles = match vault.profiles() {
        Ok(profiles) => profiles,
        Err(error) => {
            fluent::card(ui, p, |ui| {
                ui.colored_label(p.warning, Problem::Profile(error).render(language));
            });
            return None;
        }
    };
    let mut action = fluent::primary(ui, p, true, t(T::NewPass)).then_some(Action::NewProfile);
    if profiles.is_empty() {
        fluent::card(ui, p, |ui| {
            ui.label(fluent::heading(t(T::NoPasses), 18.0));
            ui.weak(t(T::NoPassesHint));
        });
    }
    for profile in profiles {
        ui.push_id(&profile.name, |ui| {
            fluent::card(ui, p, |ui| {
                ui.label(fluent::heading(&profile.name, 18.0));
                ui.weak(format!("{:?}", profile.program));
                ui.weak(format!("{}: {}", t(T::GrantCount), profile.grant_count));
                ui.horizontal_wrapped(|ui| {
                    if ui.button(t(T::Preview)).clicked() {
                        action = Some(Action::Review(profile.name.clone()));
                    }
                    if ui.button(t(T::Edit)).clicked() {
                        action = Some(Action::EditProfile(profile.name.clone()));
                    }
                    if ui.button(t(T::Delete)).clicked() {
                        action = Some(Action::ReviewDelete(profile.name.clone()));
                    }
                });
            });
        });
    }
    action
}

fn draw_editor(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    vault: &Vault,
    editor: &mut Editor,
) -> Option<Action> {
    let t = |key| language.text(key);
    let title = t(if editor.original.is_some() {
        T::EditPass
    } else {
        T::NewPass
    });
    fluent::page(ui, p, title, t(T::EditPassHint));
    fluent::card(ui, p, |ui| {
        ui.label(fluent::heading(t(T::LaunchCommand), 18.0));
        field(ui, t(T::PassName), &mut editor.name, "my-bot");
        field(
            ui,
            t(T::ProgramPath),
            &mut editor.program,
            r"D:\Projects\Demo\demo.exe",
        );
        field(
            ui,
            t(T::WorkingDirectoryPath),
            &mut editor.directory,
            r"D:\Projects\Demo",
        );
        if editor.directory.trim().is_empty()
            && let Some(parent) = std::path::Path::new(editor.program.trim()).parent()
            && parent.is_absolute()
            && ui.button(t(T::UseProgramFolder)).clicked()
        {
            editor.directory = parent.to_string_lossy().into_owned();
        }
        ui.label(fluent::heading(t(T::Arguments), 16.0));
        ui.weak(t(T::ArgumentsHint));
        let mut remove = None;
        for (index, arg) in editor.args.iter_mut().enumerate() {
            ui.push_id(("argument", index), |ui| {
                ui.horizontal(|ui| {
                    ui.label(format!("{}.", index + 1));
                    if ui.button(t(T::Remove)).clicked() {
                        remove = Some(index);
                    }
                    ui.add(
                        egui::TextEdit::multiline(arg)
                            .desired_rows(1)
                            .desired_width(f32::INFINITY),
                    );
                });
            });
        }
        if let Some(index) = remove {
            editor.args.remove(index);
        }
        if ui.button(t(T::AddArgument)).clicked() {
            editor.args.push(String::new());
        }
    });
    ui.add_space(6.0);

    let mut entries = vault.entries();
    entries.sort_unstable_by(|a, b| {
        a.title
            .cmp(&b.title)
            .then_with(|| a.id.uuid().cmp(&b.id.uuid()))
    });
    fluent::card(ui, p, |ui| {
        ui.label(fluent::heading(t(T::Grants), 18.0));
        ui.weak(t(T::GrantsHint));
        if entries.is_empty() {
            ui.colored_label(p.warning, t(T::NoGrantsEntries));
        }
        let mut remove = None;
        for (index, row) in editor.grants.iter_mut().enumerate() {
            ui.push_id(("grant", index), |ui| {
                ui.horizontal(|ui| {
                    ui.label(fluent::heading(
                        format!("{} {}", t(T::GrantRow), index + 1),
                        14.0,
                    ));
                    if ui.button(t(T::Remove)).clicked() {
                        remove = Some(index);
                    }
                });
                field(ui, t(T::VariableName), &mut row.variable, "BOT_TOKEN");
                choose_entry(ui, language, &entries, &mut row.entry);
                ui.separator();
            });
        }
        if let Some(index) = remove {
            editor.grants.remove(index);
        }
        if ui.button(t(T::AddGrant)).clicked() {
            editor.grants.push(GrantRow::default());
        }
    });
    ui.add_space(6.0);
    let ready = !editor.name.trim().is_empty()
        && !editor.program.trim().is_empty()
        && !editor.directory.trim().is_empty()
        && !editor.grants.is_empty()
        && editor.grants.iter().all(|row| {
            !row.variable.trim().is_empty()
                && entries.iter().any(|entry| Some(entry.id) == row.entry)
        });
    ui.horizontal_wrapped(|ui| {
        let save = fluent::primary(ui, p, ready, t(T::SavePass));
        let cancel = ui.button(t(T::Cancel)).clicked();
        if save {
            Some(Action::SaveProfile)
        } else if cancel {
            Some(Action::CancelProfile)
        } else {
            None
        }
    })
    .inner
}

fn choose_entry(
    ui: &mut egui::Ui,
    language: Language,
    entries: &[EntrySummary],
    selected: &mut Option<EntryId>,
) {
    let label = |entry: &EntrySummary| {
        let id = entry.id.to_string();
        let title = if entry.title.is_empty() {
            language.text(T::Untitled)
        } else {
            &entry.title
        };
        // Put the ID prefix first so similarly named entries remain distinguishable
        // when a long title is truncated.
        format!("{} · {title}", &id[..8])
    };
    let summary = entries.iter().find(|entry| Some(entry.id) == *selected);
    let selected_label = match (summary, *selected) {
        (Some(entry), _) => label(entry),
        (None, Some(_)) => language.text(T::EntryUnavailable).into(),
        (None, None) => language.text(T::ChooseEntry).into(),
    };
    egui::ComboBox::from_id_salt("entry")
        .selected_text(selected_label)
        .width(ui.available_width().min(420.0))
        .show_ui(ui, |ui| {
            for entry in entries {
                ui.selectable_value(selected, Some(entry.id), label(entry))
                    .on_hover_text(format!("{} · {}", entry.title, entry.id));
            }
        });
}

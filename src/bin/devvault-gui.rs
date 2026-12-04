#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![forbid(unsafe_code)]

use std::{
    cell::Cell,
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Child,
    rc::Rc,
    time::{Duration, Instant},
};

use devvault::{EntryId, Secret, Vault, VaultError, launch::HostVariable};
use eframe::egui::{self, RichText};
use zeroize::{Zeroize, Zeroizing};

#[path = "desktop/entries.rs"]
mod entries;
#[path = "desktop/fluent.rs"]
mod fluent;
#[path = "desktop/i18n.rs"]
mod i18n;
#[path = "desktop/messages.rs"]
mod messages;
#[path = "desktop/picker.rs"]
mod picker;
#[path = "desktop/profiles.rs"]
mod profiles;
#[path = "desktop/session.rs"]
mod session;
use fluent::{Glyph, Palette};
use i18n::{Language, Text as T};
use messages::{Notice, Problem};
use profiles::{Editor, ProfileScreen};
use session::{Approval, IdleTimer};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Tab {
    #[default]
    Entries,
    Profiles,
    Backups,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum LockedMode {
    #[default]
    Open,
    Create,
    Restore,
    ChangePassword,
}

struct Session {
    vault: Vault,
    idle: IdleTimer,
    tab: Tab,
    filter: String,
    entry_editor: Option<entries::Draft>,
    backup_to: String,
    profiles: ProfileScreen,
    approval: Option<Approval>,
}

impl Session {
    fn new(vault: Vault, now: Instant) -> Self {
        Self {
            vault,
            idle: IdleTimer::new(now),
            tab: Tab::default(),
            filter: String::new(),
            entry_editor: None,
            backup_to: String::new(),
            profiles: ProfileScreen::default(),
            approval: None,
        }
    }

    fn select_tab(&mut self, tab: Tab) {
        if tab != Tab::Entries {
            self.entry_editor = None;
        }
        self.tab = tab;
        self.approval = None;
    }
}

enum Action {
    Open,
    Lock,
    NewEntry,
    EditEntry(EntryId),
    SaveEntry,
    CancelEntry,
    Backup,
    NewProfile,
    EditProfile(String),
    SaveProfile,
    ReviewDelete(String),
    DeleteProfile,
    CancelProfile,
    Review(String),
    CancelApproval,
    StartApproved,
    SetLanguage(Language),
    Browse(picker::Target),
}

struct Desktop {
    path: String,
    default_path: Option<PathBuf>,
    master: Zeroizing<String>,
    new_master: Zeroizing<String>,
    confirmation: Zeroizing<String>,
    locked_mode: LockedMode,
    restore_from: String,
    restore_to: String,
    session: Option<Session>,
    notice: Option<Notice>,
    children: Vec<Child>,
    theme: egui::ThemePreference,
    language: Language,
    language_file: Option<PathBuf>,
    language_not_saved: bool,
    #[cfg(windows)]
    picker: Option<picker::Pending>,
    smoke_frames: Option<Rc<Cell<u8>>>,
}

impl Desktop {
    fn new(path: Option<PathBuf>, smoke_frames: Option<Rc<Cell<u8>>>) -> Self {
        let default_path = env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .map(|path| path.join("DevVault").join("vault.kdbx"));
        Self {
            path: path
                .or_else(|| default_path.clone())
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            default_path,
            master: Zeroizing::default(),
            new_master: Zeroizing::default(),
            confirmation: Zeroizing::default(),
            locked_mode: LockedMode::default(),
            restore_from: String::new(),
            restore_to: String::new(),
            session: None,
            notice: None,
            children: Vec::new(),
            theme: egui::ThemePreference::System,
            language: Language::default(),
            language_file: None,
            language_not_saved: false,
            #[cfg(windows)]
            picker: None,
            smoke_frames,
        }
    }

    fn load_language(&mut self, path: PathBuf) {
        self.language = Language::load(&path);
        self.language_file = Some(path);
    }

    fn report(&mut self, notice: Notice) {
        self.notice = Some(notice);
    }

    fn lock(&mut self, notice: Notice) {
        self.session = None;
        self.master.zeroize();
        self.new_master.zeroize();
        self.confirmation.zeroize();
        self.locked_mode = LockedMode::Open;
        self.report(notice);
    }

    fn try_open(&mut self) -> Result<Vault, Problem> {
        let master = take_secret(&mut self.master);
        let new = take_secret(&mut self.new_master);
        let confirmation = take_secret(&mut self.confirmation);
        let path = Path::new(self.path.trim());
        match self.locked_mode {
            LockedMode::Open => Ok(Vault::open(path, &master)?),
            LockedMode::ChangePassword => {
                if new.expose_secret() != confirmation.expose_secret() {
                    return Err(Problem::Text(T::NewPasswordMismatch));
                }
                Ok(Vault::change_master_password(path, &master, &new)?)
            }
            LockedMode::Create => {
                if master.expose_secret() != confirmation.expose_secret() {
                    return Err(Problem::Text(T::PasswordMismatch));
                }
                // Create only the app's default directory, and only on request.
                if self.default_path.as_deref() == Some(path)
                    && let Some(parent) = path.parent()
                {
                    fs::create_dir_all(parent).map_err(VaultError::Io)?;
                }
                Ok(Vault::create(path, &master)?)
            }
            LockedMode::Restore => Ok(Vault::restore(
                self.restore_from.trim(),
                self.restore_to.trim(),
                &master,
            )?),
        }
    }

    fn apply(&mut self, action: Action, now: Instant) {
        match action {
            Action::Browse(target) => {
                // Native requests are dispatched by update, which owns the window handle.
                let _ = target;
            }
            Action::SetLanguage(language) => {
                self.language = language;
                self.language_not_saved = self
                    .language_file
                    .as_deref()
                    .is_none_or(|path| language.save(path).is_err());
            }
            Action::Open => match self.try_open() {
                Ok(vault) => {
                    self.session = Some(Session::new(vault, now));
                    self.notice = None;
                    if self.locked_mode == LockedMode::ChangePassword {
                        self.report(Notice::Info(T::PasswordChanged));
                    }
                    if self.locked_mode == LockedMode::Restore {
                        self.path = self.restore_to.trim().to_owned();
                        self.restore_from.clear();
                        self.restore_to.clear();
                        self.report(Notice::Info(T::Restored));
                    }
                    self.locked_mode = LockedMode::Open;
                }
                Err(error) => self.report(Notice::Error(error)),
            },
            Action::Lock => self.lock(Notice::Info(T::Locked)),
            Action::NewEntry => {
                if let Some(session) = &mut self.session {
                    session.entry_editor = Some(entries::Draft::new());
                    self.notice = None;
                }
            }
            Action::EditEntry(id) => {
                let Some(session) = &mut self.session else {
                    return;
                };
                if let Some(entry) = session.vault.entry_summary(id) {
                    session.entry_editor = Some(entries::Draft::for_entry(entry));
                    self.notice = None;
                } else {
                    self.report(Notice::Error(Problem::Text(T::MissingEntry)));
                }
            }
            Action::CancelEntry => {
                if let Some(session) = &mut self.session {
                    session.entry_editor = None;
                    self.notice = None;
                }
            }
            Action::SaveEntry => {
                let Some(session) = &mut self.session else {
                    return;
                };
                let Some(draft) = &mut session.entry_editor else {
                    return;
                };
                if let Err(error) = draft.apply(&mut session.vault) {
                    self.report(Notice::Error(error.into()));
                    return;
                }
                if let Err(error) = session.vault.save() {
                    self.lock(Notice::Failed(T::EntryNotSaved, error.into()));
                    return;
                }
                session.entry_editor = None;
                session.approval = None;
                self.report(Notice::Info(T::EntrySaved));
            }
            Action::Backup => {
                let Some(session) = &mut self.session else {
                    return;
                };
                match session.vault.backup(session.backup_to.trim()) {
                    Ok(()) => self.report(Notice::Info(T::BackupSaved)),
                    Err(VaultError::AlreadyExists) => {
                        self.report(Notice::Error(Problem::Text(T::BackupExists)));
                    }
                    Err(error @ VaultError::ChangedOnDisk) => {
                        self.lock(Notice::Failed(T::BackupNotSaved, error.into()));
                    }
                    Err(error) => self.report(Notice::Failed(T::BackupNotSaved, error.into())),
                }
            }
            Action::NewProfile => {
                if let Some(session) = &mut self.session {
                    session.profiles = ProfileScreen::Editor(Editor::new());
                    self.notice = None;
                }
            }
            Action::EditProfile(name) => {
                let Some(session) = &mut self.session else {
                    return;
                };
                match session.vault.profile_spec(&name) {
                    Ok(spec) => {
                        session.profiles = ProfileScreen::Editor(Editor::from_spec(spec));
                        self.notice = None;
                    }
                    Err(error) => self.report(Notice::Error(Problem::Profile(error))),
                }
            }
            Action::SaveProfile => {
                let Some(session) = &mut self.session else {
                    return;
                };
                let ProfileScreen::Editor(editor) = &session.profiles else {
                    return;
                };
                if let Err(error) = editor.save_to(&mut session.vault) {
                    self.report(Notice::Error(error));
                    return;
                }
                self.persist_profiles(T::PassSaved);
            }
            Action::ReviewDelete(name) => {
                if let Some(session) = &mut self.session {
                    session.profiles = ProfileScreen::ConfirmDelete(name);
                    self.notice = None;
                }
            }
            Action::DeleteProfile => {
                let Some(session) = &mut self.session else {
                    return;
                };
                let ProfileScreen::ConfirmDelete(name) = &session.profiles else {
                    return;
                };
                if let Err(error) = session.vault.remove_profile(name) {
                    self.report(Notice::Error(Problem::Profile(error)));
                    return;
                }
                self.persist_profiles(T::PassDeleted);
            }
            Action::CancelProfile => {
                if let Some(session) = &mut self.session {
                    session.profiles = ProfileScreen::List;
                    self.notice = None;
                }
            }
            Action::Review(name) => {
                let Some(session) = &mut self.session else {
                    return;
                };
                match Approval::new(&session.vault, name) {
                    Ok(approval) => {
                        session.approval = Some(approval);
                        self.notice = None;
                    }
                    Err(error) => {
                        self.report(Notice::Failed(T::PreviewFailed, Problem::Approval(error)))
                    }
                }
            }
            Action::CancelApproval => {
                if let Some(session) = &mut self.session {
                    session.approval = None;
                }
            }
            Action::StartApproved => {
                let Some(session) = &mut self.session else {
                    return;
                };
                let Some(approval) = session.approval.take() else {
                    return;
                };
                match approval.spawn(&session.vault) {
                    Ok(child) => {
                        self.children.push(child);
                        self.report(Notice::Info(T::Started));
                    }
                    Err(error) => {
                        self.report(Notice::Failed(T::RunCancelled, Problem::Approval(error)))
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    fn path_slot(&mut self, target: picker::Target) -> Option<&mut String> {
        use picker::Target;
        if matches!(target, Target::BackupDestination) {
            return self
                .session
                .as_mut()
                .filter(|session| session.tab == Tab::Backups && session.approval.is_none())
                .map(|session| &mut session.backup_to);
        }
        if self.session.is_some() {
            return None;
        }
        match (target, self.locked_mode) {
            (Target::Open, LockedMode::Open)
            | (Target::Create, LockedMode::Create)
            | (Target::ChangePassword, LockedMode::ChangePassword) => Some(&mut self.path),
            (Target::RestoreSource, LockedMode::Restore) => Some(&mut self.restore_from),
            (Target::RestoreDestination, LockedMode::Restore) => Some(&mut self.restore_to),
            _ => None,
        }
    }

    #[cfg(windows)]
    fn poll_picker(&mut self) {
        use std::sync::mpsc::TryRecvError;
        let Some(pending) = &self.picker else {
            return;
        };
        let target = pending.target;
        let result = pending.result.try_recv();
        if matches!(result, Err(TryRecvError::Empty)) {
            return;
        }
        self.picker = None;
        match result {
            Ok(Some(path)) => self.set_picked_path(target, &path),
            Err(TryRecvError::Disconnected) => {
                self.report(Notice::Error(Problem::Text(T::BrowseFailed)));
            }
            _ => {}
        }
    }

    #[cfg(windows)]
    fn set_picked_path(&mut self, target: picker::Target, path: &Path) {
        let Some(slot) = self.path_slot(target) else {
            return;
        };
        if let Some(selected) = path.to_str() {
            if *slot != selected {
                *slot = selected.to_owned();
                self.master.zeroize();
                self.new_master.zeroize();
                self.confirmation.zeroize();
            }
            self.notice = None;
        } else {
            self.report(Notice::Error(Problem::Text(T::PathNotRepresentable)));
        }
    }

    fn persist_profiles(&mut self, success: T) {
        let Some(session) = &mut self.session else {
            return;
        };
        match session.vault.save() {
            Ok(()) => {
                session.profiles = ProfileScreen::List;
                session.approval = None;
                self.report(Notice::Info(success));
            }
            Err(error) => self.lock(Notice::Failed(T::PassNotSaved, error.into())),
        }
    }

    fn tick(&mut self, ctx: &egui::Context, now: Instant) {
        // Reap completed runs without blocking the window or keeping the
        // unlocked session alive. Locking does not terminate a started child.
        self.children
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
        if !self.children.is_empty() {
            ctx.request_repaint_after(Duration::from_secs(2));
        }
        if let Some(session) = &mut self.session {
            let activity = ctx.input(|input| {
                input.focused
                    && input.events.iter().any(|event| match event {
                        egui::Event::Key { pressed: true, .. }
                        | egui::Event::PointerButton { pressed: true, .. }
                        | egui::Event::Text(_)
                        | egui::Event::Paste(_)
                        | egui::Event::MouseWheel { .. } => true,
                        #[cfg(windows)]
                        egui::Event::AccessKitActionRequest(_) => true,
                        _ => false,
                    })
            });
            if let Some(remaining) = session.idle.step(now, activity) {
                ctx.request_repaint_after(remaining);
            } else {
                self.lock(Notice::Info(T::IdleLocked));
            }
        }
    }

    fn navigation(&mut self, ui: &mut egui::Ui, p: Palette) -> Option<Action> {
        let language = self.language;
        let t = |key| language.text(key);
        fluent::brand(ui, p, language);
        ui.add_space(22.0);
        ui.label(RichText::new(t(T::VaultSection)).small().color(p.muted));
        if let Some(session) = &mut self.session {
            for (tab, label, glyph) in [
                (Tab::Entries, T::Entries, Glyph::Entries),
                (Tab::Profiles, T::Passes, Glyph::Profiles),
                (Tab::Backups, T::Backups, Glyph::Copy),
            ] {
                if fluent::nav(ui, p, t(label), glyph, session.tab == tab) {
                    session.select_tab(tab);
                }
            }
        } else {
            for (mode, label, glyph) in [
                (LockedMode::Open, T::Open, Glyph::Open),
                (LockedMode::Create, T::Create, Glyph::Add),
                (LockedMode::Restore, T::Restore, Glyph::Restore),
                (LockedMode::ChangePassword, T::ChangePassword, Glyph::Lock),
            ] {
                if fluent::nav(ui, p, t(label), glyph, self.locked_mode == mode)
                    && self.locked_mode != mode
                {
                    self.locked_mode = mode;
                    self.master.zeroize();
                    self.new_master.zeroize();
                    self.confirmation.zeroize();
                    self.notice = None;
                }
            }
        }

        let mut action = None;
        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.label(RichText::new(t(T::Offline)).small().color(p.muted));
            ui.separator();
            if self.language_not_saved {
                ui.colored_label(p.warning, t(T::LanguageNotSaved))
                    .on_hover_text(t(T::LanguageNotSavedHint));
            }
            if let Some(choice) = fluent::choose_language(ui, language) {
                action = Some(Action::SetLanguage(choice));
            }
            ui.label(RichText::new(t(T::Language)).small().color(p.muted));
            ui.add_space(4.0);
            fluent::choose_theme(ui, &mut self.theme, language);
            ui.label(RichText::new(t(T::Theme)).small().color(p.muted));
            if self.session.is_some() && ui.button(t(T::LockVault)).clicked() {
                action = Some(Action::Lock);
            }
        });
        action
    }

    fn pane_id(&self) -> &'static str {
        match &self.session {
            None => match self.locked_mode {
                LockedMode::Open => "open",
                LockedMode::Create => "create",
                LockedMode::Restore => "restore",
                LockedMode::ChangePassword => "change-password",
            },
            Some(session) if session.approval.is_some() => "approval",
            Some(session) => match session.tab {
                Tab::Entries if session.entry_editor.is_some() => "entry-editor",
                Tab::Entries => "entries",
                Tab::Backups => "backups",
                Tab::Profiles => match session.profiles {
                    ProfileScreen::List => "profiles",
                    ProfileScreen::Editor(_) => "profile-editor",
                    ProfileScreen::ConfirmDelete(_) => "profile-delete",
                },
            },
        }
    }

    fn draw(&mut self, ctx: &egui::Context) -> Option<Action> {
        let p = Palette::get(ctx);
        let navigation = egui::SidePanel::left("vault-navigation")
            .exact_width(218.0)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(p.shell)
                    .inner_margin(egui::Margin::symmetric(14, 18)),
            )
            .show(ctx, |ui| self.navigation(ui, p))
            .inner;
        let content = egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.canvas)
                    .inner_margin(egui::Margin::symmetric(27, 27)),
            )
            .show(ctx, |ui| {
                if matches!(navigation, Some(Action::Lock)) {
                    return None;
                }
                egui::ScrollArea::vertical()
                    .id_salt(self.pane_id())
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(790.0));
                        if let Some(notice) = &self.notice {
                            let (notice, error) = notice.render(self.language);
                            fluent::card(ui, p, |ui| {
                                ui.colored_label(if error { p.warning } else { p.accent }, notice);
                            });
                            ui.add_space(6.0);
                        }
                        if let Some(session) = &mut self.session {
                            draw_session(ui, p, self.language, session)
                        } else {
                            draw_locked(ui, p, self)
                        }
                    })
                    .inner
            })
            .inner;
        navigation.or(content)
    }
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let now = Instant::now();
        self.tick(ctx, now);
        #[cfg(windows)]
        self.poll_picker();
        if let Some(action) = self.draw(ctx) {
            match action {
                #[cfg(windows)]
                Action::Browse(target) => {
                    if self.picker.is_none() {
                        let language = self.language;
                        if let Some(path) = self.path_slot(target) {
                            match picker::Pending::start(
                                target,
                                path,
                                language,
                                _frame,
                                ctx.clone(),
                            ) {
                                Ok(pending) => self.picker = Some(pending),
                                Err(_) => {
                                    self.report(Notice::Error(Problem::Text(T::BrowseFailed)))
                                }
                            }
                        }
                    }
                }
                action => self.apply(action, now),
            }
            ctx.request_repaint();
        }
        if let Some(frames) = &self.smoke_frames {
            frames.set(frames.get().saturating_add(1));
            if frames.get() >= 2 {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                ctx.request_repaint();
            }
        }
    }
}

fn draw_locked(ui: &mut egui::Ui, p: Palette, app: &mut Desktop) -> Option<Action> {
    let language = app.language;
    let t = |key| language.text(key);
    let (title, subtitle, caption) = match app.locked_mode {
        LockedMode::Open => (T::OpenVault, T::OpenHint, T::OpenVault),
        LockedMode::ChangePassword => (T::ChangeMaster, T::ChangeMasterHint, T::SaveNewPassword),
        LockedMode::Create => (T::NewVault, T::CreateHint, T::CreateVault),
        LockedMode::Restore => (T::Restore, T::RestoreHint, T::RestoreToNew),
    };
    ui.scope(|ui| {
        ui.set_max_width(ui.available_width().min(508.0));
        fluent::page(ui, p, t(title), t(subtitle));
        fluent::card(ui, p, |ui| {
            ui.horizontal(|ui| {
                ui.label(fluent::heading(t(T::VaultSettings), 18.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(RichText::new("KDBX").monospace().small().color(p.muted));
                });
            });
            ui.add_space(4.0);
            use picker::Target;
            let (ready_paths, browse) = if app.locked_mode == LockedMode::Restore {
                let source = picker::field(
                    ui,
                    language,
                    T::BackupFile,
                    &mut app.restore_from,
                    Target::RestoreSource,
                );
                let destination = picker::field(
                    ui,
                    language,
                    T::NewVaultFile,
                    &mut app.restore_to,
                    Target::RestoreDestination,
                );
                (
                    !app.restore_from.trim().is_empty() && !app.restore_to.trim().is_empty(),
                    source.or(destination),
                )
            } else {
                let target = match app.locked_mode {
                    LockedMode::Create => Target::Create,
                    LockedMode::ChangePassword => Target::ChangePassword,
                    _ => Target::Open,
                };
                let browse = picker::field(ui, language, T::VaultFile, &mut app.path, target);
                (!app.path.trim().is_empty(), browse)
            };
            let master_label = t(if app.locked_mode == LockedMode::Restore {
                T::BackupMaster
            } else if app.locked_mode == LockedMode::ChangePassword {
                T::CurrentMaster
            } else {
                T::MasterPassword
            });
            password(
                ui,
                master_label,
                "master-password",
                &mut app.master,
                language,
            );
            let changing = app.locked_mode == LockedMode::ChangePassword;
            if changing {
                password(
                    ui,
                    t(T::NewMaster),
                    "new-master",
                    &mut app.new_master,
                    language,
                );
            }
            if changing || app.locked_mode == LockedMode::Create {
                let repeat = t(if changing {
                    T::RepeatNew
                } else {
                    T::RepeatMaster
                });
                password(
                    ui,
                    repeat,
                    "master-confirmation",
                    &mut app.confirmation,
                    language,
                );
                ui.weak(t(T::NoRecovery));
            }
            ui.add_space(5.0);
            let ready = ready_paths
                && !app.master.is_empty()
                && (!changing || (!app.new_master.is_empty() && !app.confirmation.is_empty()))
                && (app.locked_mode != LockedMode::Create || !app.confirmation.is_empty());
            let open = fluent::primary(ui, p, ready, t(caption)).then_some(Action::Open);
            browse.or(open)
        })
    })
    .inner
}

fn draw_session(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    session: &mut Session,
) -> Option<Action> {
    if let Some(approval) = &mut session.approval {
        return draw_approval(ui, p, language, approval);
    }
    let t = |key| language.text(key);
    match session.tab {
        Tab::Entries => entries::draw(
            ui,
            p,
            language,
            &session.vault,
            &mut session.filter,
            &mut session.entry_editor,
        ),
        Tab::Profiles => profiles::draw(ui, p, language, &session.vault, &mut session.profiles),
        Tab::Backups => {
            fluent::page(ui, p, t(T::Backups), t(T::BackupsHint));
            fluent::card(ui, p, |ui| {
                ui.label(fluent::heading(t(T::NewBackup), 18.0));
                let browse = picker::field(
                    ui,
                    language,
                    T::BackupLocation,
                    &mut session.backup_to,
                    picker::Target::BackupDestination,
                );
                ui.weak(t(T::BackupAdvice));
                let backup = fluent::primary(
                    ui,
                    p,
                    !session.backup_to.trim().is_empty(),
                    t(T::SaveBackup),
                )
                .then_some(Action::Backup);
                browse.or(backup)
            })
        }
    }
}

fn draw_approval(
    ui: &mut egui::Ui,
    p: Palette,
    language: Language,
    approval: &mut Approval,
) -> Option<Action> {
    let t = |key| language.text(key);
    fluent::page(ui, p, &approval.name, t(T::PreviewHint));
    let view = &approval.view;
    fluent::card(ui, p, |ui| {
        ui.label(fluent::heading(t(T::LaunchCommand), 18.0));
        for (label, value) in [
            (T::Program, format!("{:?}", view.program)),
            (T::WorkingDirectory, format!("{:?}", view.directory)),
            (T::Arguments, format!("{:?}", view.args)),
        ] {
            ui.weak(t(label));
            ui.label(RichText::new(value).monospace());
        }
    });
    ui.add_space(6.0);
    fluent::card(ui, p, |ui| {
        ui.label(fluent::heading(t(T::AllowedSecrets), 18.0));
        for grant in &view.grants {
            ui.label(format!("{} ← {:?}", grant.variable, grant.title));
        }
        if cfg!(windows) {
            egui::CollapsingHeader::new(t(T::OptionalEnvironment))
                .id_salt("optional-launch-environment")
                .show(ui, |ui| {
                    ui.weak(t(T::OptionalEnvironmentHint));
                    ui.horizontal_wrapped(|ui| {
                        for var in HostVariable::ALL {
                            let mut selected = approval.host_variables.contains(&var);
                            let available = var.available()
                                && !view.grants.iter().any(|grant| grant.variable == var.name());
                            if ui
                                .add_enabled(
                                    available || selected,
                                    egui::Checkbox::new(&mut selected, var.name()),
                                )
                                .changed()
                            {
                                if selected {
                                    approval.host_variables.push(var);
                                } else {
                                    approval.host_variables.retain(|&existing| existing != var);
                                }
                            }
                        }
                    });
                });
        }
        let inherited = view
            .inherited
            .iter()
            .copied()
            .chain(approval.host_variables.iter().map(|var| var.name()))
            .collect::<Vec<_>>();
        if !inherited.is_empty() {
            ui.weak(format!(
                "{}: {}",
                t(T::SystemEnvironment),
                inherited.join(", ")
            ));
        }
        ui.colored_label(p.warning, t(T::LaunchWarning));
        ui.horizontal_wrapped(|ui| {
            if ui.button(t(T::Cancel)).clicked() {
                Some(Action::CancelApproval)
            } else if fluent::primary(ui, p, true, t(T::ApproveRun)) {
                Some(Action::StartApproved)
            } else {
                None
            }
        })
        .inner
    })
}

fn field(ui: &mut egui::Ui, label: &str, value: &mut String, hint: &str) {
    let label = ui.label(label);
    ui.add(fluent::input(egui::TextEdit::singleline(value)).hint_text(hint))
        .labelled_by(label.id);
}

fn password(
    ui: &mut egui::Ui,
    label: &str,
    id: &str,
    value: &mut Zeroizing<String>,
    language: Language,
) {
    let label = ui.label(label);
    let mut edit = fluent::input(egui::TextEdit::singleline(&mut **value))
        .id_salt(id)
        .password(true)
        .char_limit(4096)
        .hint_text(language.text(T::ValueHidden))
        .show(ui);
    // The normal text editor keeps undo snapshots. Don't retain that history
    // between frames for secret fields. This is not memory isolation.
    edit.state.clear_undoer();
    egui::TextEdit::store_state(ui.ctx(), edit.response.id, edit.state);
    edit.response.labelled_by(label.id);
}

fn take_secret(value: &mut Zeroizing<String>) -> Secret {
    Secret::new(std::mem::take(&mut **value))
}

fn main() -> Result<(), Box<dyn Error>> {
    let argument = env::args_os().nth(1);
    let smoke = argument.as_deref().is_some_and(|arg| arg == "--smoke-test");
    let smoke_language = smoke.then(|| {
        env::args_os()
            .nth(3)
            .as_deref()
            .and_then(|arg| arg.to_str())
            .and_then(Language::from_code)
            .unwrap_or_default()
    });
    let path = if smoke {
        None
    } else {
        argument.map(PathBuf::from)
    };
    let smoke_frames = Rc::new(Cell::new(0));
    let app_frames = smoke.then(|| smoke_frames.clone());
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([980.0, 660.0])
        .with_min_inner_size([710.0, 500.0])
        .with_icon(fluent::app_icon());
    let smoke_theme = if smoke {
        // eframe makes the window visible after painting its first frame.
        // Keep the smoke window off-screen and prevent activation.
        viewport = viewport
            .with_visible(false)
            .with_active(false)
            .with_taskbar(false)
            .with_position(egui::pos2(-30_000.0, -30_000.0));
        match env::args_os().nth(2).as_deref() {
            Some(arg) if arg == "dark" => Some(egui::Theme::Dark),
            Some(arg) if arg == "light" => Some(egui::Theme::Light),
            _ => None,
        }
    } else {
        None
    };
    let options = eframe::NativeOptions {
        viewport,
        persist_window: false,
        ..Default::default()
    };
    eframe::run_native(
        "DevVault",
        options,
        Box::new(move |cc| {
            fluent::install(&cc.egui_ctx);
            let mut app = Desktop::new(path, app_frames);
            if let Some(language) = smoke_language {
                app.language = language;
            } else if let Some(path) = &app.default_path {
                app.load_language(path.with_file_name("language.txt"));
            }
            if let Some(theme) = smoke_theme {
                app.theme = theme.into();
                cc.egui_ctx.set_theme(app.theme);
            }
            Ok(Box::new(app))
        }),
    )?;
    if smoke && smoke_frames.get() < 2 {
        return Err("the native window never rendered its test frames".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_bounds(output: &egui::FullOutput, label: &str) -> Option<egui::Rect> {
        fn find(shape: &egui::Shape, clip: egui::Rect, label: &str) -> Option<egui::Rect> {
            match shape {
                egui::Shape::Text(text) => {
                    let rect = text.visual_bounding_rect();
                    (text.galley.text() == label && clip.expand(1.0).contains_rect(rect))
                        .then_some(rect)
                }
                egui::Shape::Vec(shapes) => {
                    shapes.iter().find_map(|shape| find(shape, clip, label))
                }
                _ => None,
            }
        }
        output
            .shapes
            .iter()
            .find_map(|shape| find(&shape.shape, shape.clip_rect, label))
    }

    fn text_is_visible(output: &egui::FullOutput, label: &str) -> bool {
        text_bounds(output, label).is_some()
    }

    #[cfg(windows)]
    #[test]
    fn picker_only_updates_the_matching_form_after_selection() {
        use picker::Target;
        let finish = |app: &mut Desktop, target, path| {
            let (sender, result) = std::sync::mpsc::channel();
            app.picker = Some(picker::Pending { target, result });
            sender.send(path).unwrap();
            app.poll_picker();
            assert!(app.picker.is_none());
        };
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("original.kdbx");
        let selected = dir.path().join("другой сейф.kdbx");
        let mut app = Desktop::new(Some(original.clone()), None);
        app.master.push_str("synthetic unsubmitted password");
        finish(&mut app, Target::Open, None);
        finish(&mut app, Target::RestoreSource, Some(selected.clone()));
        assert_eq!(Path::new(&app.path), original);
        assert!(!app.master.is_empty());
        finish(&mut app, Target::Open, Some(selected.clone()));
        assert_eq!(Path::new(&app.path), selected);
        assert!(app.master.is_empty() && app.session.is_none());
        assert!(!selected.exists());
    }

    #[cfg(windows)]
    #[test]
    fn tab_and_enter_reach_the_labelled_file_picker_without_revealing_passwords() {
        use egui::accesskit::Role;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("keyboard.kdbx");
        let mut app = Desktop::new(Some(file.clone()), None);
        app.language = Language::English;
        let demo_password = "synthetic password for access tree test";
        app.master.push_str(demo_password);
        let ctx = egui::Context::default();
        fluent::install(&ctx);
        ctx.enable_accesskit();

        let mut frame = |key| {
            let mut input = frame_input([710.0, 500.0]);
            if let Some(key) = key {
                input
                    .events
                    .extend([true, false].map(|pressed| egui::Event::Key {
                        key,
                        physical_key: Some(key),
                        pressed,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    }));
            }
            let mut action = None;
            let output = ctx.run(input, |ctx| action = app.draw(ctx));
            (output, action)
        };
        let (output, _) = frame(None);
        assert!(text_is_visible(&output, "Browse…"));
        let tree = output.platform_output.accesskit_update.unwrap();
        assert!(
            tree.nodes
                .iter()
                .any(|(_, node)| { node.role() == Role::Button && node.label() == Some("Create") })
        );
        let label_id = |caption| {
            tree.nodes
                .iter()
                .find(|(_, node)| node.role() == Role::Label && node.value() == Some(caption))
                .unwrap()
                .0
        };
        let file_label = Language::English.text(T::VaultFile);
        let path = tree
            .nodes
            .iter()
            .find(|(_, node)| {
                node.role() == Role::TextInput && node.labelled_by() == [label_id(file_label)]
            })
            .unwrap()
            .0;
        let browse_label = format!("Browse…: {file_label}");
        let browse = tree
            .nodes
            .iter()
            .find(|(_, node)| node.role() == Role::Button && node.label() == Some(&browse_label))
            .unwrap()
            .0;
        let master_label = Language::English.text(T::MasterPassword);
        assert!(tree.nodes.iter().any(|(_, node)| {
            node.role() == Role::PasswordInput && node.labelled_by() == [label_id(master_label)]
        }));
        assert!(!format!("{tree:?}").contains(demo_password));

        let mut reached_path = false;
        for _ in 0..24 {
            let (output, action) = frame(Some(egui::Key::Tab));
            assert!(action.is_none());
            if output.platform_output.accesskit_update.unwrap().focus == path {
                reached_path = true;
                break;
            }
        }
        assert!(reached_path);
        let (output, action) = frame(Some(egui::Key::Tab));
        assert!(action.is_none());
        assert_eq!(
            output.platform_output.accesskit_update.unwrap().focus,
            browse
        );
        assert!(matches!(
            frame(Some(egui::Key::Enter)).1,
            Some(Action::Browse(picker::Target::Open))
        ));
        assert!(!file.exists());
    }

    fn frame_input(size: [f32; 2]) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size.into())),
            ..Default::default()
        }
    }

    #[test]
    fn clicking_the_language_picker_retranslates_the_notice_and_persists_only_the_language() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("localized.kdbx");
        let settings = dir.path().join("prefs").join("language.txt");
        let mut app = Desktop::new(Some(vault_path.clone()), None);
        app.load_language(settings.clone());
        assert_eq!(app.language, Language::Russian);

        let password = Secret::new("synthetic localization master".into());
        Vault::create(&vault_path, &password).unwrap();
        let before = fs::read(&vault_path).unwrap();
        let now = Instant::now();
        app.master.push_str("wrong synthetic password");
        app.apply(Action::Open, now);
        assert!(app.session.is_none());
        app.master.push_str("unsubmitted synthetic input");

        let ctx = egui::Context::default();
        fluent::install(&ctx);
        let frame = |app: &mut Desktop, events| {
            let mut input = frame_input([980.0, 660.0]);
            input.events = events;
            ctx.run(input, |ctx| {
                if let Some(action) = app.draw(ctx) {
                    app.apply(action, now);
                }
            })
        };
        let switch = |app: &mut Desktop, target| {
            let view = frame(app, vec![]);
            let pos = text_bounds(&view, target)
                .expect("language button visible")
                .center();
            for pressed in [true, false] {
                frame(
                    app,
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
            frame(app, vec![egui::Event::PointerGone])
        };
        let before_frame = frame(&mut app, vec![]);
        assert!(text_is_visible(
            &before_frame,
            "Неверный мастер-пароль или недействительная база KDBX 4."
        ));
        let en = switch(&mut app, "English");
        assert!(text_is_visible(&en, "Vault settings"));
        assert!(text_is_visible(
            &en,
            "Wrong master password or invalid KDBX 4 vault."
        ));
        assert!(!text_is_visible(&en, "Параметры сейфа"));
        assert_eq!(app.master.as_str(), "unsubmitted synthetic input");
        assert_eq!(fs::read(&settings).unwrap(), b"en\n");
        assert!(fs::read(&vault_path).unwrap() == before);

        let mut restarted = Desktop::new(Some(vault_path), None);
        restarted.load_language(settings.clone());
        assert_eq!(restarted.language, Language::English);
        let ru = switch(&mut restarted, "Русский");
        assert!(text_is_visible(&ru, "Параметры сейфа"));
        assert_eq!(fs::read(settings).unwrap(), b"ru\n");
    }

    #[test]
    fn language_still_switches_when_the_preference_cannot_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("not-a-directory");
        fs::write(&file, "untouched").unwrap();
        let mut app = Desktop::new(Some(dir.path().join("demo.kdbx")), None);
        app.load_language(file.join("language.txt"));
        app.apply(Action::SetLanguage(Language::English), Instant::now());
        assert_eq!(app.language, Language::English);
        assert!(app.language_not_saved);
        assert_eq!(fs::read_to_string(file).unwrap(), "untouched");
    }

    #[test]
    fn profile_editor_saves_edits_previews_and_requires_confirmation_to_delete() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-profile.kdbx");
        let vault =
            Vault::create(&path, &Secret::new("synthetic test master password".into())).unwrap();
        let mut app = Desktop::new(Some(path.clone()), None);
        let now = Instant::now();
        app.session = Some(Session::new(vault, now));
        let session = app.session.as_mut().unwrap();
        session.tab = Tab::Profiles;
        // Both records deliberately have the same name; the editor selects by ID.
        let first = session
            .vault
            .add_secret("Bot", &Secret::new("synthetic GUI token A".into()))
            .unwrap();
        let second = session
            .vault
            .add_secret("Bot", &Secret::new("synthetic GUI token B".into()))
            .unwrap();
        session.vault.save().unwrap();
        app.apply(Action::NewProfile, now);
        let ProfileScreen::Editor(form) = &mut app.session.as_mut().unwrap().profiles else {
            panic!("profile editor not open");
        };
        form.name = "my-bot".into();
        form.program = env::current_exe().unwrap().to_string_lossy().into_owned();
        form.directory = dir.path().to_string_lossy().into_owned();
        form.args = vec!["with spaces".into(), String::new()];
        form.grants[0].variable = "BOT_TOKEN".into();
        form.grants[0].entry = Some(second);
        app.apply(Action::SaveProfile, now);
        assert!(matches!(
            app.session.as_ref().unwrap().profiles,
            ProfileScreen::List
        ));
        assert!(app.children.is_empty());
        let ctx = egui::Context::default();
        fluent::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(710.0, 500.0),
            )),
            ..Default::default()
        };
        for (language, labels) in [
            (Language::Russian, ["Предпросмотр", "Изменить", "Удалить…"]),
            (Language::English, ["Preview", "Edit", "Delete…"]),
        ] {
            app.language = language;
            let output = ctx.run(input.clone(), |ctx| {
                app.draw(ctx);
            });
            for label in labels {
                assert!(text_is_visible(&output, label), "missing {label}");
            }
        }
        app.apply(Action::Review("my-bot".into()), now);
        let preview = &app
            .session
            .as_ref()
            .unwrap()
            .approval
            .as_ref()
            .unwrap()
            .view;
        assert_eq!(preview.grants[0].entry, second);
        assert_eq!(preview.args, ["with spaces", ""]);
        assert!(app.children.is_empty());
        let output = ctx.run(frame_input([980.0, 660.0]), |ctx| {
            app.draw(ctx);
        });
        for label in [
            "my-bot",
            "Allowed secrets",
            "BOT_TOKEN ← \"Bot\"",
            "Approve and run",
        ] {
            assert!(text_is_visible(&output, label), "missing {label}");
        }
        assert!(!format!("{:?}", output.shapes).contains("synthetic GUI token B"));
        app.apply(Action::CancelApproval, now);
        app.apply(Action::EditProfile("my-bot".into()), now);
        let output = ctx.run(input.clone(), |ctx| {
            app.draw(ctx);
        });
        assert!(text_is_visible(&output, "Launch command"));
        assert!(text_is_visible(&output, "Pass name"));
        let ProfileScreen::Editor(form) = &mut app.session.as_mut().unwrap().profiles else {
            panic!("profile editor not open");
        };
        form.name = "renamed-bot".into();
        form.grants[0].entry = Some(first);
        app.apply(Action::SaveProfile, now);

        app.apply(Action::ReviewDelete("renamed-bot".into()), now);
        let output = ctx.run(input, |ctx| {
            app.draw(ctx);
        });
        assert!(text_is_visible(&output, "Delete “renamed-bot”?"));
        app.apply(Action::CancelProfile, now);
        app.apply(Action::DeleteProfile, now);
        let saved =
            Vault::open(&path, &Secret::new("synthetic test master password".into())).unwrap();
        assert!(saved.profile_spec("my-bot").is_err());
        assert_eq!(
            saved.profile_plan("renamed-bot").unwrap().grants()[0].entry,
            first
        );
        app.apply(Action::ReviewDelete("renamed-bot".into()), now);
        app.apply(Action::DeleteProfile, now);
        let saved =
            Vault::open(&path, &Secret::new("synthetic test master password".into())).unwrap();
        assert!(saved.profiles().unwrap().is_empty());
        assert_eq!(saved.entries().len(), 2);
        assert!(app.children.is_empty());
    }

    #[test]
    fn fluent_pages_fit_the_minimum_size_in_both_languages_and_themes() {
        let ctx = egui::Context::default();
        fluent::install(&ctx);
        let dir = tempfile::tempdir().unwrap();
        let mut app = Desktop::new(Some(dir.path().join("layout-test.kdbx")), None);
        let frame = |app: &mut Desktop| {
            ctx.run(frame_input([710.0, 500.0]), |ctx| {
                app.draw(ctx);
            })
        };
        for language in Language::ALL {
            app.language = language;
            for theme in [egui::Theme::Dark, egui::Theme::Light] {
                ctx.set_theme(theme);
                for (mode, field) in [
                    (LockedMode::Open, T::MasterPassword),
                    (LockedMode::Create, T::RepeatMaster),
                    (LockedMode::Restore, T::BackupMaster),
                    (LockedMode::ChangePassword, T::RepeatNew),
                ] {
                    app.locked_mode = mode;
                    let output = frame(&mut app);
                    for label in [
                        "DevVault",
                        "Русский",
                        "English",
                        language.text(T::Offline),
                        language.text(T::VaultSettings),
                        language.text(field),
                    ] {
                        assert!(
                            text_is_visible(&output, label),
                            "missing or clipped {label} in {theme:?}"
                        );
                    }
                }
            }
        }
        app.locked_mode = LockedMode::Create;
        app.master.push_str("synthetic test master password");
        app.confirmation.push_str("synthetic test master password");
        app.apply(Action::Open, Instant::now());
        for language in Language::ALL {
            app.language = language;
            for theme in [egui::Theme::Dark, egui::Theme::Light] {
                ctx.set_theme(theme);
                for (tab, label) in [
                    (Tab::Entries, T::NoEntries),
                    (Tab::Profiles, T::NoPasses),
                    (Tab::Backups, T::NewBackup),
                ] {
                    app.session.as_mut().unwrap().tab = tab;
                    let output = frame(&mut app);
                    let label = language.text(label);
                    assert!(
                        text_is_visible(&output, label),
                        "missing or clipped {label} in {theme:?}"
                    );
                    assert!(text_is_visible(&output, language.text(T::LockVault)));
                }
            }
        }
    }

    #[test]
    fn lock_drops_the_open_session_and_password_inputs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-test.kdbx");
        let mut app = Desktop::new(Some(path), None);
        app.locked_mode = LockedMode::Create;
        app.master.push_str("synthetic test master password");
        app.confirmation.push_str("synthetic test master password");
        let start = Instant::now();
        app.apply(Action::Open, start);
        assert!(app.session.is_some());
        assert!(app.master.is_empty() && app.confirmation.is_empty());
        app.apply(Action::NewEntry, start);
        app.session
            .as_mut()
            .unwrap()
            .entry_editor
            .as_mut()
            .unwrap()
            .value
            .push_str("unsaved synthetic secret");
        app.tick(&egui::Context::default(), start + session::IDLE_TIMEOUT);
        assert!(app.session.is_none());
    }

    #[test]
    fn both_window_states_render_without_a_desktop_session() {
        let ctx = egui::Context::default();
        fluent::install(&ctx);
        let dir = tempfile::tempdir().unwrap();
        let mut app = Desktop::new(Some(dir.path().join("gui-test.kdbx")), None);
        app.master.push_str("synthetic test master password");
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            app.draw(ctx);
        });
        assert!(!output.shapes.is_empty());
        assert!(!format!("{:?}", output.shapes).contains("synthetic test master password"));
        app.locked_mode = LockedMode::Create;
        app.confirmation.push_str("synthetic test master password");
        app.apply(Action::Open, Instant::now());
        assert!(app.session.is_some());
        let output = ctx.run(egui::RawInput::default(), |ctx| {
            app.draw(ctx);
        });
        assert!(!output.shapes.is_empty());
    }

    #[test]
    fn backup_and_restore_ui_actions_keep_the_original_and_open_the_recovered_vault() {
        let start = Instant::now();
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("gui-original.kdbx");
        let backup = dir.path().join("gui-backup.kdbx");
        let restored = dir.path().join("gui-restored.kdbx");
        let mut app = Desktop::new(Some(original.clone()), None);
        app.locked_mode = LockedMode::Create;
        app.master.push_str("synthetic backup master password");
        app.confirmation
            .push_str("synthetic backup master password");
        app.apply(Action::Open, start);

        app.apply(Action::NewEntry, start);
        let draft = app.session.as_mut().unwrap().entry_editor.as_mut().unwrap();
        draft.title = "Test token".into();
        draft.value.push_str("synthetic backup-only value");
        app.apply(Action::SaveEntry, start);
        let saved = fs::read(&original).unwrap();
        app.session.as_mut().unwrap().backup_to = backup.to_string_lossy().into_owned();
        app.apply(Action::Backup, start);
        assert!(fs::read(&backup).unwrap() == saved);

        app.apply(Action::Lock, start);
        app.locked_mode = LockedMode::Restore;
        app.restore_from = backup.to_string_lossy().into_owned();
        app.restore_to = restored.to_string_lossy().into_owned();
        app.master.push_str("wrong synthetic backup password");
        app.apply(Action::Open, start);
        assert!(app.session.is_none() && !restored.exists());
        app.master.push_str("synthetic backup master password");
        app.apply(Action::Open, start);
        let session = app.session.as_ref().unwrap();
        assert_eq!(session.vault.entries()[0].title, "Test token");
        assert_eq!(Path::new(&app.path), restored);
        assert!(fs::read(&original).unwrap() == saved);
        assert!(fs::read(&backup).unwrap() == saved);
        assert!(fs::read(&restored).unwrap() == saved);
    }

    #[test]
    fn change_password_form_rejects_mismatch_clears_inputs_then_opens_rekeyed_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-rekey.kdbx");
        let old = "synthetic gui original password";
        let new = "synthetic gui replacement password";
        Vault::create(&path, &Secret::new(old.into())).unwrap();
        let before = fs::read(&path).unwrap();
        let mut app = Desktop::new(Some(path.clone()), None);
        app.locked_mode = LockedMode::ChangePassword;
        for repeat in ["mismatch", new] {
            app.master.push_str(old);
            app.new_master.push_str(new);
            app.confirmation.push_str(repeat);
            app.apply(Action::Open, Instant::now());
            assert!(
                app.master.is_empty() && app.new_master.is_empty() && app.confirmation.is_empty()
            );
            if repeat != new {
                assert!(app.session.is_none());
                assert!(before == fs::read(&path).unwrap());
            }
        }
        assert!(app.session.is_some());
        assert!(Vault::open(path, &Secret::new(new.into())).is_ok());
    }

    #[test]
    fn editing_a_record_hides_values_and_cancel_drops_the_draft() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui-entry.kdbx");
        let password = Secret::new("synthetic entry master password".into());
        let old_secret = "synthetic-old-value-9153";
        let new_secret = "synthetic-new-value-0315";
        let mut vault = Vault::create(&path, &password).unwrap();
        let title = "Тестовая запись";
        let id = vault
            .add_secret(title, &Secret::new(old_secret.into()))
            .unwrap();
        vault.save().unwrap();

        let now = Instant::now();
        let mut app = Desktop::new(Some(path.clone()), None);
        app.session = Some(Session::new(vault, now));
        app.apply(Action::EditEntry(id), now);
        let draft = app.session.as_mut().unwrap().entry_editor.as_mut().unwrap();
        assert_eq!(draft.title, title);
        assert!(draft.value.is_empty() && !draft.replace_value);
        draft.replace_value = true;
        draft.value.push_str(new_secret);

        let ctx = egui::Context::default();
        fluent::install(&ctx);
        for (language, save_label) in [
            (Language::Russian, "Сохранить запись"),
            (Language::English, "Save entry"),
        ] {
            app.language = language;
            for theme in [egui::Theme::Dark, egui::Theme::Light] {
                ctx.set_theme(theme);
                let output = ctx.run(frame_input([710.0, 500.0]), |ctx| {
                    app.draw(ctx);
                });
                assert!(text_is_visible(&output, save_label));
                assert!(text_is_visible(&output, title));
                assert!(text_is_visible(&output, language.text(T::CurrentValue)));
                let shapes = format!("{:?}", output.shapes);
                assert!(!shapes.contains(old_secret) && !shapes.contains(new_secret));
            }
        }
        app.apply(Action::CancelEntry, now);
        let session = app.session.as_ref().unwrap();
        assert!(session.entry_editor.is_none());
        assert!(
            session
                .vault
                .secret(id)
                .is_some_and(|value| value.expose_secret() == old_secret)
        );
        app.apply(Action::EditEntry(id), now);
        let draft = app.session.as_mut().unwrap().entry_editor.as_mut().unwrap();
        draft.title = "Renamed record".into();
        draft.replace_value = true;
        draft.value.push_str(new_secret);
        app.apply(Action::SaveEntry, now);
        let saved = Vault::open(&path, &password).unwrap();
        assert_eq!(saved.entry_summary(id).unwrap().title, "Renamed record");
        assert!(
            saved
                .secret(id)
                .is_some_and(|value| value.expose_secret() == new_secret)
        );
        assert!(app.session.as_ref().unwrap().entry_editor.is_none());
    }
}

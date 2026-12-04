use std::io;

use devvault::{VaultError, launch::LaunchError, profile::ProfileError};

use super::{
    i18n::{Language, Text as T},
    session::ApprovalError,
};

// Keep message keys and typed errors in UI state, not pretranslated strings:
// changing the language also changes the notice currently on screen.
pub enum Notice {
    Info(T),
    Error(Problem),
    Failed(T, Problem),
}

impl Notice {
    pub fn render(&self, language: Language) -> (String, bool) {
        match self {
            Self::Info(key) => (language.text(*key).into(), false),
            Self::Error(error) => (error.render(language), true),
            Self::Failed(key, error) => (
                format!("{}\n{}", language.text(*key), error.render(language)),
                true,
            ),
        }
    }
}

#[derive(Debug)]
pub enum Problem {
    Text(T),
    Vault(VaultError),
    Profile(ProfileError),
    Approval(ApprovalError),
}

impl From<VaultError> for Problem {
    fn from(error: VaultError) -> Self {
        Self::Vault(error)
    }
}

impl Problem {
    pub fn render(&self, language: Language) -> String {
        match self {
            Self::Text(key) => language.text(*key).into(),
            Self::Vault(error) => vault_error(language, error),
            Self::Profile(error) => profile_error(language, error),
            Self::Approval(ApprovalError::Changed) => language.text(T::ApprovalChanged).into(),
            Self::Approval(ApprovalError::Vault(error)) => vault_error(language, error),
            Self::Approval(ApprovalError::Profile(error)) => profile_error(language, error),
            Self::Approval(ApprovalError::Launch(error)) => launch_error(language, error),
        }
    }
}

fn vault_error(language: Language, error: &VaultError) -> String {
    let key = match error {
        VaultError::WeakPassword => T::WeakPassword,
        VaultError::SamePassword => T::SamePassword,
        VaultError::InvalidPath => T::InvalidVaultPath,
        VaultError::AlreadyExists => T::VaultExists,
        VaultError::Busy => T::VaultBusy,
        VaultError::ChangedOnDisk => T::VaultChanged,
        VaultError::TooLarge => T::VaultTooLarge,
        VaultError::CannotUnlock => T::BadPasswordOrVault,
        VaultError::CannotEncode => T::CannotEncode,
        VaultError::InvalidEntry => T::InvalidEntry,
        VaultError::MissingEntry => T::MissingEntry,
        VaultError::Io(error) => return io_error(language, T::VaultIo, error),
    };
    language.text(key).into()
}

fn profile_error(language: Language, error: &ProfileError) -> String {
    let key = match error {
        ProfileError::InvalidName => T::InvalidPassName,
        ProfileError::AlreadyExists => T::PassExists,
        ProfileError::NotFound => T::PassNotFound,
        ProfileError::InvalidData | ProfileError::UnsupportedFormat => T::InvalidPassData,
        ProfileError::Capacity => T::PassLimit,
        ProfileError::NonUnicode => T::UnicodeRequired,
        ProfileError::Launch(error) => return launch_error(language, error),
    };
    language.text(key).into()
}

fn launch_error(language: Language, error: &LaunchError) -> String {
    let key = match error {
        LaunchError::NoGrants => T::NoGrants,
        LaunchError::RelativePath => T::AbsolutePaths,
        LaunchError::InvalidProgram => T::InvalidProgram,
        LaunchError::InvalidDirectory => T::InvalidDirectory,
        LaunchError::InvalidArguments => T::InvalidArguments,
        LaunchError::InvalidVariable => T::InvalidVariable,
        LaunchError::ReservedVariable => T::ReservedVariable,
        LaunchError::HostEnvironmentUnsupported => T::EnvironmentWindowsOnly,
        LaunchError::HostVariableMissing(name) => {
            return match language {
                Language::Russian => format!("Системная переменная {name} не задана."),
                Language::English => format!("Host variable {name} is not set."),
            };
        }
        LaunchError::HostVariableConflict(name) => {
            return match language {
                Language::Russian => format!("Переменная {name} уже выдаётся из сейфа."),
                Language::English => format!("{name} is already granted from the vault."),
            };
        }
        LaunchError::MissingEntry(_) => T::MissingGrantEntry,
        LaunchError::DuplicateVariable(name) => {
            return match language {
                Language::Russian => format!("Переменная {name} указана дважды."),
                Language::English => format!("The variable {name} is listed twice."),
            };
        }
        LaunchError::InvalidSecret(name) => {
            return match language {
                Language::Russian => format!("В записи нет пригодного значения для {name}."),
                Language::English => format!("The entry has no usable value for {name}."),
            };
        }
        LaunchError::Io(error) => return io_error(language, T::LaunchIo, error),
        LaunchError::Vault(error) => return vault_error(language, error),
    };
    language.text(key).into()
}

fn io_error(language: Language, context: T, error: &io::Error) -> String {
    use io::ErrorKind as Kind;
    let reason = match error.kind() {
        Kind::NotFound => T::IoNotFound,
        Kind::PermissionDenied => T::IoPermission,
        Kind::AlreadyExists => T::IoExists,
        Kind::NotADirectory => T::IoNotDirectory,
        Kind::InvalidInput | Kind::InvalidData => T::IoInvalid,
        _ => T::IoOther,
    };
    // Don't mix in prose in the OS locale. Keep its numeric code for diagnosis.
    let mut result = format!("{}: {}", language.text(context), language.text(reason));
    if let Some(code) = error.raw_os_error() {
        result.push_str(&format!(" ({} {code})", language.text(T::OsCode)));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_errors_follow_the_ui_language_even_for_os_failures() {
        let notice = Notice::Failed(
            T::PreviewFailed,
            Problem::Approval(ApprovalError::Launch(LaunchError::Io(
                io::Error::from_raw_os_error(2),
            ))),
        );
        let (en, is_error) = notice.render(Language::English);
        assert!(is_error);
        assert_eq!(
            en,
            "Preview unavailable.\nCould not open the program or working folder: file or folder not found (OS code 2)"
        );
        let (ru, _) = notice.render(Language::Russian);
        assert!(ru.starts_with("Предпросмотр недоступен.\n"));
        assert!(ru.ends_with("(код ОС 2)"));

        let problem = Problem::Profile(ProfileError::Launch(LaunchError::DuplicateVariable(
            "BOT_TOKEN".into(),
        )));
        assert_eq!(
            problem.render(Language::English),
            "The variable BOT_TOKEN is listed twice."
        );
        assert_eq!(
            problem.render(Language::Russian),
            "Переменная BOT_TOKEN указана дважды."
        );
    }
}

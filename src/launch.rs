//! Preview and start explicitly authorized local programs.

use std::{
    collections::HashSet,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::{Child, Command},
    str::FromStr,
};

use thiserror::Error;

use crate::{EntryId, Vault, VaultError};

#[derive(Debug, Clone)]
pub struct Grant {
    pub variable: String,
    pub entry: EntryId,
}

/// Optional Windows settings for one approved run. Not stored in a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostVariable {
    Path,
    UserProfile,
    AppData,
    LocalAppData,
    SystemDrive,
    WinDir,
    ComSpec,
}

impl HostVariable {
    pub const ALL: [Self; 7] = [
        Self::Path,
        Self::UserProfile,
        Self::AppData,
        Self::LocalAppData,
        Self::SystemDrive,
        Self::WinDir,
        Self::ComSpec,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Path => "PATH",
            Self::UserProfile => "USERPROFILE",
            Self::AppData => "APPDATA",
            Self::LocalAppData => "LOCALAPPDATA",
            Self::SystemDrive => "SYSTEMDRIVE",
            Self::WinDir => "WINDIR",
            Self::ComSpec => "COMSPEC",
        }
    }

    pub fn available(self) -> bool {
        cfg!(windows) && self.value().is_some()
    }

    fn value(self) -> Option<OsString> {
        std::env::var_os(self.name()).filter(|value| !value.is_empty())
    }
}

impl FromStr for HostVariable {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|var| var.name().eq_ignore_ascii_case(name))
            .ok_or("use PATH, USERPROFILE, APPDATA, LOCALAPPDATA, SYSTEMDRIVE, WINDIR, or COMSPEC")
    }
}

/// Safe to display as metadata. Does not include the secret value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantPreview {
    pub variable: String,
    pub entry: EntryId,
    pub title: String,
}

#[derive(Debug, Error)]
pub enum LaunchError {
    #[error("choose at least one entry to grant")]
    NoGrants,
    #[error("use explicit absolute paths for the program and working directory")]
    RelativePath,
    #[error("program is not a regular executable file")]
    InvalidProgram,
    #[error("working directory is not a directory")]
    InvalidDirectory,
    #[error("program arguments must not contain NUL characters")]
    InvalidArguments,
    #[error("variable names must match [A-Z_][A-Z0-9_]*, up to 128 characters")]
    InvalidVariable,
    #[error("SYSTEMROOT is reserved by DevVault")]
    ReservedVariable,
    #[error("variable {0} was granted more than once")]
    DuplicateVariable(String),
    #[error("no vault entry found for {0} (missing or in the recycle bin)")]
    MissingEntry(EntryId),
    #[error("the vault entry for {0} does not contain a usable secret")]
    InvalidSecret(String),
    #[error("optional host variables are only supported on Windows")]
    HostEnvironmentUnsupported,
    #[error("host variable {0} is not set")]
    HostVariableMissing(&'static str),
    #[error("host variable {0} conflicts with an approved vault grant")]
    HostVariableConflict(&'static str),
    #[error("launch I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error(transparent)]
    Vault(#[from] VaultError),
}

/// Validated paths and grants, bound to one immutable unlocked vault.
/// Constructing or viewing this plan never starts the command.
pub struct LaunchPlan<'a> {
    vault: &'a Vault,
    program: PathBuf,
    directory: PathBuf,
    args: Vec<OsString>,
    grants: Vec<GrantPreview>,
    inherited: Vec<(&'static str, OsString)>,
}

impl<'a> LaunchPlan<'a> {
    pub fn new(
        vault: &'a Vault,
        program: &Path,
        directory: &Path,
        args: Vec<OsString>,
        grants: Vec<Grant>,
    ) -> Result<Self, LaunchError> {
        if !program.is_absolute() || !directory.is_absolute() {
            return Err(LaunchError::RelativePath);
        }
        if grants.is_empty() {
            return Err(LaunchError::NoGrants);
        }
        let program = program.canonicalize()?;
        let directory = directory.canonicalize()?;
        if !program.metadata()?.is_file() {
            return Err(LaunchError::InvalidProgram);
        }
        // Rust on Windows can invoke cmd.exe for batch files. Restrict the
        // direct launch target to .exe so this never happens implicitly.
        if cfg!(windows)
            && !program
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err(LaunchError::InvalidProgram);
        }
        if !directory.metadata()?.is_dir() {
            return Err(LaunchError::InvalidDirectory);
        }
        if args.iter().any(|arg| arg.as_encoded_bytes().contains(&0)) {
            return Err(LaunchError::InvalidArguments);
        }

        let mut seen = HashSet::new();
        let mut previews = Vec::with_capacity(grants.len());
        for Grant { variable, entry } in grants {
            if !valid_variable(&variable) {
                return Err(LaunchError::InvalidVariable);
            }
            if variable == "SYSTEMROOT" {
                return Err(LaunchError::ReservedVariable);
            }
            if !seen.insert(variable.clone()) {
                return Err(LaunchError::DuplicateVariable(variable));
            }
            let record = vault
                .active_entry(entry)
                .ok_or(LaunchError::MissingEntry(entry))?;
            if !record
                .get_password()
                .is_some_and(|value| !value.is_empty() && !value.contains('\0'))
            {
                return Err(LaunchError::InvalidSecret(variable));
            }
            previews.push(GrantPreview {
                variable,
                entry,
                title: record.get_title().unwrap_or("").to_owned(),
            });
        }

        #[cfg(windows)]
        let inherited = windows_environment(&seen, |name| std::env::var_os(name));
        #[cfg(not(windows))]
        let inherited = Vec::new();
        Ok(Self {
            vault,
            program,
            directory,
            args,
            grants: previews,
            inherited,
        })
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn args(&self) -> &[OsString] {
        &self.args
    }

    pub fn grants(&self) -> &[GrantPreview] {
        &self.grants
    }

    pub fn inherited_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.inherited.iter().map(|&(name, _)| name)
    }

    /// Extend the scoped environment using an explicit allowlist for this run.
    /// Never overrides an entry grant or copies arbitrary parent variables.
    pub fn with_host_environment(mut self, selected: &[HostVariable]) -> Result<Self, LaunchError> {
        if !cfg!(windows) && !selected.is_empty() {
            return Err(LaunchError::HostEnvironmentUnsupported);
        }
        for var in HostVariable::ALL
            .into_iter()
            .filter(|var| selected.contains(var))
        {
            let name = var.name();
            if self.grants.iter().any(|grant| grant.variable == name) {
                return Err(LaunchError::HostVariableConflict(name));
            }
            if !self
                .inherited
                .iter()
                .any(|&(inherited, _)| inherited == name)
            {
                let value = var.value().ok_or(LaunchError::HostVariableMissing(name))?;
                self.inherited.push((name, value));
            }
        }
        Ok(self)
    }

    /// Call after explicit user approval. Does not set the process's global
    /// environment or use an intermediary shell.
    ///
    /// The child may read, log or forward all granted values. This is not a sandbox.
    pub fn spawn(self) -> Result<Child, LaunchError> {
        self.vault.check_unchanged()?;
        let mut command = Command::new(&self.program);
        command
            .current_dir(&self.directory)
            .args(&self.args)
            .env_clear();
        command.envs(self.inherited);
        for grant in self.grants {
            let record = self
                .vault
                .active_entry(grant.entry)
                .ok_or(LaunchError::MissingEntry(grant.entry))?;
            let value = record
                .get_password()
                .ok_or_else(|| LaunchError::InvalidSecret(grant.variable.clone()))?;
            command.env(grant.variable, value);
        }
        Ok(command.spawn()?)
    }
}

fn valid_variable(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes
            .next()
            .is_some_and(|c| c.is_ascii_uppercase() || c == b'_')
        && bytes.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

#[cfg(windows)]
fn windows_environment(
    grants: &HashSet<String>,
    read: impl Fn(&str) -> Option<OsString>,
) -> Vec<(&'static str, OsString)> {
    const TEMP_NAMES: [&str; 2] = ["TMP", "TEMP"];
    let mut inherited = Vec::with_capacity(3);
    if let Some(root) = read("SystemRoot") {
        inherited.push(("SystemRoot", root));
    }
    // TMP takes precedence over TEMP in Windows APIs. If a pass already
    // grants either name, adding the other could change its effective path.
    if TEMP_NAMES.iter().any(|name| grants.contains(*name)) {
        return inherited;
    }
    // Forward only the configured absolute paths. Preview must not probe
    // these paths on disk (a configured folder could live on a share).
    let folders = TEMP_NAMES.map(|name| read(name).filter(|value| Path::new(value).is_absolute()));
    if let Some(fallback) = folders.iter().find_map(Option::as_ref) {
        for (name, folder) in TEMP_NAMES.into_iter().zip(&folders) {
            inherited.push((name, folder.as_ref().unwrap_or(fallback).clone()));
        }
    }
    inherited
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_environment_only_reads_the_allowlist_and_respects_grants() {
        let root = r"C:\Windows";
        let scratch = r"C:\Synthetic Temp";
        let read = |name: &str| match name {
            "SystemRoot" => Some(root.into()),
            "TMP" => Some("relative-path".into()),
            "TEMP" => Some(scratch.into()),
            _ => panic!("unexpected environment lookup: {name}"),
        };
        assert_eq!(
            windows_environment(&HashSet::new(), read),
            [
                ("SystemRoot", OsString::from(root)),
                ("TMP", OsString::from(scratch)),
                ("TEMP", OsString::from(scratch)),
            ],
        );
        for name in ["TMP", "TEMP"] {
            let explicit = HashSet::from([name.to_owned()]);
            assert_eq!(
                windows_environment(&explicit, |var| {
                    assert_eq!(var, "SystemRoot");
                    read(var)
                }),
                [("SystemRoot", OsString::from(root))],
            );
        }
        assert_eq!(
            windows_environment(&HashSet::new(), |name| read(name)
                .filter(|_| name != "TEMP")),
            [("SystemRoot", OsString::from(root))],
        );
    }
}

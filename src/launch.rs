//! Preview and start explicitly authorized local programs.

use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::{Child, Command},
};

use thiserror::Error;

use crate::{EntryId, Vault, VaultError};

#[derive(Debug, Clone)]
pub struct Grant {
    pub variable: String,
    pub entry: EntryId,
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

        let mut inherited = Vec::new();
        if cfg!(windows)
            && let Some(root) = env::var_os("SystemRoot")
        {
            inherited.push(("SystemRoot", root));
        }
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

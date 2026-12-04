//! Offline KDBX storage for DevVault. Only open vault files you trust.

#![forbid(unsafe_code)]

mod kdbx;
pub mod launch;
pub mod profile;

use std::{
    ffi::OsString,
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub use keepass::db::EntryId;
use keepass::{
    Database, DatabaseKey, DatabaseVersion,
    config::{DatabaseConfig, KdfConfig},
    db::{EntryRef, Times, fields},
};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_VAULT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SECRET_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("new master passwords must contain at least 15 characters")]
    WeakPassword,
    #[error("the new master password must differ from the current password")]
    SamePassword,
    #[error("expected a regular .kdbx file in an existing directory")]
    InvalidPath,
    #[error("a vault already exists at this path")]
    AlreadyExists,
    #[error("another DevVault writer is saving this vault")]
    Busy,
    #[error("the vault changed since it was opened; reopen it before continuing")]
    ChangedOnDisk,
    #[error("the vault exceeds 16 MiB")]
    TooLarge,
    #[error("wrong master password or invalid KDBX 4 vault")]
    CannotUnlock,
    #[error("could not encode the encrypted vault")]
    CannotEncode,
    #[error("expected a nonempty title and a nonempty secret within size limits")]
    InvalidEntry,
    #[error("the vault entry is missing or in the recycle bin")]
    MissingEntry,
    #[error("vault I/O failed: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: EntryId,
    pub title: String,
}

/// Only expose the value when needed, with no implicit formatting or logging.
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(value: String) -> Self {
        Self(Zeroizing::new(value))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([REDACTED])")
    }
}

/// An unlocked vault bound to one path. Dropping it closes the session.
///
/// The backing library holds unlocked records in memory. This is not a defense
/// against malware or a debugger with access to the running process.
pub struct Vault {
    path: PathBuf,
    db: Database,
    key: DatabaseKey,
    persisted: [u8; 32],
}

impl Vault {
    /// Create a new vault without overwriting an existing file.
    pub fn create(path: impl AsRef<Path>, password: &Secret) -> Result<Self, VaultError> {
        validate_master(password)?;
        let password = password.expose_secret();
        let path = vault_path(path.as_ref())?;
        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Argon2id {
            iterations: 3,
            memory: 64 * 1024 * 1024,
            parallelism: 4,
            version: argon2::Version::Version13,
        };
        let mut db = Database::with_config(config);
        db.root_mut().name = "DevVault".into();
        let key = DatabaseKey::new().with_password(password);
        let bytes = encode(&db, &key)?;
        write_new_vault(&path, &bytes)?;

        Ok(Self {
            path,
            db,
            key,
            persisted: fingerprint(&bytes),
        })
    }

    /// Unlock an existing KDBX 4 vault from a trusted path.
    pub fn open(path: impl AsRef<Path>, password: &Secret) -> Result<Self, VaultError> {
        let path = vault_path(path.as_ref())?;
        let bytes = read_vault(&path)?;
        Self::from_encrypted(path, &bytes, password)
    }

    /// Write the last saved encrypted snapshot to a new, non-overwriting file.
    /// No decrypted records are serialized by this operation.
    pub fn backup(&self, destination: impl AsRef<Path>) -> Result<(), VaultError> {
        let destination = vault_path(destination.as_ref())?;
        let bytes = self.read_current_snapshot()?;
        write_new_vault(&destination, &bytes)
    }

    /// Re-encrypt the authenticated database in place. Verify the new bytes
    /// before committing; an error never changes the password of the file.
    pub fn change_master_password(
        path: impl AsRef<Path>,
        current: &Secret,
        new: &Secret,
    ) -> Result<Self, VaultError> {
        validate_master(new)?;
        if current.expose_secret() == new.expose_secret() {
            return Err(VaultError::SamePassword);
        }
        let vault = Self::open(path, current)?;
        let _lock = acquire_write_lock(&vault.path)?;
        vault.check_unchanged()?;
        let bytes = encode(
            &vault.db,
            &DatabaseKey::new().with_password(new.expose_secret()),
        )?;
        let path = vault.path.clone();
        drop(vault);
        let verified = Self::from_encrypted(path, &bytes, new)?;
        replace_snapshot(&verified.path, &bytes)?;
        Ok(verified)
    }

    /// Authenticate the backup and restore its exact encrypted bytes to a new
    /// file. The source is read-only; an existing destination is never replaced.
    pub fn restore(
        backup: impl AsRef<Path>,
        destination: impl AsRef<Path>,
        password: &Secret,
    ) -> Result<Self, VaultError> {
        let bytes = read_vault(&vault_path(backup.as_ref())?)?;
        let destination = vault_path(destination.as_ref())?;
        let vault = Self::from_encrypted(destination, &bytes, password)?;
        write_new_vault(&vault.path, &bytes)?;
        Ok(vault)
    }

    fn from_encrypted(path: PathBuf, bytes: &[u8], password: &Secret) -> Result<Self, VaultError> {
        let mut header = bytes;
        if !matches!(
            Database::get_version(&mut header),
            Ok(DatabaseVersion::KDB4(_))
        ) || !kdbx::has_complete_frame(bytes)
        {
            return Err(VaultError::CannotUnlock);
        }
        let key = DatabaseKey::new().with_password(password.expose_secret());
        let db = Database::parse(bytes, key.clone()).map_err(|_| VaultError::CannotUnlock)?;

        Ok(Self {
            path,
            db,
            key,
            persisted: fingerprint(bytes),
        })
    }

    /// Add a password, token or multiline key as a protected KDBX Password field.
    /// Duplicate titles are allowed; identities are independent of titles.
    pub fn add_secret(&mut self, title: &str, secret: &Secret) -> Result<EntryId, VaultError> {
        let value = secret.expose_secret();
        validate_entry(title, Some(value))?;
        let mut root = self.db.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected(fields::TITLE, title);
        entry.set_protected(fields::PASSWORD, value);
        Ok(entry.id())
    }

    /// Rename an existing entry and optionally replace its protected value.
    /// Keeps its ID, attachments and other fields intact. DevVault doesn't
    /// add the previous secret to history. Persist the edit with `Vault::save`.
    pub fn edit_secret(
        &mut self,
        id: EntryId,
        title: &str,
        replacement: Option<&Secret>,
    ) -> Result<(), VaultError> {
        let value = replacement.map(Secret::expose_secret);
        validate_entry(title, value)?;
        if self.active_entry(id).is_none() {
            return Err(VaultError::MissingEntry);
        }
        let mut entry = self.db.entry_mut(id).ok_or(VaultError::MissingEntry)?;
        if entry.get_title() != Some(title) {
            entry.set_unprotected(fields::TITLE, title);
        }
        if let Some(value) = value {
            entry.set_protected(fields::PASSWORD, value);
        }
        entry.times.last_modification = Some(Times::now());
        Ok(())
    }

    /// Metadata for one active entry. Does not materialize the protected value.
    pub fn entry_summary(&self, id: EntryId) -> Option<EntrySummary> {
        self.active_entry(id).map(|entry| summarize(&entry))
    }

    /// Return identifiers and titles, not secret values.
    pub fn entries(&self) -> Vec<EntrySummary> {
        self.db
            .iter_all_entries()
            .filter(|entry| self.is_active(entry))
            .map(|entry| summarize(&entry))
            .collect()
    }

    pub fn secret(&self, id: EntryId) -> Option<Secret> {
        let entry = self.active_entry(id)?;
        entry.get_password().map(|value| Secret::new(value.into()))
    }

    fn active_entry(&self, id: EntryId) -> Option<EntryRef<'_>> {
        let entry = self.db.entry(id)?;
        self.is_active(&entry).then_some(entry)
    }

    fn is_active(&self, entry: &EntryRef<'_>) -> bool {
        let Some(trash) = self.db.recycle_bin() else {
            return true;
        };
        let mut group = Some(entry.parent().id());
        // An entry in a folder nested under the recycle bin is also deleted.
        // Bound the walk even if a malformed imported group graph has a cycle.
        for _ in 0..self.db.num_groups() {
            let Some(id) = group else {
                return true;
            };
            if id == trash.id() {
                return false;
            }
            let Some(parent) = self.db.group(id) else {
                return false;
            };
            group = parent.parent().map(|ancestor| ancestor.id());
        }
        group.is_none()
    }

    /// Save encrypted data through a same-directory temporary file.
    ///
    /// A sibling lock serializes DevVault writers. Do not edit the same vault
    /// simultaneously in other applications, which don't honor this lock.
    pub fn save(&mut self) -> Result<(), VaultError> {
        let _lock = acquire_write_lock(&self.path)?;
        self.check_unchanged()?;

        let bytes = encode(&self.db, &self.key)?;
        replace_snapshot(&self.path, &bytes)?;
        self.persisted = fingerprint(&bytes);
        Ok(())
    }

    /// Refuse to act on an unlocked snapshot after the file changed on disk.
    pub fn check_unchanged(&self) -> Result<(), VaultError> {
        self.read_current_snapshot().map(|_| ())
    }

    fn read_current_snapshot(&self) -> Result<Vec<u8>, VaultError> {
        let current = match read_vault(&self.path) {
            Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                return Err(VaultError::ChangedOnDisk);
            }
            other => other?,
        };
        if fingerprint(&current) != self.persisted {
            return Err(VaultError::ChangedOnDisk);
        }
        Ok(current)
    }
}

fn validate_master(password: &Secret) -> Result<(), VaultError> {
    let text = password.expose_secret();
    if text.chars().count() < 15 || text.trim().is_empty() {
        return Err(VaultError::WeakPassword);
    }
    Ok(())
}

fn replace_snapshot(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    prepare_write(path, bytes)?
        .persist(path)
        .map_err(|err| VaultError::Io(err.error))?;
    Ok(())
}

fn summarize(entry: &EntryRef<'_>) -> EntrySummary {
    EntrySummary {
        id: entry.id(),
        title: entry.get_title().unwrap_or("").to_owned(),
    }
}

fn validate_entry(title: &str, value: Option<&str>) -> Result<(), VaultError> {
    if title.trim().is_empty()
        || title.len() > 256
        || title
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{fffe}' | '\u{ffff}'))
        || value.is_some_and(|value| {
            value.is_empty() || value.len() > MAX_SECRET_BYTES || value.contains('\0')
        })
    {
        return Err(VaultError::InvalidEntry);
    }
    Ok(())
}

fn vault_path(path: &Path) -> Result<PathBuf, VaultError> {
    let name = path.file_name().ok_or(VaultError::InvalidPath)?;
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"))
    {
        return Err(VaultError::InvalidPath);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .canonicalize()?;
    Ok(parent.join(name))
}

fn read_vault(path: &Path) -> Result<Vec<u8>, VaultError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(VaultError::InvalidPath);
    }
    if meta.len() > MAX_VAULT_BYTES {
        return Err(VaultError::TooLarge);
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_VAULT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_VAULT_BYTES {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

fn acquire_write_lock(path: &Path) -> Result<File, VaultError> {
    let mut name = OsString::from(path.as_os_str());
    name.push(".lock");
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(PathBuf::from(name))?;
    lock.try_lock().map_err(|error| match error {
        std::fs::TryLockError::WouldBlock => VaultError::Busy,
        std::fs::TryLockError::Error(error) => VaultError::Io(error),
    })?;
    Ok(lock)
}

fn encode(db: &Database, key: &DatabaseKey) -> Result<Vec<u8>, VaultError> {
    let mut bytes = Vec::new();
    db.save(&mut bytes, key.clone())
        .map_err(|_| VaultError::CannotEncode)?;
    if bytes.len() as u64 > MAX_VAULT_BYTES {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

fn prepare_write(path: &Path, bytes: &[u8]) -> Result<NamedTempFile, VaultError> {
    let dir = path.parent().ok_or(VaultError::InvalidPath)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".devvault-")
        .suffix(".kdbx.tmp")
        .tempfile_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn write_new_vault(path: &Path, bytes: &[u8]) -> Result<(), VaultError> {
    prepare_write(path, bytes)?
        .persist_noclobber(path)
        .map_err(|err| {
            if err.error.kind() == io::ErrorKind::AlreadyExists {
                VaultError::AlreadyExists
            } else {
                VaultError::Io(err.error)
            }
        })?;
    Ok(())
}

fn fingerprint(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

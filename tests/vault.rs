use std::fs;

use devvault::{Secret, Vault, VaultError};
use keepass::{Database, DatabaseKey, DatabaseVersion, config::KdfConfig};
use tempfile::{TempDir, tempdir};

const MASTER: &str = "synthetic test master password";
const TITLE: &str = "Тестовый <ключ>";
const TOKEN: &str = "test-only-token-Q7CN52QX";
const MULTILINE: &str = "test key line 1\nСтрока 2 & <> 💡\n";

fn password() -> Secret {
    Secret::new(MASTER.into())
}

fn fixture() -> (TempDir, Vault) {
    let dir = tempdir().unwrap();
    let vault = Vault::create(dir.path().join("test.kdbx"), &password()).unwrap();
    (dir, vault)
}

#[test]
fn encrypted_round_trip_preserves_entries_and_ids() {
    let (dir, mut vault) = fixture();
    let path = dir.path().join("test.kdbx");
    let token_id = vault.add_secret(TITLE, &Secret::new(TOKEN.into())).unwrap();
    vault.save().unwrap();
    let key_id = vault
        .add_secret(TITLE, &Secret::new(MULTILINE.into()))
        .unwrap();
    vault.save().unwrap();
    drop(vault);

    let bytes = fs::read(&path).unwrap();
    for text in [MASTER, TOKEN, MULTILINE, TITLE] {
        assert!(
            !bytes
                .windows(text.len())
                .any(|segment| segment == text.as_bytes())
        );
    }
    let db = Database::parse(&bytes, DatabaseKey::new().with_password(MASTER)).unwrap();
    assert!(matches!(db.config.version, DatabaseVersion::KDB4(_)));
    assert!(matches!(
        db.config.kdf_config,
        KdfConfig::Argon2id {
            memory: 67_108_864,
            iterations: 3,
            parallelism: 4,
            ..
        }
    ));

    let vault = Vault::open(&path, &password()).unwrap();
    let entries = vault.entries();
    assert_eq!(entries.len(), 2);
    assert_ne!(token_id, key_id);
    assert!(
        entries
            .iter()
            .any(|entry| entry.id == token_id && entry.title == TITLE)
    );
    assert_eq!(vault.secret(token_id).unwrap().expose_secret(), TOKEN);
    assert_eq!(vault.secret(key_id).unwrap().expose_secret(), MULTILINE);
}

#[test]
fn wrong_password_and_tampered_ciphertext_are_rejected() {
    let (dir, mut vault) = fixture();
    let path = dir.path().join("test.kdbx");
    vault.add_secret(TITLE, &Secret::new(TOKEN.into())).unwrap();
    vault.save().unwrap();
    drop(vault);

    assert!(matches!(
        Vault::open(&path, &Secret::new("not the master password".into())),
        Err(VaultError::CannotUnlock)
    ));
    let mut bytes = fs::read(&path).unwrap();
    let last_payload_byte = bytes.len() - 37;
    bytes[last_payload_byte] ^= 0x01;
    fs::write(&path, bytes).unwrap();
    assert!(matches!(
        Vault::open(&path, &password()),
        Err(VaultError::CannotUnlock)
    ));
}

#[test]
fn rejects_empty_short_and_whitespace_only_master_passwords() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.kdbx");
    for value in ["", "too short", "               "] {
        assert!(matches!(
            Vault::create(&path, &Secret::new(value.into())),
            Err(VaultError::WeakPassword)
        ));
    }
    assert!(!path.exists());
}

#[test]
fn create_does_not_clobber_an_existing_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.kdbx");
    fs::write(&path, b"do not overwrite").unwrap();
    assert!(matches!(
        Vault::create(&path, &password()),
        Err(VaultError::AlreadyExists)
    ));
    assert_eq!(fs::read(path).unwrap(), b"do not overwrite");
}

#[test]
fn stale_session_cannot_overwrite_newer_save() {
    let (dir, mut current) = fixture();
    let path = dir.path().join("test.kdbx");
    let mut stale = Vault::open(&path, &password()).unwrap();
    let id = current
        .add_secret(TITLE, &Secret::new(TOKEN.into()))
        .unwrap();
    current.save().unwrap();
    assert!(matches!(stale.save(), Err(VaultError::ChangedOnDisk)));
    let reloaded = Vault::open(&path, &password()).unwrap();
    assert_eq!(reloaded.secret(id).unwrap().expose_secret(), TOKEN);
}

#[test]
fn writer_lock_prevents_a_second_save() {
    let (dir, mut vault) = fixture();
    let lock_path = dir.path().join("test.kdbx.lock");
    let held = fs::File::create(lock_path).unwrap();
    held.lock().unwrap();
    assert!(matches!(vault.save(), Err(VaultError::Busy)));
    drop(held);
    vault.save().unwrap();
}

#[test]
fn removed_vault_is_not_silently_recreated_on_save() {
    let (dir, mut vault) = fixture();
    let path = dir.path().join("test.kdbx");
    fs::remove_file(&path).unwrap();
    assert!(matches!(vault.save(), Err(VaultError::ChangedOnDisk)));
    assert!(!path.exists());
}

#[test]
fn invalid_entries_leave_the_database_unchanged_and_debug_redacts_secrets() {
    let (_dir, mut vault) = fixture();
    let valid = Secret::new(TOKEN.into());
    let empty = Secret::new(String::new());
    assert!(matches!(
        vault.add_secret(" \t", &valid),
        Err(VaultError::InvalidEntry)
    ));
    assert!(matches!(
        vault.add_secret("entry", &empty),
        Err(VaultError::InvalidEntry)
    ));
    assert_eq!(format!("{valid:?}"), "Secret([REDACTED])");
    assert!(vault.entries().is_empty());
}

#[test]
fn detects_truncated_and_oversize_databases_before_unlock() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test.kdbx");
    fs::write(&path, b"broken").unwrap();
    assert!(matches!(
        Vault::open(&path, &password()),
        Err(VaultError::CannotUnlock)
    ));
    fs::File::create(&path)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert!(matches!(
        Vault::open(&path, &password()),
        Err(VaultError::TooLarge)
    ));
}

#[test]
fn rename_keeps_the_secret_and_invalid_updates_do_not_mutate_the_record() {
    let (dir, mut vault) = fixture();
    let path = dir.path().join("test.kdbx");
    let id = vault.add_secret(TITLE, &Secret::new(TOKEN.into())).unwrap();
    let same_name = vault
        .add_secret(TITLE, &Secret::new(MULTILINE.into()))
        .unwrap();
    assert!(matches!(
        vault.edit_secret(
            id,
            "Do not apply this name",
            Some(&Secret::new(String::new()))
        ),
        Err(VaultError::InvalidEntry)
    ));
    assert!(matches!(
        vault.edit_secret(devvault::EntryId::new(), "Missing", None),
        Err(VaultError::MissingEntry)
    ));
    assert_eq!(vault.entry_summary(id).unwrap().title, TITLE);
    vault.edit_secret(id, "Renamed", None).unwrap();
    vault.save().unwrap();
    drop(vault);
    let vault = Vault::open(path, &password()).unwrap();
    assert_eq!(vault.entry_summary(id).unwrap().title, "Renamed");
    assert_eq!(vault.entry_summary(same_name).unwrap().title, TITLE);
    assert!(
        vault
            .secret(id)
            .is_some_and(|secret| secret.expose_secret() == TOKEN)
    );
    assert!(
        vault
            .secret(same_name)
            .is_some_and(|secret| secret.expose_secret() == MULTILINE)
    );
}

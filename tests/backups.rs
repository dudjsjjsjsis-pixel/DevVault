use std::{env, fs, path::Path};

use devvault::{EntryId, Secret, Vault, VaultError, launch::Grant};

const MASTER: &str = "synthetic backup master password";
const TOKEN: &str = "synthetic-backup-token-ZL9M";

fn password() -> Secret {
    Secret::new(MASTER.into())
}

fn fixture(path: &Path) -> (Vault, EntryId) {
    let mut vault = Vault::create(path, &password()).unwrap();
    let entry = vault
        .add_secret("Backup token", &Secret::new(TOKEN.into()))
        .unwrap();
    vault
        .add_profile(
            "my-bot",
            &env::current_exe().unwrap(),
            path.parent().unwrap(),
            vec!["synthetic argument".into()],
            vec![Grant {
                variable: "BOT_TOKEN".into(),
                entry,
            }],
        )
        .unwrap();
    vault.save().unwrap();
    (vault, entry)
}

#[test]
fn encrypted_backup_restores_entries_and_profiles_without_original_file() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("vault.kdbx");
    let backup = dir.path().join("copy.kdbx");
    let restored = dir.path().join("recovered.kdbx");
    let (mut vault, entry) = fixture(&original);
    let snapshot = fs::read(&original).unwrap();
    vault.backup(&backup).unwrap();
    assert!(fs::read(&backup).unwrap() == snapshot);
    assert!(
        !snapshot
            .windows(TOKEN.len())
            .any(|part| part == TOKEN.as_bytes())
    );
    let later = vault
        .add_secret(
            "Created after backup",
            &Secret::new("synthetic later secret".into()),
        )
        .unwrap();
    vault.save().unwrap();
    drop(vault);
    // All files in this test are synthetic and inside its temporary directory.
    fs::remove_file(&original).unwrap();

    let mut recovered = Vault::restore(&backup, &restored, &password()).unwrap();
    assert!(fs::read(&restored).unwrap() == snapshot);
    assert!(!original.exists());
    assert!(
        recovered
            .secret(entry)
            .is_some_and(|value| value.expose_secret() == TOKEN)
    );
    assert!(recovered.secret(later).is_none());
    assert_eq!(
        recovered.profile_plan("my-bot").unwrap().grants()[0].entry,
        entry
    );

    let new_id = recovered
        .add_secret(
            "Recovered vault change",
            &Secret::new("synthetic new value".into()),
        )
        .unwrap();
    recovered.save().unwrap();
    assert!(
        Vault::open(&restored, &password())
            .unwrap()
            .secret(new_id)
            .is_some()
    );
    assert!(fs::read(&backup).unwrap() == snapshot);
}

#[test]
fn changing_master_keeps_profiles_and_old_backups_but_invalidates_old_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("original.kdbx");
    let backup = dir.path().join("before.kdbx");
    let (mut stale, id) = fixture(&path);
    stale.backup(&backup).unwrap();
    let new = Secret::new("synthetic replacement master".into());
    let mut changed = Vault::change_master_password(&path, &password(), &new).unwrap();
    assert!(matches!(stale.save(), Err(VaultError::ChangedOnDisk)));
    assert!(matches!(
        Vault::open(&path, &password()),
        Err(VaultError::CannotUnlock)
    ));
    changed.save().unwrap();
    for vault in [
        Vault::open(path, &new).unwrap(),
        Vault::open(backup, &password()).unwrap(),
    ] {
        assert_eq!(vault.profile_plan("my-bot").unwrap().grants()[0].entry, id);
        assert!(vault.secret(id).is_some_and(|v| v.expose_secret() == TOKEN));
    }
}

#[test]
fn rejected_password_changes_leave_exact_original_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("original.kdbx");
    let _ = fixture(&path);
    let bytes = fs::read(&path).unwrap();
    let other = Secret::new("synthetic different master".into());
    for (old, new) in [
        (password(), Secret::new("short".into())),
        (password(), password()),
        (other, password()),
    ] {
        assert!(Vault::change_master_password(&path, &old, &new).is_err());
        assert!(bytes == fs::read(&path).unwrap());
    }
    let lock = fs::File::create(path.with_extension("kdbx.lock")).unwrap();
    lock.try_lock().unwrap();
    assert!(matches!(
        Vault::change_master_password(
            &path,
            &password(),
            &Secret::new("another synthetic password".into())
        ),
        Err(VaultError::Busy)
    ));
    assert!(bytes == fs::read(path).unwrap());
}

#[test]
fn backup_and_restore_never_replace_an_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("vault.kdbx");
    let backup = dir.path().join("copy.kdbx");
    let occupied = dir.path().join("existing.kdbx");
    let (vault, _) = fixture(&original);
    let before = fs::read(&original).unwrap();
    fs::write(&occupied, b"existing bytes").unwrap();
    vault.backup(&backup).unwrap();

    assert!(matches!(
        vault.backup(&original),
        Err(VaultError::AlreadyExists)
    ));
    assert!(matches!(
        vault.backup(&occupied),
        Err(VaultError::AlreadyExists)
    ));
    assert!(matches!(
        Vault::restore(&backup, &backup, &password()),
        Err(VaultError::AlreadyExists)
    ));
    assert!(matches!(
        Vault::restore(&backup, &occupied, &password()),
        Err(VaultError::AlreadyExists)
    ));
    assert_eq!(fs::read(&occupied).unwrap(), b"existing bytes");
    assert!(fs::read(&original).unwrap() == before);
    assert!(fs::read(&backup).unwrap() == before);
    assert_eq!(dir.path().read_dir().unwrap().count(), 4); // three files and the writer lock
}

#[test]
fn wrong_password_or_corruption_cannot_create_a_restored_vault() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("vault.kdbx");
    let backup = dir.path().join("copy.kdbx");
    let restored = dir.path().join("recovered.kdbx");
    let (vault, _) = fixture(&original);
    vault.backup(&backup).unwrap();
    let good = fs::read(&backup).unwrap();
    assert!(matches!(
        Vault::restore(
            &backup,
            &restored,
            &Secret::new("wrong synthetic password".into())
        ),
        Err(VaultError::CannotUnlock)
    ));
    assert!(!restored.exists());
    assert!(fs::read(&backup).unwrap() == good);

    let mut changed_payload = good.clone();
    let payload_byte = changed_payload.len() - 37;
    changed_payload[payload_byte] ^= 0x04;
    let mut with_extra_bytes = good.clone();
    with_extra_bytes.extend_from_slice(b"unexpected trailing bytes");
    for malformed in [
        changed_payload,
        good[..good.len() - 36].to_vec(),
        with_extra_bytes,
    ] {
        fs::write(&backup, &malformed).unwrap();
        assert!(matches!(
            Vault::restore(&backup, &restored, &password()),
            Err(VaultError::CannotUnlock)
        ));
        assert!(!restored.exists());
        assert!(fs::read(&backup).unwrap() == malformed);
    }
}

#[test]
fn stale_or_deleted_source_is_not_silently_backed_up() {
    let dir = tempfile::tempdir().unwrap();
    let original = dir.path().join("vault.kdbx");
    let backup = dir.path().join("copy.kdbx");
    let (mut current, _) = fixture(&original);
    let stale = Vault::open(&original, &password()).unwrap();
    current.save().unwrap();
    assert!(matches!(
        stale.backup(&backup),
        Err(VaultError::ChangedOnDisk)
    ));
    assert!(!backup.exists());
    fs::remove_file(&original).unwrap();
    assert!(matches!(
        current.backup(&backup),
        Err(VaultError::ChangedOnDisk)
    ));
    assert!(!backup.exists());
}

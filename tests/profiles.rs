use std::{env, fs, path::Path};

use devvault::{
    EntryId, Secret, Vault,
    launch::{Grant, LaunchError},
    profile::ProfileError,
};
use keepass::{Database, DatabaseKey};

const MASTER: &str = "synthetic profile master password";
const TOKEN: &str = "synthetic-profile-token-WKD43D";
const METADATA_KEY: &str = "org.devvault.project-profiles";

fn password() -> Secret {
    Secret::new(MASTER.to_owned())
}

fn grant(id: EntryId) -> Vec<Grant> {
    vec![Grant {
        variable: "BOT_TOKEN".to_owned(),
        entry: id,
    }]
}

fn add(vault: &mut Vault, name: &str, directory: &Path, id: EntryId) -> Result<(), ProfileError> {
    vault.add_profile(
        name,
        &env::current_exe().unwrap(),
        directory,
        vec!["with spaces".into(), "кавычки \" & пробел".into()],
        grant(id),
    )
}

#[test]
fn profiles_round_trip_in_encrypted_metadata_without_copying_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    let mut vault = Vault::create(&path, &password()).unwrap();
    assert!(vault.profiles().unwrap().is_empty());
    let id = vault.add_secret("Bot", &Secret::new(TOKEN.into())).unwrap();
    add(&mut vault, "z-server", temp.path(), id).unwrap();
    add(&mut vault, "my-bot", temp.path(), id).unwrap();
    vault.save().unwrap();
    drop(vault);

    let bytes = fs::read(&path).unwrap();
    for private in [TOKEN, METADATA_KEY, "my-bot", "with spaces"] {
        assert!(
            !bytes
                .windows(private.len())
                .any(|part| part == private.as_bytes())
        );
    }
    let key = DatabaseKey::new().with_password(MASTER);
    let db = Database::parse(&bytes, key).unwrap();
    assert!(db.config.public_custom_data.is_none());
    let stored = &db.meta.custom_data[METADATA_KEY].value;
    let Some(keepass::db::CustomDataValue::String(json)) = stored else {
        panic!("profile JSON lives in encrypted metadata");
    };
    assert!(!json.contains(TOKEN));
    assert!(json.contains(&id.to_string()));

    let vault = Vault::open(&path, &password()).unwrap();
    assert_eq!(
        vault
            .profiles()
            .unwrap()
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["my-bot", "z-server"]
    );
    let plan = vault.profile_plan("my-bot").unwrap();
    assert_eq!(
        plan.program(),
        env::current_exe().unwrap().canonicalize().unwrap()
    );
    assert_eq!(plan.directory(), temp.path().canonicalize().unwrap());
    assert_eq!(plan.args(), ["with spaces", "кавычки \" & пробел"]);
    assert_eq!(plan.grants()[0].entry, id);
    assert_eq!(plan.grants()[0].title, "Bot");
}

#[test]
fn duplicate_profile_is_rejected_and_removal_keeps_the_secret() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    let mut vault = Vault::create(&path, &password()).unwrap();
    let id = vault.add_secret("Bot", &Secret::new(TOKEN.into())).unwrap();

    for name in ["", "-", "a/b", "Not lowercase", "a\n"] {
        assert!(matches!(
            add(&mut vault, name, temp.path(), id),
            Err(ProfileError::InvalidName)
        ));
    }
    add(&mut vault, "bot", temp.path(), id).unwrap();
    assert!(matches!(
        add(&mut vault, "bot", temp.path(), EntryId::new()),
        Err(ProfileError::AlreadyExists)
    ));
    assert_eq!(vault.profile_plan("bot").unwrap().grants()[0].entry, id);
    vault.remove_profile("bot").unwrap();
    vault.save().unwrap();
    drop(vault);

    let vault = Vault::open(&path, &password()).unwrap();
    assert!(vault.profiles().unwrap().is_empty());
    assert!(matches!(
        vault.profile_plan("bot"),
        Err(ProfileError::NotFound)
    ));
    assert!(
        vault
            .secret(id)
            .is_some_and(|secret| secret.expose_secret() == TOKEN)
    );
}

#[test]
fn saved_profile_refuses_to_grant_a_secret_moved_to_the_recycle_bin() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    let mut vault = Vault::create(&path, &password()).unwrap();
    let id = vault.add_secret("Bot", &Secret::new(TOKEN.into())).unwrap();
    add(&mut vault, "bot", temp.path(), id).unwrap();
    vault.save().unwrap();
    drop(vault);

    let key = DatabaseKey::new().with_password(MASTER);
    let mut external = Database::parse(&fs::read(&path).unwrap(), key.clone()).unwrap();
    let mut root = external.root_mut();
    let mut trash = root.add_group();
    trash.name = "Recycle Bin".into();
    let trash_id = trash.id();
    let nested_id = trash.add_group().id();
    external.meta.recyclebin_uuid = Some(trash_id.uuid());
    external.entry_mut(id).unwrap().move_to(nested_id).unwrap();
    let mut encrypted = Vec::new();
    external.save(&mut encrypted, key).unwrap();
    fs::write(&path, encrypted).unwrap();

    let vault = Vault::open(&path, &password()).unwrap();
    assert_eq!(vault.profiles().unwrap().len(), 1);
    assert!(vault.entries().is_empty());
    assert!(vault.secret(id).is_none());
    assert!(matches!(
        vault.profile_plan("bot"),
        Err(ProfileError::Launch(LaunchError::MissingEntry(missing))) if missing == id
    ));
}

#[test]
fn unsupported_profile_schema_is_not_overwritten() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    drop(Vault::create(&path, &password()).unwrap());
    let key = DatabaseKey::new().with_password(MASTER);
    let mut external = Database::parse(&fs::read(&path).unwrap(), key.clone()).unwrap();
    external.meta.custom_data.insert(
        METADATA_KEY.into(),
        keepass::db::CustomDataItem {
            value: Some(keepass::db::CustomDataValue::String(
                r#"{"format":999,"future_field":true}"#.into(),
            )),
            last_modification_time: None,
        },
    );
    let mut encrypted = Vec::new();
    external.save(&mut encrypted, key).unwrap();
    fs::write(&path, &encrypted).unwrap();

    let mut vault = Vault::open(&path, &password()).unwrap();
    assert!(matches!(
        add(&mut vault, "bot", temp.path(), EntryId::new()),
        Err(ProfileError::UnsupportedFormat)
    ));
    assert!(matches!(
        vault.remove_profile("bot"),
        Err(ProfileError::UnsupportedFormat)
    ));
    assert_eq!(fs::read(&path).unwrap(), encrypted);
}

#[test]
fn editing_can_repair_a_missing_program_and_preserves_exact_arguments() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    let missing_program = temp.path().join("removed.exe");
    fs::write(&missing_program, b"synthetic executable path only").unwrap();
    let mut vault = Vault::create(&path, &password()).unwrap();
    let id = vault.add_secret("Bot", &Secret::new(TOKEN.into())).unwrap();
    vault
        .add_profile("old-bot", &missing_program, temp.path(), vec![], grant(id))
        .unwrap();
    vault.save().unwrap();
    fs::remove_file(missing_program).unwrap();
    assert!(vault.profile_plan("old-bot").is_err());

    let mut edit = vault.profile_spec("old-bot").unwrap();
    edit.name = "repaired-bot".into();
    edit.program = env::current_exe().unwrap();
    edit.args = vec![
        "".into(),
        "  with spaces  ".into(),
        "a\nb".into(),
        "\"literal\"".into(),
    ];
    vault.update_profile("old-bot", edit).unwrap();
    vault.save().unwrap();
    drop(vault);

    let vault = Vault::open(&path, &password()).unwrap();
    assert!(matches!(
        vault.profile_spec("old-bot"),
        Err(ProfileError::NotFound)
    ));
    let plan = vault.profile_plan("repaired-bot").unwrap();
    assert_eq!(plan.args(), ["", "  with spaces  ", "a\nb", "\"literal\""]);
    assert_eq!(plan.grants()[0].entry, id);
}

#[test]
fn invalid_edit_or_duplicate_rename_leaves_the_original_profile_intact() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("test.kdbx");
    let mut vault = Vault::create(&path, &password()).unwrap();
    let id = vault.add_secret("Bot", &Secret::new(TOKEN.into())).unwrap();
    add(&mut vault, "first", temp.path(), id).unwrap();
    add(&mut vault, "second", temp.path(), id).unwrap();
    vault.save().unwrap();
    let before = fs::read(&path).unwrap();

    let mut edit = vault.profile_spec("first").unwrap();
    edit.name = "second".into();
    assert!(matches!(
        vault.update_profile("first", edit),
        Err(ProfileError::AlreadyExists)
    ));
    let mut edit = vault.profile_spec("first").unwrap();
    edit.grants[0].entry = EntryId::new();
    assert!(matches!(
        vault.update_profile("first", edit),
        Err(ProfileError::Launch(LaunchError::MissingEntry(_)))
    ));
    assert_eq!(vault.profile_plan("first").unwrap().grants()[0].entry, id);
    assert_eq!(vault.profiles().unwrap().len(), 2);
    assert_eq!(fs::read(path).unwrap(), before);
}

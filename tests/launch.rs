use std::{env, fs, path::Path};

use devvault::{
    EntryId, Secret, Vault,
    launch::{Grant, LaunchError, LaunchPlan},
};
use tempfile::TempDir;

const MASTER: &str = "synthetic launch test master password";
const TOKEN: &str = "synthetic-token-9q37";
const ROTATED: &str = "synthetic-rotated-token-8024";
const DATABASE: &str = "synthetic database address with spaces";
const UNUSED: &str = "synthetic not granted value";
const PROBE_MARKER: &str = "--skip=__devvault_child_test_marker__";
const ROTATED_MARKER: &str = "--skip=__devvault_rotated_value_marker__";

fn fixture() -> (TempDir, Vault, [EntryId; 3]) {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("test.kdbx");
    let password = Secret::new(MASTER.into());
    let mut vault = Vault::create(&db_path, &password).unwrap();
    let ids = [
        vault
            .add_secret("Bot token", &Secret::new(TOKEN.into()))
            .unwrap(),
        vault
            .add_secret("Database URL", &Secret::new(DATABASE.into()))
            .unwrap(),
        vault
            .add_secret("Unused credential", &Secret::new(UNUSED.into()))
            .unwrap(),
    ];
    vault.save().unwrap();
    drop(vault);
    (dir, Vault::open(&db_path, &password).unwrap(), ids)
}

fn grant(variable: &str, entry: EntryId) -> Grant {
    Grant {
        variable: variable.into(),
        entry,
    }
}

#[test]
fn preview_is_inert_and_child_gets_only_the_approved_values() {
    let (dir, vault, [token, database, _unused]) = fixture();
    let cwd = dir.path().join("Project with spaces");
    fs::create_dir(&cwd).unwrap();
    let exe = env::current_exe().unwrap();
    let plan = LaunchPlan::new(
        &vault,
        &exe,
        &cwd,
        ["--ignored", "--exact", "child_probe", PROBE_MARKER]
            .into_iter()
            .map(Into::into)
            .collect(),
        vec![grant("BOT_TOKEN", token), grant("DATABASE_URL", database)],
    )
    .unwrap();

    assert!(cwd.read_dir().unwrap().next().is_none());
    assert_eq!(plan.program(), exe.canonicalize().unwrap());
    assert_eq!(plan.grants()[0].title, "Bot token");
    assert_eq!(plan.grants()[1].variable, "DATABASE_URL");
    let metadata = format!("{:?} {:?}", plan.grants(), plan.args());
    for value in [TOKEN, DATABASE, UNUSED, MASTER] {
        assert!(!metadata.contains(value));
    }
    assert!(plan.spawn().unwrap().wait().unwrap().success());
    assert_eq!(
        fs::read(cwd.join("proof.txt")).unwrap(),
        b"approved values only"
    );
    assert_eq!(cwd.read_dir().unwrap().count(), 1);
}

#[test]
#[ignore = "run as the child process of the launcher test"]
fn child_probe() {
    if !env::args_os().any(|arg| arg == PROBE_MARKER) {
        return;
    }
    let expected = if env::args_os().any(|arg| arg == ROTATED_MARKER) {
        ROTATED
    } else {
        TOKEN
    };
    assert!(env::var("BOT_TOKEN").is_ok_and(|token| token == expected));
    assert!(env::var("DATABASE_URL").is_ok_and(|value| value == DATABASE));
    let mut names = env::vars_os()
        .map(|(name, _)| name.to_string_lossy().to_ascii_uppercase())
        .collect::<Vec<_>>();
    if cfg!(windows) {
        names.retain(|name| !matches!(name.as_str(), "SYSTEMROOT" | "TMP" | "TEMP"));
    }
    names.sort();
    assert_eq!(names, ["BOT_TOKEN", "DATABASE_URL"]);
    assert!(!env::args_os().any(|arg| {
        [TOKEN, ROTATED, DATABASE, UNUSED, MASTER]
            .iter()
            .any(|value| arg == *value)
    }));
    fs::write("proof.txt", b"approved values only").unwrap();
}

#[test]
fn saved_profile_passes_the_new_value_after_rotation_of_same_entry() {
    let (dir, mut vault, [token, database, _]) = fixture();
    let exe = env::current_exe().unwrap();
    vault
        .add_profile(
            "my-bot",
            &exe,
            dir.path(),
            [
                "--ignored",
                "--exact",
                "child_probe",
                PROBE_MARKER,
                ROTATED_MARKER,
            ]
            .into_iter()
            .map(Into::into)
            .collect(),
            vec![grant("BOT_TOKEN", token), grant("DATABASE_URL", database)],
        )
        .unwrap();
    vault.save().unwrap();
    vault
        .edit_secret(token, "New token label", Some(&Secret::new(ROTATED.into())))
        .unwrap();
    vault.save().unwrap();
    drop(vault);
    let vault = Vault::open(dir.path().join("test.kdbx"), &Secret::new(MASTER.into())).unwrap();
    let plan = vault.profile_plan("my-bot").unwrap();
    assert_eq!(plan.grants()[0].entry, token);
    assert_eq!(plan.grants()[0].title, "New token label");
    assert!(plan.spawn().unwrap().wait().unwrap().success());
    assert_eq!(
        fs::read(dir.path().join("proof.txt")).unwrap(),
        b"approved values only"
    );
}

#[test]
fn invalid_or_incomplete_grants_never_produce_a_launch_plan() {
    let (dir, vault, [token, database, _]) = fixture();
    let exe = env::current_exe().unwrap();
    let plan = |grants| LaunchPlan::new(&vault, &exe, dir.path(), Vec::new(), grants);
    assert!(matches!(plan(vec![]), Err(LaunchError::NoGrants)));
    assert!(matches!(
        plan(vec![
            grant("BOT_TOKEN", token),
            grant("BOT_TOKEN", database)
        ]),
        Err(LaunchError::DuplicateVariable(_))
    ));
    for name in ["", "bot_token", "1VAR", "=APP", "X\0", "BÔT_TOKEN"] {
        assert!(matches!(
            plan(vec![grant(name, token)]),
            Err(LaunchError::InvalidVariable)
        ));
    }
    assert!(matches!(
        plan(vec![grant("SYSTEMROOT", token)]),
        Err(LaunchError::ReservedVariable)
    ));
    assert!(matches!(
        plan(vec![
            grant("BOT_TOKEN", token),
            grant("MISSING_TOKEN", EntryId::new())
        ]),
        Err(LaunchError::MissingEntry(_))
    ));
    assert!(matches!(
        LaunchPlan::new(
            &vault,
            Path::new("app.exe"),
            dir.path(),
            Vec::new(),
            vec![grant("BOT_TOKEN", token)]
        ),
        Err(LaunchError::RelativePath)
    ));
}

#[cfg(windows)]
#[test]
fn windows_batch_files_are_rejected_as_direct_targets() {
    let (dir, vault, [token, _, _]) = fixture();
    let program = dir.path().join("not-a-program.cmd");
    fs::write(&program, b"@rem fixture, never execute").unwrap();
    assert!(matches!(
        LaunchPlan::new(
            &vault,
            &program,
            dir.path(),
            Vec::new(),
            vec![grant("BOT_TOKEN", token)]
        ),
        Err(LaunchError::InvalidProgram)
    ));
}

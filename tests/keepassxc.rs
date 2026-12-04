use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use devvault::{Secret, Vault, launch::Grant};

const MASTER: &str = "synthetic interoperability password";
const ORIGINAL: &str = "devvault-synthetic-token-YZ4Q";
const EXTERNAL: &str = "keepassxc-synthetic-token-M7QA";

fn run_cli(cli: &Path, dir: &Path, args: &[&str], input: &str) -> Output {
    let mut command = Command::new(cli);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start KeePassXC CLI");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "KeePassXC CLI failed: {}",
        output.status
    );
    output
}

#[test]
#[ignore = "requires an independent KeePassXC CLI; set DEVVAULT_KEEPASSXC_CLI"]
fn interoperates_with_keepassxc() {
    let cli = std::env::var_os("DEVVAULT_KEEPASSXC_CLI").expect("absolute CLI path");
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("interop.kdbx");
    let password = Secret::new(MASTER.into());
    let mut vault = Vault::create(&db, &password).unwrap();
    let original_id = vault
        .add_secret("FromDevVault", &Secret::new(ORIGINAL.into()))
        .unwrap();
    vault
        .add_profile(
            "interop",
            &std::env::current_exe().unwrap(),
            dir.path(),
            vec!["KeePassXC & DevVault".into()],
            vec![Grant {
                variable: "TOKEN".into(),
                entry: original_id,
            }],
        )
        .unwrap();
    vault.save().unwrap();
    drop(vault);

    let result = run_cli(
        Path::new(&cli),
        dir.path(),
        &[
            "show",
            "-q",
            "-a",
            "Password",
            "interop.kdbx",
            "FromDevVault",
        ],
        &format!("{MASTER}\n"),
    );
    assert!(String::from_utf8_lossy(&result.stdout).trim() == ORIGINAL);
    run_cli(
        Path::new(&cli),
        dir.path(),
        &["add", "-q", "-p", "interop.kdbx", "FromKeePassXC"],
        &format!("{MASTER}\n{EXTERNAL}\n"),
    );

    let vault = Vault::open(&db, &password).unwrap();
    let entries = vault.entries();
    let id = entries
        .iter()
        .find(|entry| entry.title == "FromKeePassXC")
        .unwrap()
        .id;
    assert!(vault.secret(id).unwrap().expose_secret() == EXTERNAL);
    let plan = vault.profile_plan("interop").unwrap();
    assert_eq!(plan.args(), ["KeePassXC & DevVault"]);
    assert_eq!(plan.grants()[0].entry, original_id);
}

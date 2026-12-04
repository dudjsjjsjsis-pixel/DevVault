#![forbid(unsafe_code)]

use std::{
    error::Error,
    ffi::OsString,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::Child,
};

use clap::{Args, Parser, Subcommand};
use devvault::{
    EntryId, Secret, Vault,
    launch::{Grant, HostVariable, LaunchPlan},
};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    version,
    about = "Local encrypted vault and explicit project launch grants"
)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Create a local vault. Never overwrites an existing file.
    Init { vault: PathBuf },
    /// Re-encrypt an existing vault after prompting for the old and new passwords.
    Passwd { vault: PathBuf },
    /// Add one single-line secret, reading it without echo.
    Add { vault: PathBuf, title: String },
    /// Rename a record or replace its secret without changing its ID.
    Edit {
        vault: PathBuf,
        #[arg(value_parser = parse_entry_id)]
        entry: EntryId,
        /// The new title. Omit to keep the current title.
        #[arg(long, required_unless_present = "replace_secret")]
        title: Option<String>,
        /// Prompt for a new single-line secret without echo.
        #[arg(long)]
        replace_secret: bool,
    },
    /// List entry IDs and titles, without secret values.
    List { vault: PathBuf },
    /// Copy the saved encrypted vault to a new .kdbx file.
    Backup {
        vault: PathBuf,
        destination: PathBuf,
    },
    /// Check that a vault or backup opens with its master password, without writing.
    Verify { vault: PathBuf },
    /// Verify a backup and restore it to a new .kdbx file. Never overwrites.
    Restore {
        backup: PathBuf,
        destination: PathBuf,
    },
    /// Preview or launch an explicit program with selected secrets.
    Run {
        vault: PathBuf,
        /// Display the plan and exit without starting anything.
        #[arg(long)]
        preview: bool,
        /// Inherit one supported Windows setting for this run. Repeat to add more.
        #[arg(long = "inherit", value_name = "NAME")]
        inherit: Vec<HostVariable>,
        #[command(flatten)]
        launch: LaunchArgs,
    },
    /// Save or use named launch profiles inside the encrypted vault.
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
}

#[derive(Args)]
struct LaunchArgs {
    /// Explicit absolute path to the project's working directory.
    #[arg(long)]
    cwd: PathBuf,
    /// Map one variable to a vault entry. Repeat to grant more.
    #[arg(long = "grant", required = true, value_name = "NAME=ENTRY_ID", value_parser = parse_grant)]
    grants: Vec<Grant>,
    /// Absolute program path, followed by its arguments, after --.
    #[arg(last = true, required = true, num_args = 1.., value_name = "PROGRAM_AND_ARGS")]
    command: Vec<OsString>,
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Save a new profile without running it or overwriting an existing one.
    Add {
        vault: PathBuf,
        name: String,
        #[command(flatten)]
        launch: LaunchArgs,
    },
    /// List saved profiles without revealing secret values.
    List { vault: PathBuf },
    /// Preview or run a saved profile. Execution still requires approval.
    Run {
        vault: PathBuf,
        name: String,
        #[arg(long)]
        preview: bool,
        /// Inherit one supported Windows setting for this run, without changing the pass.
        #[arg(long = "inherit", value_name = "NAME")]
        inherit: Vec<HostVariable>,
    },
    /// Remove a profile while leaving its vault entries intact.
    Remove { vault: PathBuf, name: String },
}

fn parse_grant(spec: &str) -> Result<Grant, &'static str> {
    let (name, id) = spec.split_once('=').ok_or("use NAME=ENTRY_ID")?;
    Ok(Grant {
        variable: name.to_owned(),
        entry: parse_entry_id(id)?,
    })
}

fn parse_entry_id(id: &str) -> Result<EntryId, &'static str> {
    Uuid::parse_str(id)
        .map(EntryId::from_uuid)
        .map_err(|_| "entry ID must be a UUID from `devvault list`")
}

fn open_vault(path: &Path) -> Result<Vault, Box<dyn Error>> {
    let password = prompt_secret("Master password: ")?;
    Ok(Vault::open(path, &password)?)
}

fn prompt_secret(prompt: &str) -> Result<Secret, Box<dyn Error>> {
    if !io::stdin().is_terminal() {
        return Err("an interactive terminal is required; passwords are never accepted through pipes or arguments".into());
    }
    Ok(Secret::new(rpassword::prompt_password(prompt)?))
}

fn show_plan(plan: &LaunchPlan<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "Program: {:?}", plan.program())?;
    writeln!(out, "Working directory: {:?}", plan.directory())?;
    writeln!(out, "Arguments: {:?}", plan.args())?;
    writeln!(out, "Grants (values hidden):")?;
    for grant in plan.grants() {
        writeln!(
            out,
            "  {} <- {:?} ({})",
            grant.variable, grant.title, grant.entry
        )?;
    }
    let inherited = plan.inherited_names().collect::<Vec<_>>();
    writeln!(
        out,
        "Inherited environment: {}",
        if inherited.is_empty() {
            "none".into()
        } else {
            inherited.join(", ")
        }
    )?;
    out.flush()
}

fn confirm_launch() -> io::Result<bool> {
    let mut stderr = io::stderr().lock();
    write!(
        stderr,
        "The program can read and forward these secrets. Type RUN to approve: "
    )?;
    stderr.flush()?;
    drop(stderr);

    let mut text = String::new();
    io::stdin().read_line(&mut text)?;
    Ok(text.trim_end_matches(['\r', '\n']) == "RUN")
}

enum LaunchOutcome {
    Preview,
    Cancelled,
    Started(Child),
}

impl LaunchOutcome {
    fn exit_code(self) -> io::Result<i32> {
        match self {
            Self::Preview => Ok(0),
            Self::Cancelled => Ok(2),
            Self::Started(mut child) => Ok(child.wait()?.code().unwrap_or(1)),
        }
    }
}

fn approve_launch(plan: LaunchPlan<'_>, preview: bool) -> Result<LaunchOutcome, Box<dyn Error>> {
    show_plan(&plan)?;
    if preview {
        return Ok(LaunchOutcome::Preview);
    }
    if !confirm_launch()? {
        eprintln!("Cancelled. Nothing launched.");
        return Ok(LaunchOutcome::Cancelled);
    }
    Ok(LaunchOutcome::Started(plan.spawn()?))
}

fn execute(action: Action) -> Result<i32, Box<dyn Error>> {
    match action {
        Action::Init { vault } => {
            let password = prompt_secret("New master password: ")?;
            let confirmation = prompt_secret("Repeat master password: ")?;
            if password.expose_secret() != confirmation.expose_secret() {
                return Err("master passwords do not match".into());
            }
            drop(confirmation);
            Vault::create(&vault, &password)?;
            println!("Created vault: {vault:?}");
            Ok(0)
        }
        Action::Passwd { vault } => {
            let old = prompt_secret("Current master password: ")?;
            let new = prompt_secret("New master password: ")?;
            let confirmation = prompt_secret("Repeat new password: ")?;
            if new.expose_secret() != confirmation.expose_secret() {
                return Err("new passwords do not match".into());
            }
            drop(confirmation);
            Vault::change_master_password(vault, &old, &new)?;
            println!(
                "Master password changed. Existing backups still require their original password."
            );
            Ok(0)
        }
        Action::Add { vault, title } => {
            let mut vault = open_vault(&vault)?;
            let value = prompt_secret("Secret (single line): ")?;
            let id = vault.add_secret(&title, &value)?;
            drop(value);
            vault.save()?;
            println!("Entry ID: {id}");
            Ok(0)
        }
        Action::Edit {
            vault,
            entry,
            title,
            replace_secret,
        } => {
            let mut vault = open_vault(&vault)?;
            let existing = vault
                .entry_summary(entry)
                .ok_or(devvault::VaultError::MissingEntry)?;
            let title = title.as_deref().unwrap_or(&existing.title);
            let value = replace_secret
                .then(|| prompt_secret("New secret (single line): "))
                .transpose()?;
            vault.edit_secret(entry, title, value.as_ref())?;
            drop(value);
            vault.save()?;
            println!("Updated entry ID: {entry}");
            Ok(0)
        }
        Action::List { vault } => {
            let vault = open_vault(&vault)?;
            for entry in vault.entries() {
                println!("{}\t{:?}", entry.id, entry.title);
            }
            Ok(0)
        }
        Action::Backup { vault, destination } => {
            let vault = open_vault(&vault)?;
            vault.backup(&destination)?;
            println!("Encrypted backup saved: {destination:?}");
            Ok(0)
        }
        Action::Verify { vault } => {
            open_vault(&vault)?;
            println!("Vault verified: {vault:?}");
            Ok(0)
        }
        Action::Restore {
            backup,
            destination,
        } => {
            let password = prompt_secret("Master password: ")?;
            Vault::restore(&backup, &destination, &password)?;
            println!("Vault restored: {destination:?}");
            Ok(0)
        }
        Action::Run {
            vault,
            launch,
            preview,
            inherit,
        } => {
            let vault = open_vault(&vault)?;
            let mut command = launch.command.into_iter();
            let program = command.next().ok_or("missing program after --")?;
            let plan = LaunchPlan::new(
                &vault,
                Path::new(&program),
                &launch.cwd,
                command.collect(),
                launch.grants,
            )?
            .with_host_environment(&inherit)?;
            let outcome = approve_launch(plan, preview)?;
            drop(vault);
            Ok(outcome.exit_code()?)
        }
        Action::Profile { action } => execute_profile(action),
    }
}

fn execute_profile(action: ProfileAction) -> Result<i32, Box<dyn Error>> {
    match action {
        ProfileAction::Add {
            vault,
            name,
            launch,
        } => {
            let mut vault = open_vault(&vault)?;
            let mut command = launch.command.into_iter();
            let program = command.next().ok_or("missing program after --")?;
            vault.add_profile(
                &name,
                Path::new(&program),
                &launch.cwd,
                command.collect(),
                launch.grants,
            )?;
            vault.save()?;
            println!("Saved profile: {name}");
            Ok(0)
        }
        ProfileAction::List { vault } => {
            let vault = open_vault(&vault)?;
            for profile in vault.profiles()? {
                println!(
                    "{}\t{:?}\t{} grants",
                    profile.name, profile.program, profile.grant_count
                );
            }
            Ok(0)
        }
        ProfileAction::Run {
            vault,
            name,
            preview,
            inherit,
        } => {
            let vault = open_vault(&vault)?;
            let plan = vault.profile_plan(&name)?.with_host_environment(&inherit)?;
            println!("Profile: {name}");
            let outcome = approve_launch(plan, preview)?;
            drop(vault);
            Ok(outcome.exit_code()?)
        }
        ProfileAction::Remove { vault, name } => {
            let mut vault = open_vault(&vault)?;
            vault.remove_profile(&name)?;
            vault.save()?;
            println!("Removed profile: {name}");
            Ok(0)
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match execute(cli.action) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("DevVault: {error}");
            1
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_accepts_repeated_grants_and_preserves_trailing_program_args() {
        let cli = Cli::try_parse_from([
            "devvault",
            "run",
            "test.kdbx",
            "--cwd",
            "C:\\dev",
            "--preview",
            "--grant",
            "APP_TOKEN=12345678-1234-1234-1234-123456789abc",
            "--grant",
            "APP_DB=12345678-1234-1234-1234-123456789abd",
            "--",
            "C:\\dev\\app.exe",
            "--foo",
            "with spaces",
        ])
        .unwrap();
        let Action::Run {
            launch, preview, ..
        } = cli.action
        else {
            panic!("expected run");
        };
        assert!(preview);
        assert_eq!(launch.grants.len(), 2);
        assert_eq!(launch.grants[1].variable, "APP_DB");
        assert_eq!(launch.command, ["C:\\dev\\app.exe", "--foo", "with spaces"]);
    }

    #[test]
    fn saved_profile_run_requires_only_vault_and_name() {
        let cli = Cli::try_parse_from([
            "devvault",
            "profile",
            "run",
            "test.kdbx",
            "my-bot",
            "--preview",
        ])
        .unwrap();
        assert!(matches!(
            cli.action,
            Action::Profile { action: ProfileAction::Run { name, preview: true, .. } }
                if name == "my-bot"
        ));
    }

    #[test]
    fn launch_options_only_accept_named_host_settings() {
        let parse = |name| {
            Cli::try_parse_from([
                "devvault",
                "profile",
                "run",
                "test.kdbx",
                "my-bot",
                "--inherit",
                name,
                "--preview",
            ])
        };
        assert!(matches!(
            parse("PATH").unwrap().action,
            Action::Profile { action: ProfileAction::Run { inherit, .. } }
                if inherit == [HostVariable::Path]
        ));
        assert!(parse("BOT_TOKEN").is_err());
        assert!(parse("PATH=custom").is_err());
    }
}

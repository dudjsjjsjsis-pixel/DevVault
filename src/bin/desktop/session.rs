use std::{
    ffi::OsString,
    path::PathBuf,
    process::Child,
    time::{Duration, Instant},
};

use devvault::{
    Vault, VaultError,
    launch::{GrantPreview, HostVariable, LaunchError, LaunchPlan},
    profile::ProfileError,
};
use thiserror::Error;

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

pub struct IdleTimer {
    last_action: Instant,
}

impl IdleTimer {
    pub fn new(now: Instant) -> Self {
        Self { last_action: now }
    }

    /// Handle expiry before late input, so an already-expired window cannot
    /// be reactivated without the master password.
    pub fn step(&mut self, now: Instant, activity: bool) -> Option<Duration> {
        let idle = now.saturating_duration_since(self.last_action);
        if idle >= IDLE_TIMEOUT {
            return None;
        }
        if activity {
            self.last_action = now;
            return Some(IDLE_TIMEOUT);
        }
        Some(IDLE_TIMEOUT - idle)
    }
}

#[derive(PartialEq, Eq)]
pub struct Preview {
    pub program: PathBuf,
    pub directory: PathBuf,
    pub args: Vec<OsString>,
    pub grants: Vec<GrantPreview>,
    pub inherited: Vec<&'static str>,
}

impl From<&LaunchPlan<'_>> for Preview {
    fn from(plan: &LaunchPlan<'_>) -> Self {
        Self {
            program: plan.program().into(),
            directory: plan.directory().into(),
            args: plan.args().to_vec(),
            grants: plan.grants().to_vec(),
            inherited: plan.inherited_names().collect(),
        }
    }
}

pub struct Approval {
    pub name: String,
    pub view: Preview,
    pub host_variables: Vec<HostVariable>,
}

#[derive(Debug, Error)]
pub enum ApprovalError {
    #[error("launch settings changed; open the preview again")]
    Changed,
    #[error(transparent)]
    Vault(#[from] VaultError),
    #[error(transparent)]
    Profile(#[from] ProfileError),
    #[error(transparent)]
    Launch(#[from] LaunchError),
}

impl Approval {
    pub fn new(vault: &Vault, name: String) -> Result<Self, ApprovalError> {
        vault.check_unchanged()?;
        let view = Preview::from(&vault.profile_plan(&name)?);
        Ok(Self {
            name,
            view,
            host_variables: Vec::new(),
        })
    }

    pub fn spawn(self, vault: &Vault) -> Result<Child, ApprovalError> {
        let plan = vault.profile_plan(&self.name)?;
        if Preview::from(&plan) != self.view {
            return Err(ApprovalError::Changed);
        }
        Ok(plan.with_host_environment(&self.host_variables)?.spawn()?)
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use devvault::{Secret, launch::Grant};

    use super::*;

    #[test]
    fn idle_uses_monotonic_time_and_late_activity_cannot_unlock() {
        let start = Instant::now();
        let mut idle = IdleTimer::new(start);
        assert_eq!(
            idle.step(start + Duration::from_secs(30), false),
            Some(Duration::from_secs(270))
        );
        assert_eq!(
            idle.step(start + Duration::from_secs(30), true),
            Some(IDLE_TIMEOUT)
        );
        assert_eq!(idle.step(start + Duration::from_secs(330), true), None);
    }

    fn fixture(dir: &Path) -> (PathBuf, Secret, Vault) {
        let path = dir.join("approval.kdbx");
        let password = Secret::new("synthetic test master password".into());
        let mut vault = Vault::create(&path, &password).unwrap();
        let id = vault
            .add_secret("Test token", &Secret::new("synthetic-token".into()))
            .unwrap();
        let program = dir.join("test-fixture.exe");
        fs::write(&program, b"not a real executable").unwrap();
        vault
            .add_profile(
                "test-profile",
                &program,
                dir,
                Vec::new(),
                vec![Grant {
                    variable: "TEST_TOKEN".into(),
                    entry: id,
                }],
            )
            .unwrap();
        vault.save().unwrap();
        (path, password, vault)
    }

    #[test]
    fn approval_is_rejected_if_the_vault_changed_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let (path, password, vault) = fixture(dir.path());
        let approval = Approval::new(&vault, "test-profile".into()).unwrap();
        let mut changed = Vault::open(&path, &password).unwrap();
        changed
            .add_secret("Added externally", &Secret::new("synthetic-other".into()))
            .unwrap();
        changed.save().unwrap();
        assert!(matches!(
            approval.spawn(&vault),
            Err(ApprovalError::Launch(LaunchError::Vault(
                VaultError::ChangedOnDisk
            )))
        ));
    }

    #[test]
    fn approval_cannot_be_reused_for_a_different_command() {
        let dir = tempfile::tempdir().unwrap();
        let (_, _, mut vault) = fixture(dir.path());
        let approval = Approval::new(&vault, "test-profile".into()).unwrap();
        let id = vault.entries()[0].id;
        vault.remove_profile("test-profile").unwrap();
        vault
            .add_profile(
                "test-profile",
                &dir.path().join("test-fixture.exe"),
                dir.path(),
                vec!["changed".into()],
                vec![Grant {
                    variable: "TEST_TOKEN".into(),
                    entry: id,
                }],
            )
            .unwrap();
        assert!(matches!(
            approval.spawn(&vault),
            Err(ApprovalError::Changed)
        ));
    }
}

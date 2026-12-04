//! Named launch profiles stored in the encrypted KDBX metadata.

use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};

use keepass::db::{CustomDataItem, CustomDataValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    EntryId, Vault,
    launch::{Grant, LaunchError, LaunchPlan},
};

const METADATA_KEY: &str = "org.devvault.project-profiles";
const FORMAT_VERSION: u16 = 1;
const MAX_PROFILES: usize = 64;
const MAX_JSON_BYTES: usize = 256 * 1024;

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error(
        "use a profile name like `my-bot`: lowercase letters, digits, hyphens and underscores (1–64 characters)"
    )]
    InvalidName,
    #[error("that profile name already exists")]
    AlreadyExists,
    #[error("profile not found")]
    NotFound,
    #[error("profile metadata is invalid; it was not changed")]
    InvalidData,
    #[error("profile data format is newer or unsupported; it was not changed")]
    UnsupportedFormat,
    #[error("profile storage limit exceeded")]
    Capacity,
    #[error("saved profile paths and arguments must be valid Unicode")]
    NonUnicode,
    #[error(transparent)]
    Launch(#[from] LaunchError),
}

#[derive(Debug, PartialEq, Eq)]
pub struct ProfileSummary {
    pub name: String,
    pub program: PathBuf,
    pub grant_count: usize,
}

/// Editable profile metadata. No secret values are included.
pub struct ProfileSpec {
    pub name: String,
    pub program: PathBuf,
    pub directory: PathBuf,
    pub args: Vec<OsString>,
    pub grants: Vec<Grant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileStore {
    format: u16,
    profiles: Vec<StoredProfile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredProfile {
    name: String,
    program: String,
    directory: String,
    args: Vec<String>,
    grants: Vec<StoredGrant>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredGrant {
    variable: String,
    entry: Uuid,
}

impl From<StoredProfile> for ProfileSpec {
    fn from(profile: StoredProfile) -> Self {
        Self {
            name: profile.name,
            program: profile.program.into(),
            directory: profile.directory.into(),
            args: profile.args.into_iter().map(OsString::from).collect(),
            grants: profile
                .grants
                .into_iter()
                .map(|grant| Grant {
                    variable: grant.variable,
                    entry: EntryId::from_uuid(grant.entry),
                })
                .collect(),
        }
    }
}

impl Vault {
    /// Validate a profile without launching the program or granting access.
    /// Persist it with `Vault::save` after this succeeds.
    pub fn add_profile(
        &mut self,
        name: &str,
        program: &Path,
        directory: &Path,
        args: Vec<OsString>,
        grants: Vec<Grant>,
    ) -> Result<(), ProfileError> {
        check_name(name)?;
        let mut store = self.profile_store()?;
        if store.profiles.iter().any(|profile| profile.name == name) {
            return Err(ProfileError::AlreadyExists);
        }
        if store.profiles.len() >= MAX_PROFILES {
            return Err(ProfileError::Capacity);
        }

        store
            .profiles
            .push(self.validate_profile(name, program, directory, args, grants)?);
        self.set_profile_store(&store)
    }

    /// Replace a profile only after validating the entire replacement.
    /// A rename cannot overwrite another profile. Persist with `Vault::save`.
    pub fn update_profile(&mut self, current: &str, spec: ProfileSpec) -> Result<(), ProfileError> {
        check_name(current)?;
        check_name(&spec.name)?;
        let mut store = self.profile_store()?;
        let index = store
            .profiles
            .iter()
            .position(|profile| profile.name == current)
            .ok_or(ProfileError::NotFound)?;
        if spec.name != current
            && store
                .profiles
                .iter()
                .any(|profile| profile.name == spec.name)
        {
            return Err(ProfileError::AlreadyExists);
        }
        store.profiles[index] = self.validate_profile(
            &spec.name,
            &spec.program,
            &spec.directory,
            spec.args,
            spec.grants,
        )?;
        self.set_profile_store(&store)
    }

    fn validate_profile(
        &self,
        name: &str,
        program: &Path,
        directory: &Path,
        args: Vec<OsString>,
        grants: Vec<Grant>,
    ) -> Result<StoredProfile, ProfileError> {
        let plan = LaunchPlan::new(self, program, directory, args, grants)?;
        Ok(StoredProfile {
            name: name.into(),
            program: unicode(plan.program().as_os_str())?,
            directory: unicode(plan.directory().as_os_str())?,
            args: plan
                .args()
                .iter()
                .map(|arg| unicode(arg))
                .collect::<Result<_, _>>()?,
            grants: plan
                .grants()
                .iter()
                .map(|grant| StoredGrant {
                    variable: grant.variable.clone(),
                    entry: grant.entry.uuid(),
                })
                .collect(),
        })
    }

    pub fn profiles(&self) -> Result<Vec<ProfileSummary>, ProfileError> {
        let mut profiles = self
            .profile_store()?
            .profiles
            .into_iter()
            .map(|profile| ProfileSummary {
                name: profile.name,
                program: PathBuf::from(profile.program),
                grant_count: profile.grants.len(),
            })
            .collect::<Vec<_>>();
        profiles.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        Ok(profiles)
    }

    /// Load editable metadata even if a path or entry referenced by it no
    /// longer exists. Such a profile is not launchable until repaired.
    pub fn profile_spec(&self, name: &str) -> Result<ProfileSpec, ProfileError> {
        check_name(name)?;
        self.profile_store()?
            .profiles
            .into_iter()
            .find(|profile| profile.name == name)
            .map(ProfileSpec::from)
            .ok_or(ProfileError::NotFound)
    }

    /// Revalidate live paths and grants before creating a launch preview.
    pub fn profile_plan(&self, name: &str) -> Result<LaunchPlan<'_>, ProfileError> {
        let profile = self.profile_spec(name)?;
        Ok(LaunchPlan::new(
            self,
            &profile.program,
            &profile.directory,
            profile.args,
            profile.grants,
        )?)
    }

    /// Remove a launch profile, not the associated vault entries.
    /// Persist the change with `Vault::save`.
    pub fn remove_profile(&mut self, name: &str) -> Result<(), ProfileError> {
        check_name(name)?;
        let mut store = self.profile_store()?;
        let index = store
            .profiles
            .iter()
            .position(|profile| profile.name == name)
            .ok_or(ProfileError::NotFound)?;
        store.profiles.remove(index);
        self.set_profile_store(&store)
    }

    fn profile_store(&self) -> Result<ProfileStore, ProfileError> {
        let Some(item) = self.db.meta.custom_data.get(METADATA_KEY) else {
            return Ok(ProfileStore {
                format: FORMAT_VERSION,
                profiles: Vec::new(),
            });
        };
        let Some(CustomDataValue::String(value)) = &item.value else {
            return Err(ProfileError::InvalidData);
        };
        if value.len() > MAX_JSON_BYTES {
            return Err(ProfileError::Capacity);
        }
        // Read the version before applying the current schema. A newer format
        // may contain unfamiliar fields, but must never be replaced with v1.
        #[derive(Deserialize)]
        struct Header {
            format: u16,
        }
        let header: Header = serde_json::from_str(value).map_err(|_| ProfileError::InvalidData)?;
        if header.format != FORMAT_VERSION {
            return Err(ProfileError::UnsupportedFormat);
        }
        let store: ProfileStore =
            serde_json::from_str(value).map_err(|_| ProfileError::InvalidData)?;
        if store.profiles.len() > MAX_PROFILES {
            return Err(ProfileError::Capacity);
        }
        let mut names = HashSet::new();
        for profile in &store.profiles {
            if check_name(&profile.name).is_err() || !names.insert(profile.name.as_str()) {
                return Err(ProfileError::InvalidData);
            }
        }
        Ok(store)
    }

    fn set_profile_store(&mut self, store: &ProfileStore) -> Result<(), ProfileError> {
        if store.profiles.is_empty() {
            self.db.meta.custom_data.remove(METADATA_KEY);
            return Ok(());
        }
        let value = serde_json::to_string(store).map_err(|_| ProfileError::InvalidData)?;
        if value.len() > MAX_JSON_BYTES {
            return Err(ProfileError::Capacity);
        }
        // Meta.CustomData is part of the encrypted XML payload, not KDBX's
        // optional public header. It contains UUIDs, never copies of secrets.
        self.db.meta.custom_data.insert(
            METADATA_KEY.into(),
            CustomDataItem {
                value: Some(CustomDataValue::String(value)),
                last_modification_time: None,
            },
        );
        Ok(())
    }
}

fn check_name(name: &str) -> Result<(), ProfileError> {
    let mut bytes = name.bytes();
    if name.len() <= 64
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(ProfileError::InvalidName)
    }
}

fn unicode(value: &OsStr) -> Result<String, ProfileError> {
    value
        .to_str()
        .map(str::to_owned)
        .ok_or(ProfileError::NonUnicode)
}

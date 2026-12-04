# Changelog

## 1.3.0

- Added a Windows file picker for opening, creating, restoring, and backing up
  KDBX vaults.
- Enabled desktop accessibility on Windows and added labels for vault fields.
  The eye button renders a secret visually without exposing it as an
  accessibility label.
- Configured X11 and Wayland backends for Linux only.
- Added an explicit one-run allowlist for optional Windows environment
  settings, including `PATH` and user directories. Existing passes retain
  their format and behavior unless the user selects additional variables.
- Licensed DevVault under MIT and included third-party and runtime notices
  with the Windows desktop download.

## 1.2.1

- Raised the minimum `rpassword` version to the already locked `7.5.5`.
  This prevents fresh resolutions from choosing versions affected by
  [GHSA-2p6r-x3vv-xqm2](https://github.com/advisories/GHSA-2p6r-x3vv-xqm2).
- Preserved configured `TMP` and `TEMP` paths for Windows launches without
  passing through the rest of DevVault's environment.
- Extended the Windows CLI smoke test to cover Unicode, temporary files,
  short passwords, batch targets, and a leftover unlocked lock file.

## 1.2.0

- Added an eye icon to reveal the current value inside an individual entry.
  The value is hidden by default and hides again after 20 seconds, when the
  window loses focus, or when the entry is closed.
- Kept reveal separate from replacement. Neither entry lists nor pass previews
  display secret values.

## 1.1.0

- Added an English desktop interface alongside Russian. Switch languages
  without restarting; the choice is stored locally outside the vault.
- Translated forms, tooltips, validation errors, and launch approval screens.
- Verified both languages and both themes in UI tests, including the minimum
  window size and persistence of the language choice.

## 1.0.0

- Added in-place master-password changes to the desktop app and CLI.
- Preserved entries and Project Pass mappings through password changes.
  Existing backups continue to open with their original password.
- Verified encrypted backup and restore, token replacement, and KDBX
  interoperability with KeePassXC.

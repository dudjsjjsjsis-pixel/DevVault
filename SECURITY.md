# Security

## What DevVault protects

- **Stored secrets.** Vault records and pass metadata are encrypted in a KDBX 4
  file. Newly created vaults use Argon2id with 64 MiB of memory and three
  iterations. Saves write encrypted data to a temporary file in the same
  directory before replacing the vault.
- **Launch scope.** A pass names the entries that can be supplied to a
  program. The preview hides their values. Approval applies to one launch,
  and DevVault does not create plaintext environment files. On Windows, the
  preview also lists the allowed system variables (`SystemRoot`, `TMP`, and
  `TEMP`, when available). The rest of the parent environment is cleared by
  default. A user can opt in to an allowlisted Windows setting for one run;
  this cannot override a vault grant or import arbitrary variable names.
- **Concurrent edits.** DevVault detects changes to a saved snapshot and
  coordinates its own writers with a `.kdbx.lock` file. Other applications
  may not honor that lock. Do not edit the same vault in two applications at
  once.

## Where protection ends

- The eye icon in an entry deliberately displays its value on screen. Use it
  away from shared screens or recordings. Revealing a value does not write
  to the clipboard or the accessibility tree. The value hides when the
  window loses focus or the view closes, and after 20 seconds.
- An unlocked vault uses process memory. DevVault does not defend against
  malware or a debugger with access to the running app. The Argon2 library
  does not wipe its working memory. Open only vault files from trusted sources.
- An approved program can copy a secret or pass it to another process.
  Locking DevVault does not take back an already granted value. Replacing a
  value in the vault does not revoke the old token at its issuer.
- A lost master password cannot be recovered. After a password change, old
  backups remain encrypted with the old password. Keep vault files out of
  the repository and store a separate encrypted backup.

DevVault has not had an independent security audit.

## Reporting an issue

Contact the repository owner privately. Include the DevVault version,
Windows version, and a minimal example that uses synthetic data. Do not
attach real vaults, master passwords, private keys, access tokens, or dumps
from unlocked sessions.

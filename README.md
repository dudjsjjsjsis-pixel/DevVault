# DevVault

**An offline developer vault that asks before handing secrets to a program.**

Windows x64 · Desktop and CLI · KDBX 4 · English and Russian

[Windows download](#windows-download) · [Get started](#get-started) · [Project passes](#project-passes) · [Command line](#command-line) · [Build and test](#build-and-test) · [Security](SECURITY.md) · [License](#license) · [Changelog](CHANGELOG.md)

![DevVault's English interface showing the vault unlock screen in the dark theme](docs/devvault-windows.png)

## Windows download

Open **Releases** on GitHub and download `devvault-gui.exe` from the latest
release. The desktop app runs directly on Windows x64 without an installer
or a Rust installation. To check the download, compare the result below
with the SHA-256 in the release notes:

```powershell
Get-FileHash .\devvault-gui.exe -Algorithm SHA256
```

To upgrade, back up your `.kdbx` vault, close DevVault, and replace only the
EXE. Open your existing vault after the upgrade to keep your entries and
saved passes.

## Project passes

Say a local bot needs `BOT_TOKEN` but has no reason to see your database
credentials. Save a **Project Pass** for the bot and map `BOT_TOKEN` to one
vault entry. Before each run, DevVault shows **the program, working folder,
arguments, and requested entries**, without revealing their values.

Approve the preview and DevVault starts the program with the selected secrets
in its process environment. It does not write a `.env` file or change your
terminal's environment. On Windows, the preview also lists the names of the
small set of system variables that will be passed: `SystemRoot` if present
and the configured absolute `TMP` and `TEMP` paths. If only one of those
paths is available, it supplies both names. Explicit grants take precedence
over the default temporary paths: a pass that already grants `TMP` or `TEMP`
does not get any default temporary paths.

The rest of the parent environment, including `PATH`, `USERPROFILE`,
`APPDATA`, and `LOCALAPPDATA`, is not passed by default. If a trusted tool
needs one of those settings, expand **Optional environment** in its preview
and check only the names it needs. The choice applies to this launch, not to
future runs.

| In the app | What you do |
| --- | --- |
| **Entries** | Add or find a password, API token, or key. Select **Edit** and use the eye icon to view the current value. Rename or replace it without breaking saved passes. |
| **Project passes** | Save a command, map only the entries it needs, and review the preview before every launch. |
| **Backups** | Copy the encrypted vault, including its passes, to a new file. Restore into a new vault without overwriting the backup or another vault. |
| **Change password** | Re-encrypt an existing vault in place from the locked screen. Older backups still need their original password. |

Passes live inside the encrypted vault. They reference entries by ID rather
than storing extra copies of the values. Saving or deleting a pass does not
launch its program or delete its entries.

## Get started

Use the desktop download above, or build the application on Windows from the
repository root:

```powershell
cargo build --locked --release --features desktop --bins
.\target\release\devvault-gui.exe
```

Choose **English** in the lower-left sidebar to follow the labels below.
Language changes apply immediately and are saved outside the vault. In the
same sidebar, you can choose a light or dark theme or follow Windows.

1. Select **Create**. On Windows, use **Browse…** to choose a `.kdbx` file
   outside the source tree, or enter its path. Use an existing folder for a
   custom path and choose a master password of at least 15 characters.
2. Under **Entries**, add a synthetic token to try the workflow.
3. Under **Project passes → New pass**, enter the full path to a trusted
   `.exe` and its working folder. Add a variable-to-entry mapping and save.
4. Choose **Preview** and check the command and mappings. Then cancel, or
   select **Approve and run** to grant access and start the program.

Select **Lock vault** when finished. DevVault also locks after five minutes
of inactivity in the window. Locking discards a pending approval; it does not
stop programs that have already received secrets.

The eye icon shows only the entry you opened. Click it again to hide the
value. It also hides after 20 seconds, when the window loses focus, or when
you leave the entry or lock the vault. The entry list and launch preview
never show secret values.

## Command line

Building from source also produces `target\release\devvault.exe`. These examples use
synthetic data and paths. Substitute an existing vault directory and a trusted
program of your own.

```powershell
$dv = '.\target\release\devvault.exe'
$vault = 'D:\Vaults\demo.kdbx'

& $dv init $vault
& $dv add $vault 'Demo bot token'
& $dv list $vault
```

Copy the entry ID from `list` in place of `ENTRY_ID`:

```powershell
& $dv profile add $vault demo-bot --cwd 'D:\Projects\Demo' `
    --grant 'BOT_TOKEN=ENTRY_ID' -- 'D:\Projects\Demo\demo.exe'

& $dv profile run $vault demo-bot --preview
& $dv profile run $vault demo-bot
```

`--preview` never starts the program. A real launch requires typing `RUN`.
Repeat `--grant` for additional variables. Use `devvault run` for a one-off
launch without saving a pass. On Windows, use a full `.exe` path; `.bat` and
`.cmd` files are not direct targets. Keep secret values out of arguments.

On Windows, add `--inherit PATH` to a launch if the program needs that
setting. Repeat `--inherit` for `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`,
`SYSTEMDRIVE`, `WINDIR`, or `COMSPEC` as needed. The preview lists variable
names without their values.

| Command | Purpose |
| --- | --- |
| `edit <vault> <entry-id> --title "New title"` | Rename an entry and keep its ID. |
| `edit <vault> <entry-id> --replace-secret` | Prompt for a new value without echo. |
| `passwd <vault>` | Change the master password without losing saved passes. |
| `profile list <vault>` | List saved passes. |
| `profile remove <vault> <name>` | Remove a pass without removing its entries. |

Master passwords and CLI secret inputs are requested in an interactive
terminal, not passed as command-line arguments.

### Backup and restore

```powershell
& $dv backup $vault 'E:\Backups\demo-copy.kdbx'
& $dv verify 'E:\Backups\demo-copy.kdbx'
& $dv restore 'E:\Backups\demo-copy.kdbx' 'D:\Vaults\demo-recovered.kdbx'
```

`verify` checks that the file can be opened with the master password without
writing to it. Restore checks the backup before creating a separate vault.
Keep a copy on another drive and make a new backup after changing the master
password.

## Build and test

- **Build environment:** a stable Rust toolchain, Cargo, and a working
  linker. The Windows release was built for `x86_64-pc-windows-gnu`. Rust and
  Cargo are build tools, not runtime requirements for the compiled app.
- **Dependencies:** `Cargo.lock` is checked in. Use `--locked` for builds
  and tests so the dependency versions stay fixed.
- **Outputs:** `devvault-gui.exe` is the desktop app; `devvault.exe` is the
  interactive CLI. The Windows desktop EXE is available under **Releases**.
  Compiled binaries and vault files are not committed to the source tree.
- **Desktop backends:** The Windows build enables native accessibility and
  a Windows file picker. The Linux dependency configuration enables X11 and
  Wayland; Windows is the verified release target.

```powershell
cargo test --locked --features desktop --all-targets
cargo clippy --locked --features desktop --all-targets -- -D warnings
```

The suite covers encrypted storage, key replacement with stable entry IDs,
backup and restore, master-password changes, stale writes, scoped launches,
and both desktop languages and themes. Windows desktop tests also check
keyboard navigation and that accessibility output omits secret values. All
tests use synthetic credentials.

For the optional KeePassXC round trip, install KeePassXC separately and
point the test to its CLI:

```powershell
$env:DEVVAULT_KEEPASSXC_CLI = 'C:\path\to\keepassxc-cli.exe'
cargo test --locked --test keepassxc -- --ignored
```

The optional Windows CLI smoke test also needs Python and `pywinpty` in the
test environment. It covers temporary file creation in a launched process,
Unicode paths and values, and rejection of short passwords and batch targets:

```powershell
python tools/smoke_windows.py target/release/devvault.exe
```

| Path | Responsibility |
| --- | --- |
| [`src/lib.rs`](src/lib.rs) | Encrypted vault storage, entry updates, and backups |
| [`src/profile.rs`](src/profile.rs) | Passes stored in vault metadata |
| [`src/launch.rs`](src/launch.rs) | Launch validation, previews, and process environment |
| [`src/bin/desktop/`](src/bin/desktop/) | Windows UI components and translations |
| [`tests/`](tests/) | Integration and interoperability tests |

## Security and limits

DevVault needs no account, cloud sync, or telemetry. New vaults use KDBX 4
with Argon2id. An approved program can still read, retain, or share the
values it receives: **a Project Pass is not a sandbox**. Only launch
programs you trust. DevVault has functional test coverage but has not had an
independent security audit. See [SECURITY.md](SECURITY.md) for the full
boundaries and how to report an issue safely.

## License

DevVault's original code and documentation are licensed under the [MIT
License](LICENSE). You may use, modify, and redistribute them, including
commercially, if you keep the copyright and license notices. The software
is provided as is, without warranty.

Dependencies and bundled fonts retain their own licenses. See
[Third-party notices](THIRD_PARTY_NOTICES.txt) for the locked Windows desktop
build. If you distribute a binary, include the project license, the notices
for the dependencies and fonts in that build, and the notices for any
redistributed toolchain runtime components.

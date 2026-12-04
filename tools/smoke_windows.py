"""Exercise the interactive CLI with pywinpty. All credentials are synthetic."""

import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path

from winpty import PtyProcess


MASTER = "synthetic smoke master password"
NEW_MASTER = "replacement synthetic vault password"
ROTATED = "synthetic rotated smoke token"
VALUES = {"Bot": "synthetic smoke token", "Database": "синтетический адрес базы",
          "Unselected": "synthetic unselected value"}
TERMINAL_ESCAPE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
ENTRY_ID = re.compile(r"Entry ID: ([0-9a-f-]{36})")


def visible_output(raw):
    return TERMINAL_ESCAPE.sub("", raw)


def interact(exe, args, responses, expected_code, *, parent_env=None):
    env = dict(os.environ, DEVVAULT_PARENT_SENTINEL="parent-only")
    env.update(parent_env or {})
    proc = PtyProcess.spawn([str(exe), *args], env=env, dimensions=(40, 250))
    received = queue.Queue()

    def read():
        try:
            while True:
                received.put(proc.read(4096))
        except EOFError:
            pass
        except OSError as exc:
            received.put(exc)
        finally:
            received.put(None)

    def read_next():
        try:
            item = received.get(timeout=12)
        except queue.Empty as exc:
            raise AssertionError(f"timed out reading CLI output for {args[0]!r}") from exc
        if isinstance(item, OSError):
            raise AssertionError(f"ConPTY read failed for {args[0]!r}") from item
        return item

    threading.Thread(target=read, daemon=True).start()
    raw = ""
    cursor = 0
    try:
        for prompt, reply in responses:
            while True:
                visible = visible_output(raw)
                index = visible.find(prompt, cursor)
                if index != -1:
                    cursor = index + len(prompt)
                    proc.write(reply + "\r")
                    break
                data = read_next()
                if data is None:
                    raise AssertionError(f"exited before prompt {prompt!r}: {visible!r}")
                raw += data
        while (data := read_next()) is not None:
            raw += data
        output = visible_output(raw)
        entered_secrets = [
            reply for prompt, reply in responses
            if reply and ("password" in prompt.lower() or "secret" in prompt.lower())
        ]
        for value in [MASTER, NEW_MASTER, ROTATED, *VALUES.values(), *entered_secrets]:
            assert value not in output, "a secret was echoed"
        assert proc.wait() == expected_code, output
        return output
    finally:
        proc.close(force=True)


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python tools/smoke_windows.py target/release/devvault.exe")
    exe = Path(sys.argv[1]).resolve(strict=True)
    assert visible_output("\x1b]0;test\x07Master\x1b]0;test\x1b\\ password:\x1b[0m") == "Master password:"
    with tempfile.TemporaryDirectory(prefix="devvault smoke ") as tmp:
        directory = Path(tmp)
        vault = str(directory / "тестовый сейф.kdbx")
        cwd = directory / "проект с пробелами"
        cwd.mkdir()
        runtime_temp = directory / "runtime temp"
        runtime_temp.mkdir()
        host_path = directory / "test host tools"
        host_profile = directory / "test host profile"
        host_path.mkdir()
        host_profile.mkdir()

        def run(args, responses, expected_code):
            return interact(exe, args, responses, expected_code, parent_env={
                "TMP": str(runtime_temp),
                "TEMP": str(runtime_temp),
                "PATH": str(host_path),
                "USERPROFILE": str(host_profile),
            })

        def inherited_names(preview):
            prefix = "Inherited environment: "
            return next((
                line.removeprefix(prefix).split(", ")
                for line in preview.splitlines()
                if line.startswith(prefix)
            ), [])

        # Only synthetic expectations go into this temporary test fixture.
        probe = directory / "probe.py"
        argument = "параметр с пробелами"
        probe.write_text(
            "import os, sys, tempfile\n"
            "from pathlib import Path\n"
            f"assert sys.argv[1:] == [{argument!r}]\n"
            f"assert os.environ['BOT_TOKEN'] == {VALUES['Bot']!r}\n"
            f"assert os.environ['DATABASE_URL'] == {VALUES['Database']!r}\n"
            "assert not {'DEVVAULT_PARENT_SENTINEL', 'UNSELECTED', 'PATH', 'USERPROFILE', "
            "'APPDATA', 'LOCALAPPDATA'}.intersection(os.environ)\n"
            f"expected_temp = Path({str(runtime_temp)!r}).resolve()\n"
            "assert all(Path(os.environ[name]).resolve() == expected_temp for name in ('TMP', 'TEMP'))\n"
            "with tempfile.TemporaryDirectory(prefix='probe-') as scratch:\n"
            "    assert Path(scratch).resolve().parent == expected_temp\n"
            "    (Path(scratch) / 'proof.bin').write_bytes(b'can use temporary storage')\n"
            "Path('proof.txt').write_text('ok', encoding='utf-8')\n",
            encoding="utf-8",
        )
        exe_args = [sys.executable, "-I", str(probe), argument]
        proof = cwd / "proof.txt"
        master = [("Master password:", MASTER)]

        rejected = str(directory / "short-password.kdbx")
        weak = run(["init", rejected], [
            ("New master password:", "smoke-short"), ("Repeat master password:", "smoke-short"),
        ], 1)
        assert "at least 15 characters" in weak and not Path(rejected).exists()
        run(["init", vault], [
            ("New master password:", MASTER), ("Repeat master password:", MASTER),
        ], 0)
        # An unlocked leftover lock file must not prevent the first write.
        Path(vault + ".lock").touch()
        ids = {}
        for title, value in VALUES.items():
            output = run(["add", vault, title], master + [
                ("Secret (single line):", value),
            ], 0)
            match = ENTRY_ID.search(output)
            assert match is not None, output
            ids[title] = match.group(1)
        listing = run(["list", vault], master, 0)
        assert all(entry_id in listing for entry_id in ids.values())

        grants = ["run", vault, "--cwd", str(cwd),
                  "--grant", f"BOT_TOKEN={ids['Bot']}",
                  "--grant", f"DATABASE_URL={ids['Database']}"]
        for extension in [".bat", ".cmd"]:
            batch = directory / ("not-a-program" + extension)
            batch.write_text("@rem test fixture, never execute\n", encoding="ascii")
            rejected_target = run([*grants, "--preview", "--", str(batch)], master, 1)
            assert "program is not a regular executable file" in rejected_target
        preview = run([*grants, "--preview", "--", *exe_args], master, 0)
        assert 'BOT_TOKEN <- "Bot"' in preview and 'DATABASE_URL <- "Database"' in preview
        names = set(inherited_names(preview))
        assert {"TMP", "TEMP"} <= names <= {"SystemRoot", "TMP", "TEMP"}
        assert "Unselected" not in preview and not proof.exists()
        run([*grants, "--", *exe_args], master + [
            ("Type RUN to approve:", "NO"),
        ], 2)
        assert not proof.exists()
        missing = run([
            *grants, "--grant", f"UNSELECTED={uuid.uuid4()}", "--", *exe_args,
        ], master, 1)
        assert "no vault entry found" in missing and not proof.exists()
        run([*grants, "--", *exe_args], master + [
            ("Type RUN to approve:", "RUN"),
        ], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        assert list(cwd.iterdir()) == [proof]
        proof.unlink()

        host_probe = directory / "host_probe.py"
        host_probe.write_text(
            "import os\n"
            f"assert os.environ['PATH'] == {str(host_path)!r}\n"
            f"assert os.environ['USERPROFILE'] == {str(host_profile)!r}\n"
            f"assert os.environ['BOT_TOKEN'] == {VALUES['Bot']!r}\n"
            "assert 'DEVVAULT_PARENT_SENTINEL' not in os.environ\n"
            "assert 'APPDATA' not in os.environ\n",
            encoding="utf-8",
        )
        host_launch = [*grants, "--inherit", "PATH", "--inherit", "USERPROFILE"]
        host_exe = ["--", sys.executable, "-I", str(host_probe)]
        host_preview = run([*host_launch, "--preview", *host_exe], master, 0)
        assert "PATH, USERPROFILE" in host_preview
        assert str(host_path) not in host_preview and str(host_profile) not in host_preview
        run([*host_launch, *host_exe], master + [("Type RUN to approve:", "RUN")], 0)
        conflict = run([
            *host_launch, "--grant", f"PATH={ids['Unselected']}", "--preview", *host_exe,
        ], master, 1)
        assert "host variable PATH conflicts with an approved vault grant" in conflict

        # All calls are separate processes: the profile must survive reopening.
        profile = "my-bot"
        add_profile = ["profile", "add", vault, profile, *grants[2:], "--", *exe_args]
        saved = run(add_profile, master, 0)
        assert f"Saved profile: {profile}" in saved and not proof.exists()
        duplicate = run(add_profile, master, 1)
        assert "already exists" in duplicate and not proof.exists()
        profiles = run(["profile", "list", vault], master, 0)
        assert profile in profiles and "2 grants" in profiles
        run_profile = ["profile", "run", vault, profile]
        saved_bytes = Path(vault).read_bytes()
        opt_in = run([*run_profile, "--inherit", "PATH", "--inherit", "path", "--preview"], master, 0)
        assert inherited_names(opt_in).count("PATH") == 1 and str(host_path) not in opt_in
        assert Path(vault).read_bytes() == saved_bytes and not proof.exists()
        preview = run([*run_profile, "--preview"], master, 0)
        assert f"Profile: {profile}" in preview and 'BOT_TOKEN <- "Bot"' in preview
        assert "PATH" not in inherited_names(preview)
        assert "Unselected" not in preview and not proof.exists()
        run(run_profile, master + [("Type RUN to approve:", "NO")], 2)
        assert not proof.exists()
        run(run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()

        backup = directory / "encrypted copy.kdbx"
        recovered = directory / "restored vault.kdbx"
        original_bytes = Path(vault).read_bytes()
        run(["backup", vault, str(backup)], master, 0)
        assert backup.read_bytes() == original_bytes
        run(["verify", str(backup)], master, 0)
        run(["restore", str(backup), str(recovered)], [
            ("Master password:", "wrong synthetic password"),
        ], 1)
        assert not recovered.exists()
        run(["restore", str(backup), str(recovered)], master, 0)
        assert recovered.read_bytes() == original_bytes
        run(["restore", str(backup), str(recovered)], master, 1)
        restored_profile = run([
            "profile", "run", str(recovered), profile, "--preview",
        ], master, 0)
        assert 'BOT_TOKEN <- "Bot"' in restored_profile and not proof.exists()
        assert backup.read_bytes() == recovered.read_bytes() == Path(vault).read_bytes()

        run(["edit", vault, ids["Bot"], "--title", "New bot"], master, 0)
        preview = run([*run_profile, "--preview"], master, 0)
        assert 'BOT_TOKEN <- "New bot"' in preview and ids["Bot"] in preview
        run(["edit", vault, ids["Bot"], "--replace-secret"], master + [
            ("New secret (single line):", ROTATED),
        ], 0)
        before_rotation = probe.read_text(encoding="utf-8")
        after_rotation = before_rotation.replace(repr(VALUES["Bot"]), repr(ROTATED))
        assert before_rotation != after_rotation
        probe.write_text(after_rotation, encoding="utf-8")
        run(run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()

        run(["passwd", vault], [
            ("Current master password:", MASTER), ("New master password:", NEW_MASTER),
            ("Repeat new password:", NEW_MASTER),
        ], 0)
        run(["verify", vault], master, 1)
        run(["verify", str(backup)], master, 0)
        master = [("Master password:", NEW_MASTER)]
        run(run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()
        run(["profile", "remove", vault, profile], master, 0)
        gone = run([*run_profile, "--preview"], master, 1)
        assert "profile not found" in gone and not proof.exists()
        listing = run(["list", vault], master, 0)
        assert all(entry_id in listing for entry_id in ids.values())

        pipe = subprocess.run([str(exe), "list", vault], input=MASTER + "\n",
                              capture_output=True, text=True, timeout=10,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        assert pipe.returncode == 1 and "interactive terminal" in pipe.stderr

    print("Windows CLI smoke passed: scoped launches, Unicode, temporary files, rotation, and backup/restore")


if __name__ == "__main__":
    main()

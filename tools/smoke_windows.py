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
VALUES = {"Bot": "synthetic smoke token", "Database": "synthetic smoke database",
          "Unselected": "synthetic unselected value"}
CSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
ENTRY_ID = re.compile(r"Entry ID: ([0-9a-f-]{36})")


def interact(exe, args, responses, expected_code):
    env = dict(os.environ, DEVVAULT_PARENT_SENTINEL="parent-only")
    proc = PtyProcess.spawn([str(exe), *args], env=env, dimensions=(40, 250))
    received = queue.Queue()

    def read():
        try:
            while True:
                received.put(proc.read(4096))
        except EOFError:
            pass
        finally:
            received.put(None)

    threading.Thread(target=read, daemon=True).start()
    raw = ""
    cursor = 0
    try:
        for prompt, reply in responses:
            while True:
                visible = CSI.sub("", raw)
                index = visible.find(prompt, cursor)
                if index != -1:
                    cursor = index + len(prompt)
                    proc.write(reply + "\r")
                    break
                data = received.get(timeout=12)
                if data is None:
                    raise AssertionError(f"exited before prompt {prompt!r}: {visible!r}")
                raw += data
        while (data := received.get(timeout=12)) is not None:
            raw += data
        output = CSI.sub("", raw)
        assert proc.wait() == expected_code, output
        for value in [MASTER, NEW_MASTER, ROTATED, *VALUES.values()]:
            assert value not in output, "a secret was echoed"
        return output
    finally:
        proc.close(force=True)


def main():
    exe = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="devvault smoke ") as tmp:
        directory = Path(tmp)
        vault = str(directory / "smoke.kdbx")
        cwd = directory / "project with spaces"
        cwd.mkdir()
        # Only synthetic expectations go into this temporary test fixture.
        probe = directory / "probe.py"
        probe.write_text(
            "import os,sys; from pathlib import Path; "
            "assert sys.argv[1:] == ['with spaces']; "
            f"assert os.environ['BOT_TOKEN'] == {VALUES['Bot']!r}; "
            f"assert os.environ['DATABASE_URL'] == {VALUES['Database']!r}; "
            "assert 'DEVVAULT_PARENT_SENTINEL' not in os.environ; "
            "assert 'UNSELECTED' not in os.environ; "
            "Path('proof.txt').write_text('ok', encoding='utf-8')",
            encoding="utf-8",
        )
        exe_args = [sys.executable, "-I", str(probe), "with spaces"]
        proof = cwd / "proof.txt"
        master = [("Master password:", MASTER)]

        interact(exe, ["init", vault], [
            ("New master password:", MASTER), ("Repeat master password:", MASTER),
        ], 0)
        ids = {}
        for title, value in VALUES.items():
            output = interact(exe, ["add", vault, title], master + [
                ("Secret (single line):", value),
            ], 0)
            ids[title] = ENTRY_ID.search(output).group(1)
        listing = interact(exe, ["list", vault], master, 0)
        assert all(entry_id in listing for entry_id in ids.values())

        grants = ["run", vault, "--cwd", str(cwd),
                  "--grant", f"BOT_TOKEN={ids['Bot']}",
                  "--grant", f"DATABASE_URL={ids['Database']}"]
        preview = interact(exe, [*grants, "--preview", "--", *exe_args], master, 0)
        assert 'BOT_TOKEN <- "Bot"' in preview and 'DATABASE_URL <- "Database"' in preview
        assert "Unselected" not in preview and not proof.exists()
        interact(exe, [*grants, "--", *exe_args], master + [
            ("Type RUN to approve:", "NO"),
        ], 2)
        assert not proof.exists()
        missing = interact(exe, [
            *grants, "--grant", f"UNSELECTED={uuid.uuid4()}", "--", *exe_args,
        ], master, 1)
        assert "no vault entry found" in missing and not proof.exists()
        interact(exe, [*grants, "--", *exe_args], master + [
            ("Type RUN to approve:", "RUN"),
        ], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        assert list(cwd.iterdir()) == [proof]
        proof.unlink()

        # All calls are separate processes: the profile must survive reopening.
        profile = "my-bot"
        add_profile = ["profile", "add", vault, profile, *grants[2:], "--", *exe_args]
        saved = interact(exe, add_profile, master, 0)
        assert f"Saved profile: {profile}" in saved and not proof.exists()
        duplicate = interact(exe, add_profile, master, 1)
        assert "already exists" in duplicate and not proof.exists()
        profiles = interact(exe, ["profile", "list", vault], master, 0)
        assert profile in profiles and "2 grants" in profiles
        run_profile = ["profile", "run", vault, profile]
        preview = interact(exe, [*run_profile, "--preview"], master, 0)
        assert f"Profile: {profile}" in preview and 'BOT_TOKEN <- "Bot"' in preview
        assert "Unselected" not in preview and not proof.exists()
        interact(exe, run_profile, master + [("Type RUN to approve:", "NO")], 2)
        assert not proof.exists()
        interact(exe, run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()

        backup = directory / "encrypted copy.kdbx"
        recovered = directory / "restored vault.kdbx"
        original_bytes = Path(vault).read_bytes()
        interact(exe, ["backup", vault, str(backup)], master, 0)
        assert backup.read_bytes() == original_bytes
        interact(exe, ["verify", str(backup)], master, 0)
        interact(exe, ["restore", str(backup), str(recovered)], [
            ("Master password:", "wrong synthetic password"),
        ], 1)
        assert not recovered.exists()
        interact(exe, ["restore", str(backup), str(recovered)], master, 0)
        assert recovered.read_bytes() == original_bytes
        interact(exe, ["restore", str(backup), str(recovered)], master, 1)
        restored_profile = interact(exe, [
            "profile", "run", str(recovered), profile, "--preview",
        ], master, 0)
        assert 'BOT_TOKEN <- "Bot"' in restored_profile and not proof.exists()
        assert backup.read_bytes() == recovered.read_bytes() == Path(vault).read_bytes()

        interact(exe, ["edit", vault, ids["Bot"], "--title", "New bot"], master, 0)
        preview = interact(exe, [*run_profile, "--preview"], master, 0)
        assert 'BOT_TOKEN <- "New bot"' in preview and ids["Bot"] in preview
        interact(exe, ["edit", vault, ids["Bot"], "--replace-secret"], master + [
            ("New secret (single line):", ROTATED),
        ], 0)
        before_rotation = probe.read_text(encoding="utf-8")
        after_rotation = before_rotation.replace(repr(VALUES["Bot"]), repr(ROTATED))
        assert before_rotation != after_rotation
        probe.write_text(after_rotation, encoding="utf-8")
        interact(exe, run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()

        interact(exe, ["passwd", vault], [
            ("Current master password:", MASTER), ("New master password:", NEW_MASTER),
            ("Repeat new password:", NEW_MASTER),
        ], 0)
        interact(exe, ["verify", vault], master, 1)
        interact(exe, ["verify", str(backup)], master, 0)
        master = [("Master password:", NEW_MASTER)]
        interact(exe, run_profile, master + [("Type RUN to approve:", "RUN")], 0)
        assert proof.read_text(encoding="utf-8") == "ok"
        proof.unlink()
        interact(exe, ["profile", "remove", vault, profile], master, 0)
        gone = interact(exe, [*run_profile, "--preview"], master, 1)
        assert "profile not found" in gone and not proof.exists()
        listing = interact(exe, ["list", vault], master, 0)
        assert all(entry_id in listing for entry_id in ids.values())

        pipe = subprocess.run([str(exe), "list", vault], input=MASTER + "\n",
                              capture_output=True, text=True, timeout=10,
                              creationflags=subprocess.CREATE_NO_WINDOW)
        assert pipe.returncode == 1 and "interactive terminal" in pipe.stderr

    print("Windows CLI smoke passed: scoped launch, in-place key rotation, profiles, backup and restore")


if __name__ == "__main__":
    main()

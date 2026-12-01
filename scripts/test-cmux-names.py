#!/usr/bin/env python3
"""cmux-disk, cmux-procs and cmux-disk-registry are the primary names of glaeda-disk, glaeda-procs and
glaeda-disk-registry (Leo, 2026-11-25: "start migrating off glaeda and into cmux-prefixed naming tooling").

Installed the way glaeda-mini-setup installs them (both files in one bin directory) and run as callers do: by name on
PATH, by path, and as `python3 PATH` (launchd agents and glaeda-update's health check). The old name prints nothing
about the rename and counts its uses in ~/.local/state/cmux-names/OLD.json; the new name counts nothing."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
NAMES = {"glaeda-disk": "cmux-disk", "glaeda-procs": "cmux-procs", "glaeda-disk-registry": "cmux-disk-registry",
         "glaeda-idle-repair": "cmux-idle-repair", "glaeda-mini-health": "cmux-mini-health",
         "glaeda-local-guard": "cmux-local-guard", "glaeda-update": "cmux-update",
         "glaeda-git-mirror": "cmux-git-mirror", "glaeda-fleet-cas-prune": "cmux-fleet-cas-prune",
         "glaeda-route": "cmux-route", "glaeda-mini-setup": "cmux-mini-setup"}


class CmuxNamesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.bin = self.home / ".local/bin"
        self.bin.mkdir(parents=True)
        for old, new in NAMES.items():
            shutil.copy2(SCRIPTS / old, self.bin / old)
            shutil.copy2(SCRIPTS / new, self.bin / new)
        for module in SCRIPTS.glob("*.py"):  # route and mini-setup import their sibling modules, as they do in a release tree
            if not module.name.startswith("test-"):
                shutil.copy2(module, self.bin / module.name)
        self.env = {"HOME": os.fspath(self.home), "PATH": f"{self.bin}:/usr/bin:/bin"}
        self.state = self.home / ".local/state/cmux-names"

    def run_as(self, name: str, *args: str, how: str = "name") -> subprocess.CompletedProcess:
        argv = {"name": [name], "path": [os.fspath(self.bin / name)],
                "python": [sys.executable, os.fspath(self.bin / name)]}[how]
        return subprocess.run([*argv, *args], capture_output=True, text=True, env=self.env, timeout=120,
                              stdin=subprocess.DEVNULL)

    def test_both_names_run_each_saying_its_own_name(self) -> None:
        for old, new in NAMES.items():
            for how in ("name", "path", "python"):
                with self.subTest(old=old, how=how):
                    a, b = self.run_as(old, "--help", how=how), self.run_as(new, "--help", how=how)
                    self.assertEqual((a.returncode, b.returncode), (0, 0), (a.stderr[-400:], b.stderr[-400:]))
                    self.assertTrue(a.stdout.startswith(f"usage: {old}"), a.stdout[:80])
                    self.assertTrue(b.stdout.startswith(f"usage: {new}"), b.stdout[:80])
                    self.assertEqual(a.stderr, "")  # the old name is silent: parsers of its output see nothing new
                    self.assertEqual(b.stderr, "")

    def test_old_name_counts_its_uses_and_new_name_does_not(self) -> None:
        for old, new in NAMES.items():
            with self.subTest(old=old):
                self.run_as(new, "--help")
                self.assertFalse((self.state / f"{old}.json").exists())
                self.run_as(old, "--help")
                self.run_as(old, "--help", how="python")
                data = json.loads((self.state / f"{old}.json").read_text())
                self.assertEqual((data["old"], data["new"]), (old, new))
                self.assertEqual(sum(data["days"].values()), 2)
                self.assertTrue(data["callers"] and data["last"])

    def test_counter_failing_costs_the_call_nothing(self) -> None:
        (self.home / ".local/state").mkdir(parents=True)
        (self.home / ".local/state/cmux-names").write_text("not a directory")
        result = self.run_as("glaeda-procs", "--help")
        self.assertEqual((result.returncode, result.stderr), (0, ""))

    def test_new_name_exits_with_the_programs_code(self) -> None:
        a = self.run_as("glaeda-disk-registry", "no-such-command")
        b = self.run_as("cmux-disk-registry", "no-such-command")
        self.assertEqual(a.returncode, b.returncode)
        self.assertNotEqual(b.returncode, 0)
        self.assertIn("usage: cmux-disk-registry", b.stderr)


def setup_aliases() -> dict[str, str]:
    """glaeda-mini-setup's TOOL_ALIASES: every glaeda-* tool's cmux-* name (Leo, 2026-11-30: "we can start
    transitioning to cmux-aliased names and whatnot")."""
    import ast
    tree = ast.parse((SCRIPTS / "glaeda-mini-setup").read_text())
    for node in tree.body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "TOOL_ALIASES":
            return ast.literal_eval(node.value)
    raise AssertionError("no TOOL_ALIASES")


class EveryRenameTest(unittest.TestCase):
    """Every row of the rename map (cmuxterm-hq docs/design/glaeda-into-cmux.md) has its shim, the shim runs its own
    glaeda-* program under the new name, and the old name counts its uses."""

    def setUp(self) -> None:
        self.aliases = setup_aliases()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.bin = self.home / "bin"
        self.bin.mkdir()
        self.env = {"HOME": os.fspath(self.home), "PATH": f"{self.bin}:/usr/bin:/bin"}

    def test_every_alias_has_a_shim_naming_its_program(self) -> None:
        self.assertGreaterEqual(len(self.aliases), 45)  # every row of the rename map
        for old, new in self.aliases.items():
            with self.subTest(old=old):
                self.assertTrue(new.startswith("cmux-") and "glaeda" not in new and "cmux-cmux" not in new, new)
                shim = SCRIPTS / new
                self.assertTrue(shim.is_file() and os.access(shim, os.X_OK), new)
                text = shim.read_text()
                self.assertIn(f'"{old}"' if text.startswith("#!/usr/bin/env python3") else f'"$here/{old}"', text)
                self.assertIn(new, text)

    def test_every_old_program_counts_its_old_name(self) -> None:
        for old, new in self.aliases.items():
            if not (SCRIPTS / old).is_file():  # glaeda-worktree-reclaim is the Rust binary: its shim counts nothing
                continue
            with self.subTest(old=old):
                self.assertRegex((SCRIPTS / old).read_text(), rf'"?{old}"?,? "?{new}"?')

    def fake_program(self, old: str, shell: bool) -> None:
        body = ("#!/bin/sh\necho \"$CMUX_NAME_AS\"\nexit 7\n" if shell else
                "#!/usr/bin/env python3\nimport os, sys\nprint(os.environ.get('CMUX_NAME_AS', ''), sys.argv[0])\n"
                "raise SystemExit(7)\n")
        (self.bin / old).write_text(body)
        (self.bin / old).chmod(0o755)

    def test_each_shim_runs_its_program_as_the_new_name_and_passes_the_exit_code(self) -> None:
        for old, new in self.aliases.items():
            if old == "glaeda-gh":  # cmux-gh names itself through GLAEDA_GH_AS (glaeda#2768), tested in its own suite
                continue
            shim = SCRIPTS / new
            python = shim.read_text().startswith("#!/usr/bin/env python3")
            with self.subTest(new=new):
                self.fake_program(old, shell=not python)
                shutil.copy2(shim, self.bin / new)
                for argv in ([new], [os.fspath(self.bin / new)]):
                    r = subprocess.run(argv, capture_output=True, text=True, env=self.env, timeout=60)
                    self.assertEqual(r.returncode, 7, r.stderr)
                    self.assertTrue(r.stdout.startswith(new), r.stdout)
                    if python:
                        self.assertIn(new, r.stdout.split()[-1])

    def test_sh_shim_installed_under_the_old_name_refuses_instead_of_looping(self) -> None:
        for old, new in self.aliases.items():
            shim = SCRIPTS / new
            if shim.read_text().startswith("#!/usr/bin/env python3") or old == "glaeda-gh":
                continue
            with self.subTest(new=new):
                shutil.copy2(shim, self.bin / old)
                r = subprocess.run([old], capture_output=True, text=True, env=self.env, timeout=30)
                self.assertEqual(r.returncode, 127, r.stderr)

    def test_shared_counter_counts_old_and_not_new(self) -> None:
        sys.path.insert(0, os.fspath(SCRIPTS))
        try:
            import cmux_names
        finally:
            sys.path.pop(0)
        state = self.home / "state"
        env = {**os.environ, "XDG_STATE_HOME": os.fspath(state)}
        env.pop("CMUX_NAME_AS", None)
        run = [sys.executable, os.fspath(SCRIPTS / "cmux_names.py"), "count", "glaeda-route", "cmux-route"]
        subprocess.run(run, env=env, check=True, timeout=30)
        subprocess.run(run, env=env, check=True, timeout=30)
        subprocess.run(run, env={**env, "CMUX_NAME_AS": "cmux-route"}, check=True, timeout=30)
        data = json.loads((state / "cmux-names/glaeda-route.json").read_text())
        self.assertEqual((data["old"], data["new"], sum(data["days"].values())), ("glaeda-route", "cmux-route", 2))
        self.assertTrue(callable(cmux_names.count_old_name))

    def test_old_sh_tool_counts_and_its_new_name_does_not(self) -> None:
        state = self.home / "state"
        env = {**self.env, "XDG_STATE_HOME": os.fspath(state)}
        for name in ("glaeda-worktree-reclaim-all", "cmux-worktree-reclaim-all", "cmux_names.py"):
            shutil.copy2(SCRIPTS / name, self.bin / name)
        projects = self.home / "Projects"
        projects.mkdir()
        env["GLAEDA_PROJECTS_ROOT"] = os.fspath(projects)
        subprocess.run(["cmux-worktree-reclaim-all", "--help"], env=env, capture_output=True, timeout=60)
        self.assertFalse((state / "cmux-names/glaeda-worktree-reclaim-all.json").exists())
        subprocess.run(["glaeda-worktree-reclaim-all", "--help"], env=env, capture_output=True, timeout=60)
        data = json.loads((state / "cmux-names/glaeda-worktree-reclaim-all.json").read_text())
        self.assertEqual(sum(data["days"].values()), 1)


if __name__ == "__main__":
    unittest.main()

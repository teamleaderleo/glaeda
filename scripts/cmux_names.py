#!/usr/bin/env python3
"""The use counter of the glaeda-* to cmux-* rename (Leo, 2026-11-25: "start migrating off glaeda and into cmux-prefixed
naming tooling"; 2026-11-30: "we can start transitioning to cmux-aliased names and whatnot").

One copy for every renamed tool (cmuxterm-hq docs/design/glaeda-into-cmux.md, Rename map; the six tools renamed first
keep their own inline copy, same behavior). A run under the new name (scripts/cmux-NAME sets CMUX_NAME_AS) counts
nothing; a run under the old name adds one use to ${XDG_STATE_HOME:-~/.local/state}/cmux-names/OLD.json:
{schema, old, new, last, days: {UTC date: count} (14 days), callers: [the caller's cmdline] (last 5)}. The old name
is retired once every host reads zero for 7 days. Never prints, never raises: a caller parsing output sees nothing.

Python tools load this file by path from beside their own file (so `python3 -I` tools load it too):
    count_old_name("glaeda-X", "cmux-X")
Shell tools run it, and export CMUX_NAME_AS themselves (this process cannot set their environment):
    python3 cmux_names.py count glaeda-X cmux-X
A missing copy of this file counts nothing; the tool runs the same."""
from __future__ import annotations

import os
import sys


def _cmdline(pid: int) -> str:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as stream:
            return stream.read().replace(b"\0", b" ").decode(errors="replace").strip()
    except OSError:  # macOS has no /proc; the pid is enough to look the caller up while it lives
        return f"pid {pid}"


def _parent_of(pid: int) -> int:
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            return int(stream.read().rsplit(b")", 1)[1].split()[1])
    except (OSError, ValueError, IndexError):
        return 0


def count_old_name(old: str, new: str, caller_pid: int | None = None) -> None:
    as_new = os.environ.get("CMUX_NAME_AS") == new
    # kept for this program's own children: one call, one count. Another renamed tool it runs compares this to its own
    # new name, so that tool still counts its own old name.
    os.environ["CMUX_NAME_AS"] = new
    if as_new:
        return
    try:
        import json
        import time
        from pathlib import Path
        base = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state") / "cmux-names"
        base.mkdir(parents=True, exist_ok=True)
        path = base / f"{old}.json"
        try:
            data = json.loads(path.read_text())
        except (OSError, ValueError):
            data = {}
        data = data if isinstance(data, dict) else {}
        days = {k: v for k, v in (data.get("days") or {}).items() if isinstance(v, int)}
        today = time.strftime("%Y-%m-%d", time.gmtime())
        days[today] = days.get(today, 0) + 1
        parent = _cmdline(caller_pid or os.getppid())[:200]
        callers = [c for c in (data.get("callers") or []) if isinstance(c, str) and c != parent]
        data = {"schema": 1, "old": old, "new": new, "last": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "days": dict(sorted(days.items())[-14:]), "callers": ([parent] + callers)[:5]}
        tmp = path.with_name(f".{path.name}.{os.getpid()}")
        tmp.write_text(json.dumps(data, sort_keys=True) + "\n")
        os.replace(tmp, path)
    except Exception:  # noqa: BLE001  counting never costs the call
        pass


def main(argv: list[str]) -> int:
    # `count OLD NEW`, run by a shell tool: the caller to record is the shell tool's own parent
    if len(argv) == 3 and argv[0] == "count":
        count_old_name(argv[1], argv[2], _parent_of(os.getppid()) or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

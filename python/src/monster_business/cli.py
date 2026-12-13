"""The command line: MONSTER_API_KEY=mcm_… monster-business pull [--out customers.json] [--state DIR]

Prints {at, customers, removed, withdrawn} as JSON, the same as the Java command line and tools/monster-business in the web
repository. MONSTER_URL selects another server (development). The list's rollback mark and the state for withdrawn
values are kept in --state (default $MONSTER_STATE_DIR or ~/.local/state/monster-business).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .client import SERVER, MonsterBusiness
from .marks import FileMarks, default_state_dir


def _write(path: str, text: str) -> None:
    """Readable by the owner only: the file holds customers' data."""
    if os.path.exists(path):
        os.unlink(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="monster-business", description="Pull your customers' data from mycontact.monster.")
    p.add_argument("command", choices=["pull"])
    p.add_argument("--out", help="write the JSON to this file (mode 600) instead of printing it")
    p.add_argument("--state", default=None, help="directory for the list's rollback mark and the state for withdrawn values")
    args = p.parse_args(argv)
    key = os.environ.get("MONSTER_API_KEY", "").strip()
    if not key:
        print("usage: MONSTER_API_KEY=mcm_… monster-business pull [--out file.json] [--state DIR]", file=sys.stderr)
        return 2
    try:
        marks = FileMarks(args.state or default_state_dir())
        with MonsterBusiness.login(key, os.environ.get("MONSTER_URL") or SERVER, marks=marks) as monster:
            # the removals are confirmed, and the state for withdrawn values saved, only once the result is written out
            # (PROTOCOL.md §7, §8.1)
            pull = monster.pull(confirm=False)
            text = json.dumps(pull.to_json(), indent=2, ensure_ascii=False) + "\n"
            if args.out:
                _write(args.out, text)
            else:
                sys.stdout.write(text)
                sys.stdout.flush()
            try:
                monster.confirm_removed(pull)
            except Exception as e:  # noqa: BLE001
                print("monster-business: not confirmed yet, removals and withdrawn values come again with the next pull: "
                      + (str(e) or type(e).__name__), file=sys.stderr)
    except Exception as e:  # noqa: BLE001
        print("monster-business: " + (str(e) or type(e).__name__), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

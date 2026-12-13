"""Where the rollback mark of the list is kept (PROTOCOL.md §5.1): the highest list counter seen, per account."""
from __future__ import annotations

import json
import os
import tempfile


class MemoryMarks:
    """Kept while the process runs: enough for a long-running service, not for a command run now and then."""

    def __init__(self):
        self._marks: dict[str, int] = {}

    def get(self, name: str) -> int | None:
        return self._marks.get(name)

    def put(self, name: str, value: int) -> None:
        self._marks[name] = value


class FileMarks:
    """Kept in a small JSON file (mode 600) in a directory of your choice."""

    def __init__(self, directory: str):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.path = os.path.join(directory, "list-marks.json")

    def _read(self) -> dict:
        """The marks; empty only if the file does not exist. An unreadable or damaged file fails (closed)."""
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        if not isinstance(data, dict):
            raise ValueError("The rollback marks in " + self.path + " are damaged; fix or remove the file to start anew.")
        return data

    def get(self, name: str) -> int | None:
        v = self._read().get(name)
        return v if isinstance(v, int) else None

    def put(self, name: str, value: int) -> None:
        data = self._read()
        data[name] = value
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.path), prefix=".list-marks.")
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def default_state_dir() -> str:
    """$MONSTER_STATE_DIR, else $XDG_STATE_HOME/monster-business, else ~/.local/state/monster-business."""
    if os.environ.get("MONSTER_STATE_DIR"):
        return os.environ["MONSTER_STATE_DIR"]
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "monster-business")

"""Where the rollback mark of the list is kept (PROTOCOL.md §5.1): the highest list counter seen, per account. The same
place keeps the state for withdrawn values (§8.1): per account and customer only entry ids, name-part letters and the
addresses of individual mail entries, never whole cards."""
from __future__ import annotations

import json
import os
import tempfile

from .withdrawals import MemoryState


class MemoryMarks(MemoryState):
    """Kept while the process runs: enough for a long-running service, not for a command run now and then."""

    def __init__(self):
        super().__init__()
        self._marks: dict[str, int] = {}

    def get(self, name: str) -> int | None:
        return self._marks.get(name)

    def put(self, name: str, value: int) -> None:
        self._marks[name] = value


class FileMarks:
    """Kept in small JSON files (mode 600) in a directory of your choice: list-marks.json (the rollback marks) and
    withdrawn-state.json (the state for withdrawn values), the same files as the Java library's FileMarks."""

    def __init__(self, directory: str):
        os.makedirs(directory, mode=0o700, exist_ok=True)
        self.path = os.path.join(directory, "list-marks.json")
        self.state_path = os.path.join(directory, "withdrawn-state.json")

    @staticmethod
    def _load(path: str, what: str) -> dict:
        """The file's object; empty only if the file does not exist. An unreadable or damaged file fails (closed)."""
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            return {}
        except (ValueError, UnicodeDecodeError) as e:
            raise ValueError(what + " in " + path + " are damaged; fix or remove the file to start anew.") from e
        if not isinstance(data, dict):
            raise ValueError(what + " in " + path + " are damaged; fix or remove the file to start anew.")
        return data

    def _read(self) -> dict:
        return self._load(self.path, "The rollback marks")

    def get(self, name: str) -> int | None:
        v = self._read().get(name)
        return v if isinstance(v, int) else None

    def put(self, name: str, value: int) -> None:
        data = self._read()
        data[name] = value
        self._write(self.path, data, ".list-marks.")

    def load_withdrawals(self, account: str) -> dict | None:
        """The state of account's last pull, or None. A damaged file fails (closed): taking it as empty would silently
        skip the values withdrawn since."""
        v = self._load(self.state_path, "The states for withdrawn values").get(account)
        return v if isinstance(v, dict) else None

    def save_withdrawals(self, account: str, state: dict) -> None:
        data = self._load(self.state_path, "The states for withdrawn values")
        data[account] = state
        self._write(self.state_path, data, ".withdrawn-state.")

    @staticmethod
    def _write(path: str, data: dict, prefix: str) -> None:
        """Written to a new file (mode 600) and moved over the old one at once."""
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=prefix)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, path)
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

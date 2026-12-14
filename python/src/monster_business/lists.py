"""The connection list (PROTOCOL.md §5): reading, merging the inbox, keys of others, writing with compare-and-set."""
from __future__ import annotations

import logging
import math
import re
import time
import uuid
from datetime import datetime, timezone

from .crypto import (BUNDLE, Identity, SecurityError, aead_open, aead_seal, b64, b64url, derive, fingerprint, from_json,
                     to_json, unb64, verify_rotation)
from .http import ApiError

log = logging.getLogger("monster_business")

PARTS = ("out", "in", "req", "sent", "inv", "pb", "pbr", "pbx", "dlg", "dlr", "dla", "oxk", "sbw")
EVENT_MAX_AGE = 180 * 86400000
EVENTS_KEPT = 1000
_CHANGED = 5
_DR_ID = re.compile(r"[A-Za-z0-9_-]{12,32}")


def drop_seeds(lst: dict) -> bool:
    """Turns earlier identity seeds (oid, the earlier form) into oxk entries {x: X-Wing private key, b: bundle} and
    drops them, so nobody who opens the list can sign with a retired identity (PROTOCOL.md §5); True if it changed."""
    if "oid" not in lst:
        return False
    oxk = lst["oxk"] if isinstance(lst.get("oxk"), list) else []
    for seed in lst.get("oid") or []:
        if not isinstance(seed, str):
            continue
        try:
            identity = Identity(unb64(seed))
        except ValueError:
            continue
        entry = {"x": b64(identity.decryption_key()), "b": b64(identity.bundle)}
        if not any(isinstance(e, dict) and e.get("b") == entry["b"] for e in oxk):
            oxk.append(entry)
    lst["oxk"] = oxk
    del lst["oid"]
    return True


def now_ms() -> int:
    return int(time.time() * 1000)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _s(v) -> str:
    return "" if v is None else (v if isinstance(v, str) else str(v))


def entries(lst: dict, part: str) -> list:
    return [e for e in lst.get(part) or [] if isinstance(e, dict)]


class Key:
    """A user's public bundle as found: rotated (followed statements) or changed (not to be used)."""

    def __init__(self, bundle: bytes, fp: str, rotated: bool = False, changed: bool = False):
        self.bundle, self.fp, self.rotated, self.changed = bundle, fp, rotated, changed


class Lists:
    """One account's list: needs the transport, the account key, the identity and the mark store."""

    def __init__(self, transport, user_id: str, account_key: bytes, identity: Identity, marks):
        self.t, self.user, self.ak, self.me, self.marks = transport, user_id, account_key, identity, marks
        self._key = derive(account_key, "connections")
        self._aad = ("monster-list:" + user_id).encode("ascii")
        self._mark_name = "listmark." + user_id + "." + b64url(derive(account_key, "list-mark")[:12])

    # ------------------------------------------------------------------ reading (§5.1)

    def _open(self, r: dict) -> dict:
        mark = self.marks.get(self._mark_name)
        data = r.get("data")
        if data is None:
            if mark is not None:
                raise SecurityError("list_rollback: the server sent no list where there was one")
            return self._normalized({})
        lst = self._normalized(from_json(aead_open(self._key, unb64(data), self._aad)))
        lv = lst.get("lv") if isinstance(lst.get("lv"), int) else 0
        if mark is not None and lv < mark:
            raise SecurityError("list_rollback: the server sent an older list than seen before")
        if mark is None or lv > mark:
            self.marks.put(self._mark_name, lv)
        return lst

    @staticmethod
    def _normalized(lst: dict) -> dict:
        for part in PARTS:
            if not isinstance(lst.get(part), list):
                lst[part] = []
        if not isinstance(lst.get("fps"), dict):
            lst["fps"] = {}
        return lst

    @staticmethod
    def _needs_books(lst: dict) -> bool:
        return (not isinstance(lst.get("ab"), list) or not isinstance(lst.get("tg"), dict)
                or not isinstance(lst.get("abv"), (int, float)) or any(not isinstance(e.get("b"), list) for e in entries(lst, "in")))

    @staticmethod
    def _normalize_books(lst: dict) -> None:
        if not isinstance(lst.get("ab"), list):
            lst["ab"] = [{"id": str(uuid.uuid4()), "n": "Personal", "auto": True}]
        if not isinstance(lst.get("tg"), dict):
            lst["tg"] = {}
        if not isinstance(lst.get("abv"), (int, float)):
            lst["abv"] = 1
        auto = [b["id"] for b in lst["ab"] if isinstance(b, dict) and b.get("auto")]
        for e in entries(lst, "in"):
            if not isinstance(e.get("b"), list):
                e["b"] = list(auto)

    def load(self) -> dict:
        """The list with the inbox merged (written back only if there was something to merge)."""
        r = self.t.post("/api/v2/list/get", {})
        if not r.get("inbox"):
            lst = self._open(r)
            if not self._needs_books(lst) and not lst.get("oid"):
                return lst
        return self.update(None)

    # ------------------------------------------------------------------ keys of others (§5.4)

    def _identities(self, lst: dict | None) -> list:
        out = [self.me]
        for e in (lst or {}).get("oxk") or []:
            if isinstance(e, dict) and isinstance(e.get("x"), str) and isinstance(e.get("b"), str):
                try:
                    out.append(Identity.decrypt_only(unb64(e["x"]), unb64(e["b"])))
                except (ValueError, SecurityError):
                    continue
        for seed in (lst or {}).get("oid") or []:
            if isinstance(seed, str):
                try:
                    out.append(Identity(unb64(seed)))
                except ValueError:
                    continue
        return out

    def open_box(self, lst: dict | None, context: str, data: bytes):
        failure = None
        for identity in self._identities(lst):
            try:
                return identity.open_box(context, data)
            except Exception as e:  # noqa: BLE001 - the next identity may fit
                failure = e
        raise failure or SecurityError("no identity")

    @staticmethod
    def _rotated_from(pinned: str, statements, current: bytes) -> bool:
        if not isinstance(statements, list) or not statements:
            return False
        try:
            parts = [unb64(x) for x in statements]
            olds = [p[:BUNDLE] for p in parts]
            start = -1
            for i, old in enumerate(olds):
                if b64url(fingerprint(old)) == pinned:
                    start = i
            if start < 0:
                return False
            for i in range(start, len(olds)):
                nxt = olds[i + 1] if i + 1 < len(olds) else current
                if not verify_rotation(olds[i], nxt, parts[i][BUNDLE:]):
                    return False
            return True
        except (ValueError, SecurityError):
            return False

    def keys(self, lst: dict | None, ids) -> dict:
        """The bundles of users, checked against the pins of the list; pins first-seen keys into it (unwritten)."""
        wanted = sorted({i for i in ids if isinstance(i, str) and i})
        if not wanted:
            return {}
        r = self.t.post("/api/v2/keys", {"ids": wanted})
        found, rot = r.get("keys") or {}, r.get("rot") or {}
        fps = lst.get("fps") if lst is not None else None
        out = {}
        for i in wanted:
            enc = found.get(i)
            if not isinstance(enc, str):
                continue
            bundle = unb64(enc)
            fp = b64url(fingerprint(bundle))
            pinned = fps.get(i) if fps is not None else None
            if fps is not None and pinned is not None and pinned != fp:
                if self._rotated_from(pinned, rot.get(i), bundle):
                    fps[i] = fp
                    lst.setdefault("rtd", {})[i] = 1
                    out[i] = Key(bundle, fp, rotated=True)
                else:
                    out[i] = Key(bundle, fp, changed=True)
            else:
                if fps is not None:
                    fps[i] = fp
                out[i] = Key(bundle, fp)
        return out

    def key_of(self, lst: dict, user: str) -> bytes:
        k = self.keys(lst, [user]).get(user)
        if k is None:
            raise ApiError(409, "not_upgraded")
        if k.changed:
            raise ApiError(409, "key_changed")
        return k.bundle

    # ------------------------------------------------------------------ the inbox (§5.3)

    @staticmethod
    def _clean_dr(v):
        if not isinstance(v, dict) or not _DR_ID.fullmatch(_s(v.get("id"))):
            return None
        out = {"id": _s(v.get("id"))}
        if v.get("ref") is not None:
            out["ref"] = _s(v.get("ref"))[:64]
        f = []
        for x in [x for x in v.get("f") or [] if isinstance(x, dict)][:20]:
            level = x.get("l", 0)
            f.append({"t": _s(x.get("t"))[:16], "e": None if x.get("e") is None else _s(x.get("e"))[:64],
                      "l": level if isinstance(level, int) else 0, "s": _s(x.get("s"))[:16]})
        out["f"] = f
        return out

    def _apply(self, lst: dict, e: dict, sender: str) -> bool:
        """Merges one event; False for events a company client leaves to the web portal (they stay in the inbox)."""
        kind = e.get("type")
        if kind == "shared":
            if _s(e.get("o")) != sender:
                return True
            sent = next((x for x in entries(lst, "sent") if _s(x.get("o")) == sender), None)
            known = next((x for x in entries(lst, "in") if _s(x.get("m")) == _s(e.get("m"))), None)
            if known is None:
                entry = {"m": _s(e.get("m")), "o": sender, "c": _s(e.get("c"))}
                if sent is not None and isinstance(sent.get("b"), list):
                    entry["b"] = list(sent["b"])
                dr = self._clean_dr(e.get("dr"))
                if dr is not None:
                    entry["dr"] = dr
                lst["in"].append(entry)
            elif _s(known.get("o")) == sender:
                dr = self._clean_dr(e.get("dr"))
                if dr is not None:
                    known["dr"] = dr
            if sent is not None and _s(sent.get("sg")) and not any(_s(x.get("o")) == sender for x in entries(lst, "sbw")):
                lst["sbw"].append({"o": sender, "g": _s(sent.get("sg")), "c": _s(e.get("c"))})
            lst["sent"] = [x for x in lst["sent"] if not (isinstance(x, dict) and _s(x.get("o")) == sender)]
            return True
        if kind == "removed":
            entry = next((x for x in entries(lst, "in") if _s(x.get("m")) == _s(e.get("m"))), None)
            if entry is not None and _s(entry.get("o")) == sender:
                lst["in"].remove(entry)
                if not isinstance(lst.get("nts"), list):
                    lst["nts"] = []
                ref = (entry.get("dr") or {}).get("ref") if isinstance(entry.get("dr"), dict) else None
                lst["nts"].append({"m": _s(entry.get("m")), "o": sender, "ref": ref, "c": now_iso()})
            return True
        return False

    @staticmethod
    def _fresh(lst: dict, e: dict, now: int) -> bool:
        i, t = e.get("i"), e.get("t")
        if not isinstance(i, str) or not i or isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t):
            return False
        if isinstance(lst.get("ev"), dict) and i in lst["ev"]:
            return False
        floor = lst.get("evf") if isinstance(lst.get("evf"), (int, float)) else 0
        return t >= now - EVENT_MAX_AGE and t > floor

    @staticmethod
    def _remember(lst: dict, e: dict, now: int) -> None:
        ev = lst.get("ev") if isinstance(lst.get("ev"), dict) else {}
        ev[e["i"]] = min(int(e["t"]), now)
        kept = sorted(((k, v) for k, v in ev.items() if isinstance(v, (int, float)) and v >= now - EVENT_MAX_AGE), key=lambda kv: kv[1])
        floor = int(lst.get("evf", 0)) if isinstance(lst.get("evf"), (int, float)) else 0
        while len(kept) > EVENTS_KEPT:
            floor = max(floor, int(kept.pop(0)[1]))
        if floor > 0:
            lst["evf"] = floor
        lst["ev"] = dict(kept)

    def _merge(self, lst: dict, inbox) -> list:
        context = "inbox:" + self.user
        applied, opened = [], []
        for entry in inbox or []:
            try:
                o = self.open_box(lst, context, unb64(entry["data"]))
                event = from_json(o.plaintext)
                if not isinstance(event, dict):
                    raise SecurityError("not an event")
                opened.append((entry["id"], o, event))
            except Exception:  # noqa: BLE001 - unreadable: dropped
                log.warning("An inbox entry is not readable, dropped")
                applied.append(entry.get("id"))
        senders = self.keys(lst, [_s(ev.get("f")) for _, _, ev in opened])
        now = now_ms()
        for eid, o, ev in opened:
            sender = _s(ev.get("f"))
            k = senders.get(sender)
            if k is not None and k.changed:
                continue  # a changed key: waits in the inbox until someone confirms it
            try:
                if k is None:
                    raise SecurityError("unknown sender")
                o.verified_by(k.bundle, context)
            except SecurityError:
                log.warning("An inbox entry is not from its sender, dropped")
                applied.append(eid)
                continue
            if not self._fresh(lst, ev, now):
                log.warning("An inbox entry was merged before or is too old, dropped")
                applied.append(eid)
                continue
            if self._apply(lst, ev, sender):
                self._remember(lst, ev, now)
                applied.append(eid)
        return applied

    # ------------------------------------------------------------------ writing (§5.5)

    def update(self, change) -> dict:
        """Merges the inbox, applies change(list) and writes the list with compare-and-set; retried."""
        for _ in range(10):
            r = self.t.post("/api/v2/list/get", {})
            lst = self._open(r)
            applied = self._merge(lst, r.get("inbox"))
            self._normalize_books(lst)
            if change is not None:
                change(lst)
            self._normalize_books(lst)
            drop_seeds(lst)  # no identity seeds in the list (oxk instead)
            lst["lv"] = (lst.get("lv") if isinstance(lst.get("lv"), int) else 0) + 1
            data = b64(aead_seal(self._key, to_json(lst), self._aad))
            w = self.t.post("/api/v2/list/put", {"data": data, "version": r.get("version", 0), "applied": applied})
            rc = w.get("rc", -1)
            if rc == 0:
                mark = self.marks.get(self._mark_name)
                if mark is None or lst["lv"] > mark:
                    self.marks.put(self._mark_name, lst["lv"])
                return lst
            if rc != _CHANGED:
                raise ApiError(409, "conflict")
        raise ApiError(409, "conflict")

"""The connection list (PROTOCOL.md §5): reading, merging the inbox, keys of others, writing with compare-and-set."""
from __future__ import annotations

import logging
import math
import time
import urllib.parse
import uuid
from datetime import datetime, timezone

from .crypto import (BUNDLE, Identity, SecurityError, aead_open, aead_seal, b64, b64url, derive, fingerprint, from_json,
                     to_json, unb64, verify_rotation)
from . import inboxrules as rules
from .http import ApiError

log = logging.getLogger("monster_business")

PARTS = ("out", "in", "req", "sent", "inv", "pb", "pbr", "pbx", "dlg", "dlr", "dla", "oxk", "sbw", "dli", "pbi")
EVENT_MAX_AGE = 180 * 86400000
EVENTS_KEPT = 1000
MAX_TIME = 2 ** 53
_CHANGED = 5
_own_requests: dict = {}  # (account, data request id) -> is it this account's (asked once)


def _transient(e: Exception) -> bool:
    """A failure that says nothing about what was asked (network, 5xx, 429): ask again another time."""
    return not (isinstance(e, ApiError) and 400 <= e.status < 500 and e.status != 429)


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
        # what waits for the account: cleaned and capped, also what was stored before these rules (§5.3)
        return rules.tidy(lst, now_ms())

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

    def _apply(self, lst: dict, e: dict, sender: str, requests=frozenset(), now: int | None = None) -> bool:
        """Merges one event by the inbox rules (inboxrules.py): cleaned first, only what the account asked for.
        requests: the ids of data requests that are the account's own. Always True: the entry leaves the inbox."""
        now = now_ms() if now is None else now
        event = rules.clean(e, now)
        if event is not None:
            rules.apply(lst, event, sender, now, self.user, None, requests)
        return True

    def _sender_keys(self, lst: dict, ids) -> tuple:
        """The senders' keys; a sender whose lookup fails does not stop the others (later: their entries stay)."""
        wanted = sorted(set(ids))
        try:
            return self.keys(lst, wanted), set()
        except Exception as e:  # noqa: BLE001
            log.warning("The senders are looked up one by one: %s", type(e).__name__)
        found, later = {}, set()
        for i in wanted:
            try:
                found.update(self.keys(lst, [i]))
            except Exception as e:  # noqa: BLE001 - refused for this sender (4xx): its entries are dropped
                if _transient(e):
                    later.add(i)
        return found, later

    def _my_requests(self, ids) -> tuple:
        """Of these data request ids, those of this account, and those that could not be asked now (later). The
        public route names the company a request belongs to (PROTOCOL.md §5.3)."""
        mine, later = set(), set()
        for i in set(ids):
            known = _own_requests.get((self.user, i))
            if known is None:
                try:
                    r = from_json(self.t.get("/api/business/request?id=" + urllib.parse.quote(i, safe="")))
                    request = r.get("request") if isinstance(r, dict) else None
                    known = isinstance(request, dict) and request.get("u") == self.user
                    _own_requests[(self.user, i)] = known
                except Exception as e:  # noqa: BLE001
                    if _transient(e):
                        later.add(i)
                        continue
                    known = _own_requests[(self.user, i)] = False
            if known:
                mine.add(i)
        return mine, later

    @staticmethod
    def _fresh(lst: dict, e: dict, now: int) -> bool:
        i, t = e.get("i"), e.get("t")
        if not isinstance(i, str) or not i or isinstance(t, bool) or not isinstance(t, (int, float)):
            return False
        # a time is a number a double holds exactly (a huge whole number would overflow isfinite: M6)
        if isinstance(t, int) and abs(t) > MAX_TIME or isinstance(t, float) and (not math.isfinite(t) or abs(t) > MAX_TIME):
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
        """Opens the inbox entries and merges them (§5.3); returns the ids to delete with the next write. Everything
        about one entry happens inside one guard: a bad entry is dropped (put on the list of applied ones) and never
        stops the others or the pull (security review 2026-12-15, M1, M6)."""
        context = "inbox:" + self.user
        now = now_ms()
        applied, opened = [], []
        for entry in inbox if isinstance(inbox, list) else []:
            eid = entry.get("id") if isinstance(entry, dict) else None
            try:
                o = self.open_box(lst, context, unb64(entry["data"]))
                event = rules.read(o.plaintext, now)
                if event is None or eid is None:
                    raise SecurityError("not an event")
                opened.append((eid, o, event))
            except Exception as x:  # noqa: BLE001 - unreadable: dropped
                log.warning("An inbox entry is not readable, dropped: %s", type(x).__name__)
                if eid is not None:
                    applied.append(eid)
        if not opened:
            return applied
        senders, lookup_later = self._sender_keys(lst, [ev["f"] for _, _, ev in opened])
        answers = [ev["dr"]["id"] for _, _, ev in opened if ev["type"] == "shared" and ev.get("dr")]
        mine, request_later = self._my_requests(answers) if answers else (set(), set())
        for eid, o, ev in opened:
            try:
                sender = ev["f"]
                if sender in lookup_later:
                    continue
                k = senders.get(sender)
                if k is not None and k.changed:
                    continue  # a changed key: waits in the inbox until someone confirms it
                if k is None:
                    raise SecurityError("unknown sender")
                o.verified_by(k.bundle, context)
                if not self._fresh(lst, ev, now):
                    raise SecurityError("merged before or too old")
                if ev.get("dr") and ev["dr"]["id"] in request_later:
                    continue  # whose data request it answers is not known yet
                rules.apply(lst, ev, sender, now, self.user, None, mine)
                self._remember(lst, ev, now)
                applied.append(eid)
            except Exception as x:  # noqa: BLE001 - also a damaged signature, RecursionError, OverflowError
                log.warning("An inbox entry is dropped: %s", type(x).__name__)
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
            # the list always fits the server's limit: what others queued and nobody decided on goes first (M2)
            rules.tidy(lst, now_ms())
            if not rules.fit(lst, lambda x: len(to_json(x))):
                raise ApiError(409, "list_full")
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

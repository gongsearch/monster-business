"""Values a customer withdrew (PROTOCOL.md §8.1).

A pull returns full cards, so a value the customer took out of what the company sees is simply missing from the next
one. withdrawn() compares a pull's result with the state the previous pull left: per customer a fingerprint of the
card, holding only the entry ids, the name parts given, the addresses of individual mail entries (al: 1), a short hash
of each value (a value replaced under the same id is withdrawn too) and which dates had a year, never the whole card. The business terms (clause 3.1) ask the company to delete a withdrawn value within the agreed time.

The hashes are HMAC-SHA256 under a key derived from the account key (state_key; security review 2026-12-15, M21):
whoever reads the state file or a backup of it cannot confirm a guessed birthday, phone number or IBAN from it. They are
kept as vk; a state of library 1.7.0 or older has plain SHA-256 prefixes in v, which are compared once more and
replaced by the next state.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import logging
import re

from .cryptopolicy import canonical

# the entry lists of a card, then the single objects rh and aw (pseudo id: their own name), and the parts of the name
# object, in the order they are reported
LISTS = ("m", "p", "a", "e", "sm", "im", "ba", "pa", "pk", "lg", "bk", "tx", "rl", "wl", "sz", "o", "w", "cp")
SINGLES = ("rh", "aw")
KINDS = LISTS + SINGLES
NAME = ("g", "f", "m", "p", "s", "c", "lf", "nn", "ad", "pg", "pf", "pr", "ab")
# what is not the value of an entry: its id, type, label, marks and attestations (a changed type withdraws nothing)
_NOT_VALUE = ("id", "t", "l", "pf", "al", "vf", "g", "gy")
_YEAR = re.compile(r"\d{4}-", re.ASCII)


log = logging.getLogger("monster_business")


def state_key(account_key: bytes) -> bytes:
    """The key of the state's hashes for an account: derived from the account key, purpose "withdrawn-state" (§8.1)."""
    return hmac.new(account_key, b"monster-account:withdrawn-state", hashlib.sha256).digest()


def _hash(value, key: bytes | None = None) -> str:
    """A value's short hash, the first 16 hex digits: HMAC-SHA256 under key of its canonical JSON (an entry without
    _NOT_VALUE); without a key the plain SHA-256 of the earlier form."""
    if isinstance(value, dict):
        value = {k: v for k, v in value.items() if k not in _NOT_VALUE}
    text = canonical(value).encode("utf-8")
    return (hmac.new(key, text, hashlib.sha256) if key is not None else hashlib.sha256(text)).hexdigest()[:16]


def _safe(contact: dict, key: bytes | None) -> dict | None:
    """One customer's fingerprint on its own: a card that breaks it (nested too deep, a lone surrogate) must not stop
    the others (security review 2026-12-15, M7)."""
    try:
        return fingerprint(contact, key)
    except Exception as e:  # noqa: BLE001 - RecursionError, UnicodeEncodeError, …
        log.warning("A customer's card cannot be compared: %s", type(e).__name__)
        return None


def _non_empty(v) -> str | None:
    return v if isinstance(v, str) and v != "" else None


def _aliased(e: dict) -> bool:
    al = e.get("al")
    return type(al) is int and al == 1


def _entries(contact: dict, name: str) -> list:
    a = contact.get(name)
    return [e for e in a if isinstance(e, dict)] if isinstance(a, list) else []


def fingerprint(contact: dict, key: bytes | None = None) -> dict:
    """{m … cp: the ids (non-empty strings) of the card's entries, sorted; rh, aw: ["rh"], ["aw"] when the card has one;
    n: the name parts with a non-empty string, in the order g f m p s c lf nn ad pg pf pr ab; al: {id: address} of the
    mail entries with al: 1; vk: {kind: {id or name part: keyed hash of its value}} (without key: v, the plain hashes
    of the earlier form); y: the ids of e entries whose date has a year}. Empty parts are left out."""
    out, v = {}, {}
    for name in LISTS:
        hashes = {}
        for e in _entries(contact, name):
            i = _non_empty(e.get("id"))
            if i is not None and i not in hashes:
                hashes[i] = _hash(e, key)
        if hashes:
            out[name] = sorted(hashes)
            v[name] = {i: hashes[i] for i in sorted(hashes)}
    for single in SINGLES:
        o = contact.get(single)
        if isinstance(o, dict) and o:
            out[single] = [single]
            v[single] = {single: _hash(o, key)}
    n = contact.get("n")
    parts = [p for p in NAME if isinstance(n, dict) and _non_empty(n.get(p)) is not None]
    if parts:
        out["n"] = parts
        v["n"] = {p: _hash(n[p], key) for p in parts}
    if v:
        out["vk" if key is not None else "v"] = v
    years = sorted({e["id"] for e in _entries(contact, "e")
                    if _non_empty(e.get("id")) is not None and isinstance(e.get("d"), str) and _YEAR.match(e["d"])})
    if years:
        out["y"] = years
    al = {}
    for e in _entries(contact, "m"):
        i, a = _non_empty(e.get("id")), _non_empty(e.get("a"))
        if i is not None and a is not None and _aliased(e) and i not in al:
            al[i] = a
    if al:
        out["al"] = al
    return out


def _strings(o: dict, key: str) -> list:
    v = o.get(key)
    return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []


def _removed_ids(current: dict) -> set:
    return {r["userId"] for r in current.get("removed") or [] if isinstance(r, dict) and isinstance(r.get("userId"), str)}


def _customers(current: dict) -> list:
    """Each customer of the result once (the first entry of a user id), with its card or None."""
    seen, out = set(), []
    for c in current.get("customers") or []:
        if not isinstance(c, dict) or not isinstance(c.get("userId"), str) or c["userId"] in seen:
            continue
        seen.add(c["userId"])
        out.append((c["userId"], c.get("contact") if isinstance(c.get("contact"), dict) else None))
    return out


def withdrawn(previous: dict | None, current: dict, key: bytes | None = None) -> list:
    """The values withdrawn between the state of the previous pull (None if there was none) and this pull's result (the
    JSON of Pull.to_json(): at, customers, removed), as [{userId, kind, id, reason, address?, at}]. Only customers with a
    card in both count; one without a card now (unavailable) or a removed one reports nothing. Order: customers as in
    current; per customer m … cp, rh, aw (ids sorted), then n (g f m p s c lf nn ad pg pf pr ab). Reasons: removed;
    replaced (a new individual address, with the old one; or a value changed under the same id, when the previous state
    has its hash); reduced (a date whose year is now hidden).

    key: the key of the state's hashes (state_key); a previous fingerprint without keyed hashes (vk) is compared by its
    plain ones (v). A customer whose card cannot be fingerprinted reports nothing."""
    if previous is None:
        return []
    at = current.get("at") if isinstance(current.get("at"), str) else None
    removed = _removed_ids(current)
    out = []

    def item(user, kind, i, reason="removed", address=None):
        w = {"userId": user, "kind": kind, "id": i, "reason": reason}
        if address is not None:
            w["address"] = address
        w["at"] = at
        out.append(w)

    for user, contact in _customers(current):
        before = previous.get(user)
        if user in removed or contact is None or not isinstance(before, dict):
            continue
        # keyed hashes when the previous state has them (or no key is used); else its plain ones, once more
        keyed = key is not None and isinstance(before.get("vk"), dict)
        now = _safe(contact, key if keyed else None)
        if now is None:
            continue
        part = "vk" if keyed else "v"
        old_addresses = before.get("al") if isinstance(before.get("al"), dict) else {}
        old_hashes = before.get(part) if isinstance(before.get(part), dict) else {}
        new_hashes = now.get(part, {})
        old_years, new_years = set(_strings(before, "y")), set(_strings(now, "y"))

        def changed(kind, i):
            # a value changed under the same id (only when the previous state has its hash: older states have none)
            olds = old_hashes.get(kind)
            old = olds.get(i) if isinstance(olds, dict) else None
            return isinstance(old, str) and new_hashes.get(kind, {}).get(i) != old

        for name in KINDS:
            present = set(_strings(now, name))
            for i in sorted(_strings(before, name)):
                if i not in present:
                    item(user, name, i)
                    continue
                old = old_addresses.get(i) if name == "m" else None
                if isinstance(old, str):
                    entry = next((e for e in _entries(contact, "m") if e.get("id") == i), None)
                    if entry is None or entry.get("a") != old:
                        item(user, "m", i, "replaced", old)
                        continue
                if changed(name, i):
                    reduced = name == "e" and i in old_years and i not in new_years
                    item(user, name, i, "reduced" if reduced else "replaced")
        parts = set(_strings(now, "n"))
        for p in NAME:
            if p not in _strings(before, "n"):
                continue
            if p not in parts:
                item(user, "n", p)
            elif changed("n", p):
                item(user, "n", p, "replaced")
    return out


def next_state(previous: dict | None, current: dict, key: bytes | None = None) -> dict:
    """The state after current: a fingerprint for each customer of the result; a customer without a card keeps the one
    of previous; removed customers and those no longer in the result are dropped."""
    removed = _removed_ids(current)
    out = {}
    for user, contact in _customers(current):
        if user in removed:
            continue
        # a card that cannot be fingerprinted keeps the previous one, like an unavailable card
        fp = _safe(contact, key) if contact is not None else None
        if fp is None:
            fp = (previous or {}).get(user)
        if isinstance(fp, dict):
            out[user] = fp
    return out


class MemoryState:
    """The state kept while the process runs (the first pull after a restart reports nothing)."""

    def __init__(self):
        self._states: dict = {}

    def load_withdrawals(self, account: str) -> dict | None:
        s = self._states.get(account)
        return copy.deepcopy(s) if s is not None else None

    def save_withdrawals(self, account: str, state: dict) -> None:
        self._states[account] = copy.deepcopy(state)

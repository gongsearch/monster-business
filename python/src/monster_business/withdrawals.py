"""Values a customer withdrew (PROTOCOL.md §8.1).

A pull returns full cards, so a value the customer took out of what the company sees is simply missing from the next
one. withdrawn() compares a pull's result with the state the previous pull left: per customer a fingerprint of the
card, holding only the entry ids, the name parts given and the addresses of individual mail entries (al: 1), never the
whole card. The business terms (clause 3.1) ask the company to delete a withdrawn value within the agreed time.
"""
from __future__ import annotations

import copy

# the entry lists of a card and the parts of the name object, in the order they are reported
LISTS = ("m", "p", "a", "e", "sm", "im", "ba", "pa")
NAME = ("g", "f", "m", "p", "s", "c")


def _non_empty(v) -> str | None:
    return v if isinstance(v, str) and v != "" else None


def _aliased(e: dict) -> bool:
    al = e.get("al")
    return type(al) is int and al == 1


def _entries(contact: dict, name: str) -> list:
    a = contact.get(name)
    return [e for e in a if isinstance(e, dict)] if isinstance(a, list) else []


def fingerprint(contact: dict) -> dict:
    """{m, p, a, e, sm, im, ba, pa: the ids (non-empty strings) of the card's entries, sorted; n: the name parts with a non-empty string,
    in the order g f m p s c; al: {id: address} of the mail entries with al: 1}. Empty parts are left out."""
    out = {}
    for name in LISTS:
        ids = sorted({i for i in (_non_empty(e.get("id")) for e in _entries(contact, name)) if i is not None})
        if ids:
            out[name] = ids
    n = contact.get("n")
    parts = [p for p in NAME if isinstance(n, dict) and _non_empty(n.get(p)) is not None]
    if parts:
        out["n"] = parts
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


def withdrawn(previous: dict | None, current: dict) -> list:
    """The values withdrawn between the state of the previous pull (None if there was none) and this pull's result (the
    JSON of Pull.to_json(): at, customers, removed), as [{userId, kind, id, reason, address?, at}]. Only customers with a
    card in both count; one without a card now (unavailable) or a removed one reports nothing. Order: customers as in
    current; per customer m, p, a, e, sm, im, ba, pa (ids sorted), then n (g f m p s c)."""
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
        now = fingerprint(contact)
        old_addresses = before.get("al") if isinstance(before.get("al"), dict) else {}
        for name in LISTS:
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
        parts = set(_strings(now, "n"))
        for p in NAME:
            if p in _strings(before, "n") and p not in parts:
                item(user, "n", p)
    return out


def next_state(previous: dict | None, current: dict) -> dict:
    """The state after current: a fingerprint for each customer of the result; a customer without a card keeps the one
    of previous; removed customers and those no longer in the result are dropped."""
    removed = _removed_ids(current)
    out = {}
    for user, contact in _customers(current):
        if user in removed:
            continue
        fp = fingerprint(contact) if contact is not None else (previous or {}).get(user)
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

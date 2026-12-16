"""The rules for inbox events (PROTOCOL.md §5.3; security review 2026-12-15: M1, M2, M3, M5).

Everything an inbox entry carries was written by another account: it is read and merged only through this module. The
reference is the web client's src/e2e/inboxrules.js; the app's InboxRules.kt and this file are ports, all checked
against vectors/inbox-vectors.json.

 1. read(): size cap, nesting cap before parsing, must be an object; clean(): a UUID f, a known type, every field
    checked by type and length, names without control and bidi characters, unknown fields dropped.
 2. apply(): an event only speaks for its sender, and only when the account asked for it: shared needs a request of
    its own, an existing connection, a data request of its own or the team; request, pb_request and dlg_request need
    an open invite of the account, and what is granted comes from its record of that invite.
 3. tidy(), fit(): the pending parts never grow past their caps (oldest first), nor past what the server stores.
"""
from __future__ import annotations

import json
import math
import re
import secrets
from base64 import urlsafe_b64encode
from datetime import datetime, timezone

PLAINTEXT_MAX = 8192  # bytes of an event's JSON text
DEPTH_MAX = 16  # nesting of [ and { in it
NAME_MAX = 100  # code points: a name part, a display name, a label, a phonebook's name
MAIL_MAX = 254
REQ_MAX = 50
PBR_MAX = 50
PBR_PER_SENDER = 5
PBX_MAX = 100
PBX_PER_SENDER = 10
DLI_MAX = 10
PBI_MAX = 50
IN_PER_OWNER = 4
OUT_PER_RECIPIENT = 4
SBW_MAX = 100
NTS_MAX = 1000
LINK_DAYS = 7
LIST_BUDGET = 560 * 1024  # bytes of the list's JSON text; the server takes 640 KiB sealed

PERMISSIONS = ["view", "answer", "profile", "groups", "invite", "connections", "contacts", "verify", "billing", "log", "access", "account"]
NAME_FIELDS = ["f", "g", "m", "p", "s", "c", "lf", "nn", "pg", "pf", "pr", "ad"]
TYPES = ["accepted", "request", "shared", "out_added", "left", "removed", "request_closed", "request_withdrawn",
         "pb_request", "pb_cancelled", "pb_joined", "pb_rejected", "pb_removed", "pb_left", "pb_label",
         "dlg_request", "dlg_cancelled", "dlg_granted", "dlg_rejected", "dlg_changed", "dlg_removed", "dlg_left"]
PARTS = ["out", "in", "req", "sent", "inv", "pb", "pbr", "pbx", "dlg", "dlr", "dla", "sbw", "dli", "pbi"]

# all used with fullmatch
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_HASH = re.compile(r"[0-9a-f]{64}")
_LINK_ID = re.compile(r"[A-Za-z0-9_-]{16,43}")
_EVENT_ID = re.compile(r"[A-Za-z0-9_-]{1,32}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z")
_KEY = re.compile(r"[A-Za-z0-9+/_-]{20,64}={0,2}")
_REQUEST_ID = re.compile(r"[A-Za-z0-9_-]{12,32}")
# JavaScript's white space and line terminators (String.trim, \s), spelled out: Python's differ
_JS_SPACE = "\t\n\x0b\x0c\r                  　﻿"
_MAIL = re.compile("[^@" + _JS_SPACE + "]+@[^@" + _JS_SPACE + "]+")
# C0 and C1 controls, the line and paragraph separators, the bidi controls
_UNSAFE = re.compile("[\u0000-\u001f\u007f-\u009f؜‎‏‪-‮⁦-⁩  ]")
_BLANKS = re.compile(" {2,}")
_TO_BLANK = re.compile("[\t\n\x0b\x0c\r]")


def iso(ms: int | float) -> str:
    """The time as JavaScript's Date.toISOString writes it (always with milliseconds)."""
    return datetime.fromtimestamp(int(ms) / 1000, timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _str(v) -> str:
    """As JavaScript's String(v) for what the list holds (None: '')."""
    if v is None:
        return ""
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, dict):
        return "[object Object]"
    return str(v)


def _objects(lst: dict, part: str) -> list:
    v = lst.get(part)
    return [e for e in v if isinstance(e, dict)] if isinstance(v, list) else []


def find(lst: dict, part: str, field: str, value):
    return next((e for e in _objects(lst, part) if _str(e.get(field)) == _str(value)), None)


def remove(lst: dict, part: str, field: str, value) -> bool:
    a = lst.get(part)
    if not isinstance(a, list):
        return False
    for i, e in enumerate(a):
        if isinstance(e, dict) and _str(e.get(field)) == _str(value):
            del a[i]
            return True
    return False


def new_link_id() -> str:
    """A new link id: 16 random bytes, base64url."""
    return urlsafe_b64encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------- fields

def text(value, max_length: int = NAME_MAX) -> str:
    """Text from others: a string only; tab, line feed, vertical tab, form feed and carriage return become a blank, the
    unsafe characters go, runs of blanks become one, trimmed, cut after max_length code points, trimmed again."""
    if not isinstance(value, str):
        return ""
    v = _BLANKS.sub(" ", _UNSAFE.sub("", _TO_BLANK.sub(" ", value))).strip(_JS_SPACE)
    return v if len(v) <= max_length else v[:max_length].strip(_JS_SPACE)


def name(value):
    """A name object ({g, f, c, ...}: known parts only, each cleaned), or None."""
    if not isinstance(value, dict):
        return None
    out = {}
    for f in NAME_FIELDS:
        v = text(value.get(f))
        if v:
            out[f] = v
    return out or None


def _uuid(v):
    return v.lower() if isinstance(v, str) and _UUID.fullmatch(v.lower()) else None


def _matching(v, pattern):
    return v if isinstance(v, str) and pattern.fullmatch(v) else None


def _time(v, now):
    return _matching(v, _TIME) or iso(now)


def _mail(v) -> str:
    m = text(v, MAIL_MAX)
    return m if _MAIL.fullmatch(m) else ""


def permissions(v) -> list:
    """The known permission names a list holds, in their canonical order."""
    given = {x for x in v if isinstance(x, str)} if isinstance(v, list) else set()
    return [p for p in PERMISSIONS if p in given]


def _integer(v, low: int, high: int):
    """A JSON number that is a whole one in [low, high] (JavaScript's Number.isInteger), or None."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if isinstance(v, float) and (not math.isfinite(v) or not v.is_integer()):
        return None
    return int(v) if low <= v <= high else None


def _share_back(v):
    if not isinstance(v, dict):
        return None
    k, p, g, kv = _matching(v.get("k"), _KEY), _uuid(v.get("p")), _uuid(v.get("g")), _integer(v.get("kv"), 1, 10 ** 9)
    if not k or not p or not g or kv is None:
        return None
    return {"k": k, "kv": kv, "p": p, "g": g}


def data_request(dr):
    """The data request part of a shared event, cleaned, or None."""
    if not isinstance(dr, dict):
        return None
    i = _matching(dr.get("id"), _REQUEST_ID)
    if not i:
        return None
    out = {"id": i}
    ref = text(dr.get("ref"), 64)
    if ref:
        out["ref"] = ref
    fields = dr.get("f") if isinstance(dr.get("f"), list) else []
    out["f"] = [{"t": text(f.get("t"), 16), "e": None if f.get("e") is None else text(f.get("e"), 64),
                 "l": _integer(f.get("l"), 0, 9) or 0, "s": text(f.get("s"), 16)}
                for f in [f for f in fields if isinstance(f, dict)][:20]]
    return out


# ---------------------------------------------------------------------- reading an entry

def shallow(text_: str, max_depth: int = DEPTH_MAX) -> bool:
    """False if the JSON text nests [ and { deeper than max_depth (strings skipped): checked before any parser sees it."""
    depth, in_string, i, n = 0, False, 0, len(text_)
    while i < n:
        c = text_[i]
        if in_string:
            if c == "\\":
                i += 1
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            if depth > max_depth:
                return False
        elif c in "]}":
            depth -= 1
        i += 1
    return True


def _refuse_constant(name_: str):
    raise ValueError("not JSON: " + name_)


def _float(text_: str) -> float:
    return float(text_)  # 1e400 becomes inf, which clean() refuses as a time, as JavaScript does


def read(plaintext, now: int):
    """An opened box's plaintext (bytes) as a cleaned event, or None: the entry is dropped. Never raises."""
    try:
        if not isinstance(plaintext, (bytes, bytearray)) or len(plaintext) == 0 or len(plaintext) > PLAINTEXT_MAX:
            return None
        text_ = bytes(plaintext).decode("utf-8")
        if text_.startswith("﻿"):
            text_ = text_[1:]  # as the web's TextDecoder
        if not shallow(text_):
            return None
        return clean(json.loads(text_, parse_float=_float, parse_constant=_refuse_constant), now)
    except Exception:  # noqa: BLE001 - also RecursionError, OverflowError: dropped
        return None


class _Missing(Exception):
    pass


def clean(raw, now: int):
    """The event with known fields only, each of its type; None if it is no object, has no UUID f, no id and time
    (i, t), an unknown type, or lacks a field its type needs."""
    if not isinstance(raw, dict):
        return None
    f = _uuid(raw.get("f"))
    kind = raw.get("type") if isinstance(raw.get("type"), str) and raw.get("type") in TYPES else None
    i = _matching(raw.get("i"), _EVENT_ID)
    t = raw.get("t")
    if not f or not kind or not i or isinstance(t, bool) or not isinstance(t, (int, float)):
        return None
    try:
        if not math.isfinite(t):
            return None
    except OverflowError:  # a whole number no double holds: JavaScript reads it as a (finite or infinite) double
        if abs(t) >= 2 ** 1024:
            return None
        t = float(t)
    e = {"type": kind, "f": f, "i": i, "t": t}

    def need(field, value):
        if value is None:
            raise _Missing(field)
        e[field] = value

    def ident(*fields):
        for field in fields:
            need(field, _uuid(raw.get(field)))

    try:
        if kind == "accepted":
            ident("m", "r")
            need("inv", _matching(raw.get("inv"), _HASH))
            e["n"] = name(raw.get("n"))
            e["c"] = _time(raw.get("c"), now)
        elif kind == "request":
            ident("r")
            need("inv", _matching(raw.get("inv"), _HASH))
            e["n"] = name(raw.get("n"))
            e["c"] = _time(raw.get("c"), now)
            sb = _share_back(raw.get("sb"))
            if sb:
                e["sb"] = sb
        elif kind == "shared":
            ident("m", "o")
            e["c"] = _time(raw.get("c"), now)
            dr = data_request(raw.get("dr"))
            if dr:
                e["dr"] = dr
        elif kind == "out_added":
            ident("m", "r")
            e["n"] = name(raw.get("n"))
            e["c"] = _time(raw.get("c"), now)
        elif kind in ("left", "removed"):
            ident("m")
        elif kind == "request_closed":
            ident("o")
        elif kind == "dlg_rejected":
            ident("u")
        elif kind in ("request_withdrawn", "dlg_cancelled"):
            ident("r")
        elif kind == "pb_request":
            ident("pb", "r")
            need("inv", _matching(raw.get("inv"), _LINK_ID))
            e["nm"] = text(raw.get("nm"))
            e["mail"] = _mail(raw.get("mail"))
            e["l"] = text(raw.get("l"))
            e["c"] = _time(raw.get("c"), now)
        elif kind == "pb_cancelled":
            ident("pb", "r")
        elif kind == "pb_joined":
            ident("pb", "s", "p")
        elif kind in ("pb_rejected", "pb_removed"):
            ident("pb")
        elif kind in ("pb_left", "pb_label"):
            ident("pb", "s")
            e["l"] = text(raw.get("l")) if kind == "pb_label" else ""
        elif kind == "dlg_request":
            ident("r")
            need("inv", _matching(raw.get("inv"), _LINK_ID))
            e["nm"] = text(raw.get("nm"))
            e["c"] = _time(raw.get("c"), now)
        elif kind == "dlg_granted":
            ident("id", "u")
            e["nm"] = text(raw.get("nm"))
            e["p"] = permissions(raw.get("p"))
            e["exp"] = _matching(raw.get("exp"), _TIME)
        elif kind == "dlg_changed":
            ident("id")
            e["p"] = permissions(raw.get("p"))
            e["exp"] = _matching(raw.get("exp"), _TIME)
        elif kind in ("dlg_removed", "dlg_left"):
            ident("id")
    except _Missing:
        return None
    return e


# ---------------------------------------------------------------------- merging

def retire_aliases(lst: dict, entry) -> None:
    """A connection ends: its individual mail addresses stay known as retired (list.ald)."""
    if not isinstance(entry, dict) or entry.get("alp") is None:
        return
    if not isinstance(lst.get("ald"), list):
        lst["ald"] = []
    kept = {"r": entry.get("r"), "n": entry.get("n"), "t": entry.get("t") or "person", "alp": entry.get("alp"), "alg": entry.get("alg") or 0,
            "alr": entry["alr"] if isinstance(entry.get("alr"), list) else [], "c": entry.get("c"),
            "until": iso(datetime.now(timezone.utc).timestamp() * 1000)}
    if entry.get("alx"):
        kept["alx"] = True
    if entry.get("pah") and not entry.get("alx"):
        kept["given"] = True
    lst["ald"].append(kept)
    lst["ald"] = lst["ald"][-1000:]


def _millis(v):
    if not isinstance(v, str):
        return None
    try:
        d = datetime.fromisoformat(re.sub(r"(\.[0-9]{6})[0-9]+", r"\1", v).replace("Z", "+00:00"))
    except ValueError:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.timestamp() * 1000


def is_open(entry, now) -> bool:
    """True for a link or invite of the account that has not ended."""
    if not isinstance(entry, dict):
        return False
    end = _millis(entry.get("e"))
    return end is not None and end > now


def parts(lst: dict) -> dict:
    for part in PARTS:
        if not isinstance(lst.get(part), list):
            lst[part] = []
    return lst


def apply(lst: dict, e, sender: str, now: int, me: str | None = None, team: str | None = None, requests=frozenset()) -> bool:
    """Merges one cleaned event into the list (each one idempotent). sender: the verified sender's id (the event's f);
    me: the account's id; team: the pinned team account or None; requests: the ids of data requests that are the
    account's own. True if it was applied, False if a rule dropped it; either way the entry leaves the inbox."""
    parts(lst)
    if not isinstance(e, dict) or e.get("f") != sender:
        return False
    kind = e.get("type")

    def count(part, field):
        return sum(1 for x in _objects(lst, part) if x.get(field) == sender)

    if kind == "accepted":
        if e.get("r") != sender:
            return False
        inv = find(lst, "inv", "id", e.get("inv"))
        if not is_open(inv, now) or inv.get("a"):
            return False
        if find(lst, "out", "m", e.get("m")):
            return True
        if count("out", "r") >= OUT_PER_RECIPIENT:
            return False
        lst["out"].append({"m": e["m"], "r": sender, "g": _str(inv.get("g")), "t": "person", "n": e.get("n"), "c": e.get("c")})
        if inv.get("kind") == "single":
            remove(lst, "inv", "id", e.get("inv"))
        return True
    if kind == "request":
        if e.get("r") != sender:
            return False
        inv = find(lst, "inv", "id", e.get("inv"))
        if not is_open(inv, now) or not inv.get("a"):
            return False
        remove(lst, "req", "r", sender)
        entry = {"r": sender, "g": _str(inv.get("g")), "n": e.get("n"), "c": e.get("c"), "inv": e.get("inv")}
        if e.get("sb"):
            entry["sb"] = e["sb"]
        lst["req"].append(entry)
        return True
    if kind == "shared":
        if e.get("o") != sender:
            return False
        sent = find(lst, "sent", "o", sender)
        dr = e.get("dr") if isinstance(e.get("dr"), dict) and e["dr"].get("id") in requests else None
        is_team = bool(team) and (sender == team or me == team)
        # only what the account asked for: its request to them, a connection with them, its data request, the team
        if not sent and not find(lst, "out", "r", sender) and not find(lst, "in", "o", sender) and not dr and not is_team:
            return False
        known = find(lst, "in", "m", e.get("m"))
        if known:
            if known.get("o") != sender:
                return False
            if dr:
                known["dr"] = dr
        else:
            entry = {"m": e["m"], "o": sender, "c": e.get("c")}
            if sent and isinstance(sent.get("b"), list):
                entry["b"] = list(sent["b"])
            if dr:
                entry["dr"] = dr
            theirs = [x for x in _objects(lst, "in") if x.get("o") == sender]
            if len(theirs) >= IN_PER_OWNER:
                remove(lst, "in", "m", theirs[0].get("m"))
            lst["in"].append(entry)
        if sent and sent.get("sg") and not find(lst, "sbw", "o", sender):
            lst["sbw"].append({"o": sender, "g": _str(sent.get("sg")), "c": e.get("c")})
        remove(lst, "sent", "o", sender)
        return True
    if kind == "out_added":
        if e.get("r") != sender:
            return False
        offered = find(lst, "sbw", "o", sender)
        if not offered:
            return False
        remove(lst, "sbw", "o", sender)
        if not find(lst, "out", "m", e.get("m")):
            lst["out"].append({"m": e["m"], "r": sender, "g": offered.get("g"), "t": "person", "n": e.get("n"), "c": e.get("c")})
        return True
    if kind == "left":
        entry = find(lst, "out", "m", e.get("m"))
        if not entry or entry.get("r") != sender:
            return False
        retire_aliases(lst, entry)
        remove(lst, "out", "m", e.get("m"))
        return True
    if kind == "removed":
        entry = find(lst, "in", "m", e.get("m"))
        if not entry or entry.get("o") != sender:
            return False
        remove(lst, "in", "m", e.get("m"))
        nts = lst["nts"] if isinstance(lst.get("nts"), list) else []
        ref = entry["dr"].get("ref") if isinstance(entry.get("dr"), dict) else None
        nts.append({"m": entry.get("m"), "o": sender, "ref": ref, "c": iso(now)})
        lst["nts"] = nts[-NTS_MAX:]
        return True
    if kind == "request_closed":
        return e.get("o") == sender and remove(lst, "sent", "o", sender)
    if kind == "request_withdrawn":
        return e.get("r") == sender and remove(lst, "req", "r", sender)
    if kind == "pb_request":
        if e.get("r") != sender:
            return False
        link = find(lst, "pbi", "id", e.get("inv"))
        if not is_open(link, now) or link.get("pb") != e.get("pb"):
            return False
        remove(lst, "pbi", "id", e.get("inv"))
        lst["pbr"] = [r for r in _objects(lst, "pbr") if not (r.get("pb") == e.get("pb") and r.get("r") == sender)]
        lst["pbr"].append({"pb": e["pb"], "r": sender, "nm": e.get("nm"), "mail": e.get("mail"), "l": e.get("l"), "inv": e.get("inv"), "c": e.get("c")})
        return True
    if kind == "pb_cancelled":
        if e.get("r") != sender:
            return False
        before = _objects(lst, "pbr")
        lst["pbr"] = [r for r in before if not (r.get("pb") == e.get("pb") and r.get("r") == sender)]
        return len(lst["pbr"]) < len(before)
    if kind == "pb_joined":
        entry = find(lst, "pb", "id", e.get("pb"))
        if not entry or entry.get("st") != "pending" or entry.get("by") != sender:
            return False
        entry.update({"st": "active", "s": e.get("s"), "p": e.get("p"), "sg": 1})
        return True
    if kind in ("pb_rejected", "pb_removed"):
        entry = find(lst, "pb", "id", e.get("pb"))
        if not entry:
            return False
        if entry.get("st") == "pending":
            if entry.get("by") != sender:
                return False
            remove(lst, "pb", "id", e.get("pb"))
        elif kind == "pb_removed":
            entry["chk"] = 1
        else:
            return False
        return True
    if kind in ("pb_left", "pb_label"):
        entry = find(lst, "pb", "id", e.get("pb"))
        if not entry or entry.get("st") != "active":
            return False
        lst["pbx"] = [x for x in _objects(lst, "pbx") if not (x.get("pb") == e.get("pb") and x.get("r") == sender and x.get("t") == kind)]
        if count("pbx", "r") >= PBX_PER_SENDER:
            return False
        lst["pbx"].append({"pb": e["pb"], "r": sender, "t": kind, "s": e.get("s"), "l": e.get("l")})
        return True
    if kind == "dlg_request":
        if e.get("r") != sender:
            return False
        link = find(lst, "dli", "id", e.get("inv"))
        if not is_open(link, now):
            return False
        remove(lst, "dli", "id", e.get("inv"))
        remove(lst, "dlr", "r", sender)
        lst["dlr"].append({"r": sender, "nm": e.get("nm"), "inv": e.get("inv"), "p": permissions(link.get("p")),
                           "exp": _matching(link.get("exp"), _TIME), "c": e.get("c")})
        return True
    if kind == "dlg_cancelled":
        return e.get("r") == sender and remove(lst, "dlr", "r", sender)
    if kind == "dlg_granted":
        entry = find(lst, "dla", "u", sender)
        if not entry or e.get("u") != sender:
            return False
        entry.update({"st": "active", "id": e.get("id"), "nm": e.get("nm"), "p": e.get("p"), "exp": e.get("exp")})
        return True
    if kind == "dlg_rejected":
        return e.get("u") == sender and remove(lst, "dla", "u", sender)
    if kind in ("dlg_changed", "dlg_removed"):
        entry = find(lst, "dla", "id", e.get("id"))
        if not entry or entry.get("u") != sender:
            return False
        if kind == "dlg_changed":
            entry.update({"p": e.get("p"), "exp": e.get("exp")})
        else:
            remove(lst, "dla", "id", e.get("id"))
        return True
    if kind == "dlg_left":
        entry = find(lst, "dlg", "id", e.get("id"))
        if not entry or entry.get("u") != sender:
            return False
        remove(lst, "dlg", "id", e.get("id"))
        return True
    return False


# ---------------------------------------------------------------------- the pending parts stay small

def _utf16(s: str):
    return s.encode("utf-16-be", "surrogatepass")  # compares as JavaScript compares strings


def _newest(array: list, max_entries: int) -> list:
    """The newest max_entries entries (by c; the order of the others is kept)."""
    if len(array) <= max_entries:
        return array
    order = sorted(range(len(array)), key=lambda i: _utf16(_str(array[i].get("c"))))
    drop = set(order[:len(array) - max_entries])
    return [x for i, x in enumerate(array) if i not in drop]


def _per_sender(array: list, field: str, max_entries: int) -> list:
    """At most max_entries entries per value of field, the later ones kept."""
    seen, out = {}, []
    for x in reversed(array):
        k = _str(x.get(field))
        if seen.get(k, 0) >= max_entries:
            continue
        seen[k] = seen.get(k, 0) + 1
        out.append(x)
    out.reverse()
    return out


def tidy(lst: dict, now: int) -> dict:
    """On every read and write of the list: what waits for the account is cleaned again and capped (entries stored
    before these rules too). The oldest go first."""
    parts(lst)

    def link_id(v):
        return bool(_LINK_ID.fullmatch(_str(v)))

    def time_or_empty(v):
        return _matching(v, _TIME) or ""

    lst["dli"] = _newest([x for x in _objects(lst, "dli") if link_id(x.get("id")) and is_open(x, now)], DLI_MAX)
    lst["pbi"] = _newest([x for x in _objects(lst, "pbi") if link_id(x.get("id")) and is_open(x, now)], PBI_MAX)
    req = []
    for x in _objects(lst, "req"):
        if not _uuid(x.get("r")) or not _HASH.fullmatch(_str(x.get("inv"))):
            continue
        entry = {"r": _uuid(x.get("r")), "g": _utf16(_str(x.get("g")))[:72].decode("utf-16-be", "surrogatepass"), "n": name(x.get("n")),
                 "c": time_or_empty(x.get("c")), "inv": x.get("inv")}
        sb = _share_back(x.get("sb"))
        if sb:
            entry["sb"] = sb
        req.append(entry)
    lst["req"] = _newest(_per_sender(req, "r", 1), REQ_MAX)
    lst["pbr"] = _newest(_per_sender(
        [{"pb": _uuid(x.get("pb")), "r": _uuid(x.get("r")), "nm": text(x.get("nm")), "mail": _mail(x.get("mail")), "l": text(x.get("l")),
          "inv": x.get("inv"), "c": time_or_empty(x.get("c"))}
         for x in _objects(lst, "pbr") if _uuid(x.get("r")) and _uuid(x.get("pb")) and link_id(x.get("inv"))], "r", PBR_PER_SENDER), PBR_MAX)
    lst["pbx"] = _per_sender(
        [{"pb": x.get("pb"), "r": x.get("r"), "t": x.get("t"), "s": x.get("s"), "l": text(x.get("l"))}
         for x in _objects(lst, "pbx") if _uuid(x.get("r")) and _uuid(x.get("pb")) and _uuid(x.get("s")) and x.get("t") in ("pb_left", "pb_label")],
        "r", PBX_PER_SENDER)[-PBX_MAX:]
    lst["dlr"] = _per_sender(
        [{"r": _uuid(x.get("r")), "nm": text(x.get("nm")), "inv": x.get("inv"), "p": permissions(x.get("p")),
          "exp": _matching(x.get("exp"), _TIME), "c": time_or_empty(x.get("c"))}
         for x in _objects(lst, "dlr") if _uuid(x.get("r")) and link_id(x.get("inv"))], "r", 1)[-DLI_MAX:]
    lst["sbw"] = _objects(lst, "sbw")[-SBW_MAX:]
    return lst


def fit(lst: dict, size, budget: int = LIST_BUDGET) -> bool:
    """The list must fit the server's limit: while its JSON text is over the budget, what others put there and the
    account did not decide on yet goes, oldest first (pbx, then pbr, then req). True if it fits now. size(list): the
    bytes of its JSON text."""
    for part in ("pbx", "pbr", "req"):
        while size(lst) > budget and _objects(lst, part):
            entries = _objects(lst, part)
            lst[part] = entries[1:] if part == "pbx" else _newest(entries, len(entries) - 1)
    return size(lst) <= budget

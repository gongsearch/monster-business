"""The security check of keys and certificates in a card (PROTOCOL.md §8.2, API docs/pgp-keys-draft.md §8).

A port of the Kotlin CryptoPolicy (and the web's keypolicy.js and policyload.js): rules the server publishes as data
(GET /api/crypto-policy, signed by the attestation key, context monster-crypto-policy) or the copy shipped with this
package (crypto-policy.json); the newer version wins. A rule holds conditions only; one with a field this client does
not know never matches.

    from monster_business import cryptopolicy
    verdict = cryptopolicy.check(entry)    # None: fingerprint only; else .level (None, note, weak, insecure), .reasons
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from importlib import resources

from . import keys
from .crypto import unb64, verify

CONTEXT = "monster-crypto-policy"
LEVELS = ("note", "weak", "insecure")  # worst last
_META = {"kind", "level", "reason", "source"}
_CONDITIONS = {"alg", "bitsBelow", "curves", "hash", "keyVersion", "validityDaysOver", "expiresWithinDays", "noPostQuantum"}
_DAY = 86400


@dataclass
class Facts:
    """What a rule looks at: kind, key version, signature hash, validity in days, expiry (seconds), post-quantum, key parts."""
    kind: str
    key_version: int | None
    hash: str | None
    validity_days: int | None
    expires: int | None
    post_quantum: bool
    keys: list


def key_facts(k: keys.PgpFacts) -> Facts:
    """The facts of an OpenPGP key (the web's keyFacts)."""
    return Facts("openpgp", k.version, k.hash, (k.expires - k.created) // _DAY if k.expires is not None else None,
                 k.expires, any(p.pq for p in k.parts), k.parts)


def cert_facts(c: keys.CertFacts) -> Facts:
    """The facts of a certificate (the web's certFacts)."""
    return Facts("smime", None, c.hash, c.validity_days, c.not_after, c.key.pq, [c.key])


@dataclass
class Reason:
    level: str
    reason: str
    source: str | None


@dataclass
class Verdict:
    """The worst matching level (None: none) and every matching reason once, worst first."""
    level: str | None
    reasons: list


def _list(x) -> list:
    return x if isinstance(x, list) else [x]


def _num(x):
    return x if isinstance(x, (int, float)) and not isinstance(x, bool) else None


def _contains(values: list, x) -> bool:
    # JavaScript's includes: no number equals a boolean (Python's True == 1 does)
    return any(v == x and isinstance(v, bool) == isinstance(x, bool) for v in values)


def _matches(rule: dict, f: Facts, now: int) -> bool:
    if rule.get("kind") != f.kind or rule.get("level") not in LEVELS or not isinstance(rule.get("reason"), str):
        return False
    if any(k not in _META and k not in _CONDITIONS for k in rule):
        return False
    # conditions on one key part (primary key or a subkey): one part must meet all of them
    if "alg" in rule or "bitsBelow" in rule or "curves" in rule:
        below = _num(rule.get("bitsBelow"))

        def part(k) -> bool:
            return (("alg" not in rule or _contains(_list(rule["alg"]), k.alg))
                    and ("bitsBelow" not in rule or (k.bits is not None and below is not None and k.bits < below))
                    and ("curves" not in rule or _contains(_list(rule["curves"]), k.curve)))

        if not any(part(k) for k in f.keys):
            return False
    if "hash" in rule and not _contains(_list(rule["hash"]), f.hash):
        return False
    if "keyVersion" in rule and not _contains(_list(rule["keyVersion"]), f.key_version):
        return False
    if "validityDaysOver" in rule:
        n = _num(rule["validityDaysOver"])
        if not (f.validity_days is not None and n is not None and f.validity_days > n):
            return False
    if "expiresWithinDays" in rule:
        n = _num(rule["expiresWithinDays"])
        if not (f.expires is not None and n is not None and now <= f.expires and f.expires - now <= n * _DAY):
            return False
    if "noPostQuantum" in rule and (not f.post_quantum) != (rule["noPostQuantum"] is True):
        return False
    return True


def evaluate(policy: dict | None, f: Facts, now: int | None = None) -> Verdict:
    """The verdict of the rules on the facts at now (seconds since 1970)."""
    now = int(time.time()) if now is None else now
    rules = policy.get("rules") if isinstance(policy, dict) else None
    reasons: list[Reason] = []
    for rule in rules if isinstance(rules, list) else []:
        if not isinstance(rule, dict) or not _matches(rule, f, now):
            continue
        source = rule.get("source") if isinstance(rule.get("source"), str) else None
        r = Reason(rule["level"], rule["reason"], source)
        known = next((i for i, x in enumerate(reasons) if x.reason == r.reason), -1)
        if known < 0:
            reasons.append(r)
        elif LEVELS.index(r.level) > LEVELS.index(reasons[known].level):
            reasons[known] = r
    reasons.sort(key=lambda x: -LEVELS.index(x.level))  # stable: rule order within a level
    return Verdict(reasons[0].level if reasons else None, reasons)


REVOKED = "revoked"


def key_verdict(policy: dict | None, k: keys.PgpFacts, now: int | None = None) -> Verdict:
    """The verdict of an OpenPGP key: the rules' verdict, or REVOKED (worse than insecure) first when it is revoked (K8)."""
    v = evaluate(policy, key_facts(k), now)
    if not k.revoked:
        return v
    return Verdict(REVOKED, [Reason(REVOKED, REVOKED, None)] + v.reasons)


def check(e: dict, policy: dict | None = None, now: int | None = None) -> Verdict | None:
    """The verdict on a card entry with its key, or None (fingerprint only, not readable, or a stored fp that is not
    the key's). policy: current()."""
    ky = e.get("ky") if isinstance(e.get("ky"), str) else None
    if keys._blank(ky) or keys.entry_error(e) is not None:
        return None
    policy = current() if policy is None else policy
    if e.get("t") == keys.SMIME:
        c = keys.cert(ky)
        return evaluate(policy, cert_facts(c), now) if c is not None else None
    k = keys.pgp(ky)
    return key_verdict(policy, k, now) if k is not None else None


VERSION = re.compile(r"\d{4}-\d{2}-\d{2}\.[1-9]\d{0,3}", re.ASCII)
"""A policy version: the date, a dot, the number of the day (security review K21)."""


def compare_versions(a: str | None, b: str | None) -> int:
    """-1, 0, 1: "2026-12-14.1" style versions (date, then the number of the day). A version not of that form is
    older than every well-formed one (K21: a signed "9" must not win for good)."""
    ok_a = isinstance(a, str) and VERSION.fullmatch(a) is not None
    ok_b = isinstance(b, str) and VERSION.fullmatch(b) is not None
    if not ok_a or not ok_b:
        return 0 if ok_a == ok_b else (1 if ok_a else -1)
    da, na = a.split(".")
    db, nb = b.split(".")
    if da != db:
        return -1 if da < db else 1
    return (int(na) > int(nb)) - (int(na) < int(nb))


def _utf16(s: str) -> bytes:
    """Compares as JavaScript compares strings (UTF-16 code units)."""
    return s.encode("utf-16-be", "surrogatepass")


def _well_formed(p) -> bool:
    return (isinstance(p, dict) and p.get("v") == 1 and not isinstance(p.get("v"), bool) and isinstance(p.get("version"), str)
            and VERSION.fullmatch(p["version"]) is not None
            and isinstance(p.get("rules"), list) and (p.get("texts") is None or isinstance(p.get("texts"), dict)))


def canonical(value) -> str:
    """JSON with sorted keys at every level, written as JavaScript's JSON.stringify writes it."""
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(value[k])
                              for k in sorted(value, key=_utf16)) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, float) and value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def verify_policy(signed, bundle: bytes) -> dict | None:
    """The policy without sig and fp if the attestation key (its bundle) signed it; else None."""
    if not _well_formed(signed) or not isinstance(signed.get("sig"), str):
        return None
    rest = {k: v for k, v in signed.items() if k not in ("sig", "fp")}
    try:
        ok = verify(bundle, CONTEXT, bytes(32), canonical(rest).encode("utf-8"), unb64(signed["sig"]))
    except Exception:  # noqa: BLE001 - a broken signature or bundle
        return None
    return rest if ok else None


def newer(a: dict | None, b: dict | None) -> dict | None:
    """The newer of two policies (None-safe)."""
    if not _well_formed(a):
        return b if _well_formed(b) else None
    if not _well_formed(b):
        return a
    return b if compare_versions(b["version"], a["version"]) > 0 else a


def reason_text(p: dict | None, reason: str, lang: str | None) -> str:
    """The rule file's own text of a reason in a language, else English, else the key."""
    texts = p.get("texts") if isinstance(p, dict) else None
    t = texts.get(reason) if isinstance(texts, dict) else None

    def s(k: str):
        v = t.get(k) if isinstance(t, dict) else None
        return v if isinstance(v, str) and v else None

    return s(lang or "") or s((lang or "")[:2]) or s("en") or reason


_built_in: dict | None = None
_current: dict | None = None


def built_in() -> dict:
    """The copy shipped with this package (the API's src/main/resources/crypto-policy.json)."""
    global _built_in
    if _built_in is None:
        _built_in = json.loads(resources.files(__package__).joinpath("crypto-policy.json").read_text("utf-8"))
    return _built_in


def current() -> dict:
    """The policy in force: the shipped copy, or the server's (checked) when newer (use())."""
    return _current or built_in()


def use(signed, bundle: bytes) -> dict:
    """Takes the server's rule file (GET /api/crypto-policy) if the attestation key (the pinned one, its bundle) signed
    it and it is newer than the copy in force; returns the policy in force. Never backwards within the process: an
    older file, even a genuinely signed one (they are public), or one that does not check keeps the newest one seen
    (security review 2026-12-14 A5, API review K13). A caller that keeps the file between runs keeps the newest one."""
    global _current
    _current = newer(current(), verify_policy(signed, bundle))
    return current()

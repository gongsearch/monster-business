"""The formats of PROTOCOL.md §2, §3 and §6: AES-GCM, HKDF, identities, hybrid signatures, boxes, attestations."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

BUNDLE = 1 + 1216 + 32 + 1952
SIGNATURE = 64 + 3309
XWING_CIPHERTEXT = 1120
_XWING_LABEL = b"\\.//^\\"


class SecurityError(Exception):
    """Data that does not check out: a wrong key, a bad signature, a list older than one seen before."""


# ---------------------------------------------------------------------- encodings (§2.1)

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


_SURROGATE = re.compile("[\ud800-\udfff]")


def to_json(value) -> bytes:
    """JSON as the other clients write it. A lone surrogate in a string (JSON can carry one as an escape) is written
    as that escape again, as JavaScript's JSON.stringify does: it must never make a list unwritable (M6)."""
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        return _SURROGATE.sub(lambda m: "\\u%04x" % ord(m.group()), text).encode("utf-8")


def well_formed(value):
    """A copy with every lone surrogate in a string replaced by U+FFFD: what is handed to the caller can be encoded."""
    if isinstance(value, str):
        return value if value.isascii() else _SURROGATE.sub("\ufffd", value)
    if isinstance(value, dict):
        return {well_formed(k): well_formed(v) for k, v in value.items()}
    if isinstance(value, list):
        return [well_formed(v) for v in value]
    return value


def _finite(text: str) -> float:
    v = float(text)
    if not math.isfinite(v):
        raise ValueError("a number out of range: " + text[:20])
    return v


def _no_constant(name: str):
    raise ValueError("not JSON: " + name)


# How deep JSON that others wrote may nest (the app's Json.MAX_DEPTH; security review 2026-12-15, M1/M7): real data
# stays far below (the list about 6, a view about 7 levels).
MAX_DEPTH = 16


def json_shallow(text: str, max_depth: int = MAX_DEPTH) -> bool:
    """True if text is plain JSON nested at most max_depth levels, checked without recursion before any parser sees it
    (the app's Json.shallow, the same rules): strings only in double quotes and only where a value or key starts,
    outside strings only JSON's punctuation, numbers and the letters of true, false and null."""
    depth, last, i, n = 0, " ", 0, len(text)
    while i < n:
        ch = text[i]
        if ch == '"':
            if last not in " {[,:":
                return False
            i += 1
            while True:
                if i >= n:
                    return False
                s = text[i]
                if s == "\\":
                    i += 1
                elif s == '"':
                    break
                i += 1
            last = '"'
        elif ch in "{[":
            if last not in " {[,:":
                return False
            depth += 1
            if depth > max_depth:
                return False
            last = ch
        elif ch in "}]":
            depth -= 1
            if depth < 0:
                return False
            last = ch
        elif ch in ",:":
            last = ch
        elif ch in " \n\r\t":
            pass
        elif "0" <= ch <= "9" or "a" <= ch <= "z" or ch in "E+-.":
            if last in '"}]':
                return False
            last = "x"
        else:
            return False
        i += 1
    return depth == 0


def _plain(value) -> None:
    """Refuses what the other clients cannot hold: whole numbers beyond 64 bits. Walks without recursion."""
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
        elif isinstance(v, int) and not isinstance(v, bool) and not -(1 << 63) <= v < (1 << 64):
            raise ValueError("a number out of range")


def from_json(data: bytes):
    """JSON as the other clients read it: numbers out of range (1e400, whole numbers beyond 64 bits) and NaN/Infinity
    are refused, not infinite; so is JSON nested deeper than MAX_DEPTH (ValueError). A lone surrogate in a string is
    kept (to_json writes it back as it came)."""
    text = data.decode("utf-8")
    if not json_shallow(text):
        raise ValueError("JSON not plain or nested too deep")
    try:
        value = json.loads(text, parse_float=_finite, parse_constant=_no_constant)
    except RecursionError:
        raise ValueError("JSON nested too deep") from None
    _plain(value)
    return value


# ---------------------------------------------------------------------- primitives (§2.2)

def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(key: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode("ascii")).derive(key)


def derive(account_key: bytes, purpose: str) -> bytes:
    return hmac_sha256(account_key, ("monster-account:" + purpose).encode("utf-8"))


def aead_seal(key: bytes, plaintext: bytes, aad: bytes | None) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_open(key: bytes, sealed: bytes, aad: bytes | None) -> bytes:
    """Raises cryptography.exceptions.InvalidTag if the blob was changed or key/AAD do not fit."""
    if len(sealed) < 12 + 16:
        raise SecurityError("ciphertext too short")
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


def view_aad(view_id: str, key_version: int) -> bytes:
    return uuid.UUID(view_id).bytes + key_version.to_bytes(4, "big")


# ---------------------------------------------------------------------- identities, signatures, boxes (§3)

def fingerprint(bundle: bytes) -> bytes:
    return hashlib.sha256(bundle).digest()


def _parts(bundle: bytes):
    if len(bundle) != BUNDLE or bundle[0] != 1:
        raise SecurityError("not a public bundle")
    return bundle[1:1217], bundle[1217:1249], bundle[1249:BUNDLE]


def _frame(context: str, recipient_fp: bytes, message: bytes) -> bytes:
    ctx = context.encode("ascii")
    if len(ctx) > 0xFFFF or len(recipient_fp) != 32:
        raise ValueError("bad signature frame")
    return b"monster-sig-v1" + len(ctx).to_bytes(2, "big") + ctx + recipient_fp + message


def verify(bundle: bytes, context: str, recipient_fp: bytes, message: bytes, signature: bytes) -> bool:
    """True only if both the Ed25519 and the ML-DSA-65 signature hold (§3.3)."""
    if signature is None or len(signature) != SIGNATURE:
        return False
    _, ed, ml = _parts(bundle)
    framed = _frame(context, recipient_fp, message)
    try:
        Ed25519PublicKey.from_public_bytes(ed).verify(signature[:64], framed)
        MLDSA65PublicKey.from_public_bytes(ml).verify(signature[64:], framed)
        return True
    except InvalidSignature:
        return False


class Identity:
    """An account's keys, derived from its 32-byte identity seed (§3.1); or decrypt-only (decrypt_only)."""

    def __init__(self, seed: bytes):
        if len(seed) != 32:
            raise ValueError("identity seed must be 32 bytes")
        self.seed = bytes(seed)
        self._xwing(hkdf(seed, "monster-xwing-v1"))
        ed = Ed25519PrivateKey.from_private_bytes(hkdf(seed, "monster-ed25519-v1"))
        ml = MLDSA65PrivateKey.from_seed_bytes(hkdf(seed, "monster-mldsa65-v1"))
        self.bundle = (b"\x01" + self._xwing_public + ed.public_key().public_bytes_raw() + ml.public_key().public_bytes_raw())
        self.fingerprint = fingerprint(self.bundle)

    def _xwing(self, xwing_private: bytes) -> None:
        self._xwing_private = bytes(xwing_private)
        expanded = hashlib.shake_256(self._xwing_private).digest(96)
        self._mlkem = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self._x25519 = X25519PrivateKey.from_private_bytes(expanded[64:])
        self._x25519_public = self._x25519.public_key().public_bytes_raw()
        self._xwing_public = self._mlkem.public_key().public_bytes_raw() + self._x25519_public

    @classmethod
    def decrypt_only(cls, xwing_private: bytes, bundle: bytes) -> "Identity":
        """An identity that only opens boxes: its X-Wing private key (decryption_key()) and its public bundle, whose
        X-Wing part must be the key's (an earlier identity in the list's oxk, PROTOCOL.md §5)."""
        if len(xwing_private) != 32:
            raise ValueError("X-Wing private key must be 32 bytes")
        xwing, _, _ = _parts(bundle)
        identity = cls.__new__(cls)
        identity.seed = None
        identity._xwing(xwing_private)
        if not hmac.compare_digest(identity._xwing_public, xwing):
            raise SecurityError("the X-Wing key does not match the bundle")
        identity.bundle = bytes(bundle)
        identity.fingerprint = fingerprint(identity.bundle)
        return identity

    def decryption_key(self) -> bytes:
        """The X-Wing private key (HKDF(seed, "monster-xwing-v1")): opens boxes, cannot sign."""
        return self._xwing_private

    def _decapsulate(self, ct: bytes) -> bytes:
        ct_m, ct_x = ct[:1088], ct[1088:XWING_CIPHERTEXT]
        ss_m = self._mlkem.decapsulate(ct_m)
        ss_x = self._x25519.exchange(X25519PublicKey.from_public_bytes(ct_x))
        return hashlib.sha3_256(ss_m + ss_x + ct_x + self._x25519_public + _XWING_LABEL).digest()

    def open_box(self, context: str, box: bytes) -> "Opened":
        """Opens a box made for this identity (§3.4); raises if it does not open."""
        if len(box) < 1 + XWING_CIPHERTEXT + 29 or box[0] != 1:
            raise SecurityError("not a box")
        secret = self._decapsulate(box[1:1 + XWING_CIPHERTEXT])
        label = ("monster-box-v1:" + context).encode("ascii")
        inner = aead_open(hkdf(secret, "monster-box-v1:" + context), box[1 + XWING_CIPHERTEXT:], label)
        if inner[0] == 0:
            return Opened(inner[1:], None, None, self.fingerprint)
        if inner[0] != 1 or len(inner) < 1 + 32 + SIGNATURE:
            raise SecurityError("damaged box")
        return Opened(inner[1 + 32 + SIGNATURE:], inner[1:33], inner[33:33 + SIGNATURE], self.fingerprint)


class Opened:
    """What a box held; recipient_fp is the fingerprint of the identity that opened it."""

    def __init__(self, plaintext: bytes, sender_fp: bytes | None, signature: bytes | None, recipient_fp: bytes):
        self.plaintext, self.sender_fp, self.signature, self.recipient_fp = plaintext, sender_fp, signature, recipient_fp

    @property
    def signed(self) -> bool:
        return self.sender_fp is not None

    def verified_by(self, sender_bundle: bytes, context: str) -> bytes:
        """The plaintext, if the box is signed by this bundle; else SecurityError."""
        if not self.signed:
            raise SecurityError("box is not signed")
        if not hmac.compare_digest(self.sender_fp, fingerprint(sender_bundle)):
            raise SecurityError("box is from someone else")
        if not verify(sender_bundle, context, self.recipient_fp, self.plaintext, self.signature):
            raise SecurityError("bad signature")
        return self.plaintext


def seal_box(recipient_bundle: bytes, context: str, plaintext: bytes) -> bytes:
    """An unsigned box to the bundle's X-Wing key (§3.4; the consent name, §7)."""
    xwing, _, _ = _parts(recipient_bundle)
    pk_m, pk_x = xwing[:1184], xwing[1184:]
    ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ephemeral = X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
    secret = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()
    label = ("monster-box-v1:" + context).encode("ascii")
    return b"\x01" + ct_m + ct_x + aead_seal(hkdf(secret, "monster-box-v1:" + context), b"\x00" + plaintext, label)


def verify_rotation(old_bundle: bytes, next_bundle: bytes, statement: bytes) -> bool:
    """True if the old identity vouched for the next one (§5.4)."""
    return verify(old_bundle, "rotate", fingerprint(old_bundle), next_bundle, statement)


# ---------------------------------------------------------------------- attestations (§6)

_MAX_VF = 5
MAILDOMAIN = "maildomain"
# a maildomain attestation holds while its "at" is less than 366 days ago (renewed yearly)
MAILDOMAIN_VALID = timedelta(days=366)


def norm(x: str | None) -> str:
    """N(x): the form two spellings of the same value share."""
    if x is None:
        return ""
    s = unicodedata.normalize("NFKC", x).lower()
    s = s.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
    s = "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.category(c).startswith("M"))
    s = re.sub(r"str\.?(?![^\W\d_])", "strasse", s)
    return "".join(c for c in s if c.isalpha() or c.isnumeric())


def mail_key(a: str | None) -> str:
    return (a or "").strip().lower()


def name_key(g: str | None, f: str | None) -> str:
    return norm(((g or "").strip().split() or [""])[0]) + "|" + norm(f)


def address_key(s: str | None, pc: str | None, c: str | None) -> str:
    return norm(s) + "|" + norm(pc) + "|" + norm(c)


def match_key(t: str, value) -> str | None:
    if not isinstance(value, dict):
        return None

    def v(k):
        x = value.get(k)
        return x if isinstance(x, str) and x != "" else None
    if t == "mail":
        return mail_key(v("a")) if v("a") else None
    if t == "name":
        return name_key(v("g"), v("f")) if v("g") and v("f") else None
    if t == "birthday":
        return v("d") if v("d") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", v("d")) else None
    if t == "address":
        return address_key(v("s"), v("pc"), v("c")) if v("s") and v("c") else None
    if t == "company":
        return norm(v("c")) if v("c") else None
    return None


_MAIL = re.compile(r"^(?=[a-zA-Z0-9@._%+-]{6,254}$)[a-zA-Z0-9._%+-]{1,64}@(?:[a-zA-Z0-9-]{1,63}\.){1,8}[a-zA-Z]{2,63}$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,8}[a-z]{2,63}$")


def domain_key(a) -> str | None:
    """The match key of type maildomain: the domain of a mail address that is one (exactly one "@", nothing else
    around it; security review K4), or of "@domain", lower case; None for anything else."""
    if not isinstance(a, str):
        return None
    s = a.strip()
    if s.startswith("@"):
        d = s[1:].lower()
        return d if _DOMAIN.fullmatch(d) else None
    return s[s.index("@") + 1:].lower() if _MAIL.fullmatch(s) else None


def _fresh(at, now: datetime) -> bool:
    """True if the statement time at (ISO 8601) is less than 366 days before now."""
    if not isinstance(at, str):
        return False
    try:
        t = datetime.fromisoformat(at[:-1] + "+00:00" if at.endswith("Z") else at)
    except ValueError:
        return False
    if t.tzinfo is None:
        return False
    return now - t < MAILDOMAIN_VALID


def clean_vf(raw) -> list | None:
    """vf from untrusted JSON: at most 5, of the three strings only (None if nothing is left)."""
    if not isinstance(raw, list):
        return None
    out = []
    for v in raw:
        if len(out) >= _MAX_VF:
            break
        if not isinstance(v, dict) or not all(isinstance(v.get(k), str) for k in ("st", "sg", "s")):
            continue
        if len(v["st"]) > 1000 or len(v["sg"]) > 6000 or len(v["s"]) > 64:
            continue
        out.append({"st": v["st"], "sg": v["sg"], "s": v["s"]})
    return out or None


def vf_hash(t: str, salt: str, key: str) -> str:
    return b64(hashlib.sha256(("monster-vf-v1\n" + t + "\n" + salt + "\n" + key).encode("utf-8")).digest())


def attestation_level(t: str, value, key_bundle: bytes, user_id: str, now: datetime | None = None) -> int:
    """The highest level of the value's valid attestations of type t for the account user_id (0: none, always 0 for
    phones). Only statements of version 2 count, and only if they name that account (u): a value copied with its mark
    from someone else's card proves nothing (§6). A mail address also counts as level 1 through a maildomain
    attestation (its domain is the match key) issued less than 366 days before now (default: the current time)."""
    if t == "phone" or not isinstance(value, dict) or not isinstance(user_id, str):
        return 0
    vf = value.get("vf")
    if not isinstance(vf, list):
        return 0
    types = ("mail", MAILDOMAIN) if t == "mail" else (t,)
    now = now if now is not None else datetime.now(timezone.utc)
    best = 0
    for a in vf[:_MAX_VF]:
        if not isinstance(a, dict) or not all(isinstance(a.get(k), str) for k in ("st", "sg", "s")):
            continue
        try:
            st = from_json(a["st"].encode("utf-8"))
            if not isinstance(st, dict) or st.get("v") != 2 or isinstance(st.get("v"), bool) or st.get("t") not in types:
                continue
            if st.get("u") != user_id or not isinstance(st.get("h"), str):
                continue
            level = st.get("l", 0)
            if not isinstance(level, int) or isinstance(level, bool):
                continue
            st_t = st["t"]
            key = domain_key(value.get("a")) if st_t == MAILDOMAIN else match_key(st_t, value)
            if key is None or vf_hash(st_t, a["s"], key) != st["h"]:
                continue
            if st_t == MAILDOMAIN:
                if not _fresh(st.get("at"), now):
                    continue
                level = min(level, 1)
            if verify(key_bundle, "monster-attestation", bytes(32), a["st"].encode("utf-8"), unb64(a["sg"])):
                best = max(best, level)
        except (ValueError, TypeError):
            continue
    return best

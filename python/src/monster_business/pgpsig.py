"""The key's own signatures (user ID certifications, subkey bindings, direct-key signatures, revocations) checked
(security review K8), as the web's verifyKey and the Java library's PgpSignatures: only verified ones give the user
IDs, expiry, hash, subkeys and the revocation shown. Signatures that do not verify are ignored; those with an algorithm
or hash this client cannot check are ignored and make the key "unchecked". RSA and DSA on Python integers, ECDSA and
EdDSA with `cryptography`.

Beyond the signature itself (security review M17), a certification, direct-key signature or binding counts only if
- it has a creation time, not before its key's creation and not in the future (TIME_SLACK each way),
- it has not expired (signature expiration, subpacket 3),
- it has no critical subpacket this client does not know (ignored, and the key is "unchecked");
and a subkey whose binding says it may sign data (key flag 0x02) is listed only with a valid back-signature (primary
key binding 0x19, embedded in the binding, made by the subkey): without one a key could list someone else's signing
subkey as its own. Revocations (0x20, 0x28, 0x30) are read carefully the other way round: every one that verifies
counts, whatever its reason (subpacket 29, "no longer used" included), times or subpackets say."""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

OK = "ok"
BAD = "bad"
UNCHECKED = "unchecked"

MAX_CHECKS = 100
"""The most self-signatures checked per key (a stored key is at most MAX_ARMOR long anyway)."""

TIME_SLACK = 86_400
"""Seconds a signature's creation time may lie before its key's or after now (clocks that differ)."""
_FLAG_SIGN = 0x02
_REVOCATIONS = (0x20, 0x28, 0x30)


def _digest(hash_id, data: bytes) -> bytes | None:
    names = {1: "md5", 2: "sha1", 3: "ripemd160", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224", 12: "sha3_256", 14: "sha3_512"}
    name = names.get(hash_id)
    if name is None:
        return None
    try:
        return hashlib.new(name, data).digest()
    except ValueError:  # ripemd160 is not in every OpenSSL
        return None


_SUBTLE_HASH = {2: hashes.SHA1, 8: hashes.SHA256, 9: hashes.SHA384, 10: hashes.SHA512}
"""The hashes WebCrypto has: the web verifies RSA and ECDSA only with these, so does this (same results everywhere)."""
_SALT = {8: 16, 9: 24, 10: 32, 11: 16, 12: 16, 14: 32}
_EC = {"P-256": (32, ec.SECP256R1), "P-384": (48, ec.SECP384R1), "P-521": (66, ec.SECP521R1)}
_DIGEST_INFO = {
    2: bytes.fromhex("3021300906052b0e03021a05000414"),
    8: bytes.fromhex("3031300d060960864801650304020105000420"),
    9: bytes.fromhex("3041300d060960864801650304020205000430"),
    10: bytes.fromhex("3051300d060960864801650304020305000440"),
}


def _be32(n: int) -> bytes:
    return (n & 0xFFFFFFFF).to_bytes(4, "big")


def key_hashed(k) -> bytes:
    """A key packet as it enters a signature's hash: 0x99 + 2-octet length (v4) or 0x9B + 4-octet length (v6)."""
    n = len(k.body)
    return (bytes([0x9B]) + _be32(n) if k.version == 6 else bytes([0x99]) + (n & 0xFFFF).to_bytes(2, "big")) + k.body


def _signed_data(sig, over: bytes) -> bytes:
    if sig.version == 3:
        return over + bytes([sig.type]) + _be32(sig.created)
    hashed = sig.body[:sig.hashed_end]
    trailer = bytes([sig.version, 0xFF]) + _be32(len(hashed))
    return (sig.salt + over + hashed + trailer) if sig.version == 6 else (over + hashed + trailer)


def _mpis(b: bytes, o: int, n: int):
    from .keys import _mpi
    out = []
    for _ in range(n):
        m = _mpi(b, o)
        out.append(m.value)
        o = m.next
    return out, o


def _pad(b: bytes, n: int) -> bytes | None:
    return None if len(b) > n else bytes(n - len(b)) + b


def _rsa(n: bytes, e: bytes, s: bytes, hash_id: int, digest: bytes) -> bool:
    k = len(n)
    padded = _pad(s, k)
    if padded is None:
        return False
    bn, bs = int.from_bytes(n, "big"), int.from_bytes(padded, "big")
    if bn == 0 or bs >= bn:
        return False
    em = pow(bs, int.from_bytes(e, "big"), bn).to_bytes(k, "big")
    t = _DIGEST_INFO[hash_id] + digest
    if k < len(t) + 11:
        return False
    return em == b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t


def _dsa(pub, rs, digest: bytes):
    """DSA (FIPS 186) on public values; None: sizes beyond FIPS 186-4 (L <= 3072, N <= 256), not checked."""
    if len(pub[0]) > 384 or len(pub[1]) > 32:
        return None
    p, q, g, y = (int.from_bytes(x, "big") for x in pub)
    r, s = (int.from_bytes(x, "big") for x in rs)
    if not (0 < r < q and 0 < s < q and p > 1 and q > 1):
        return False
    z = int.from_bytes(digest, "big")
    if len(digest) * 8 > q.bit_length():
        z >>= len(digest) * 8 - q.bit_length()
    try:
        w = pow(s, -1, q)
    except ValueError:
        return False
    return (pow(g, z * w % q, p) * pow(y, r * w % q, p)) % p % q == r


def _ed(curve448: bool, pub: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        key = (ed448.Ed448PublicKey if curve448 else ed25519.Ed25519PublicKey).from_public_bytes(pub)
        key.verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_signature(sig, k, over: bytes) -> str:
    """Whether sig is a valid signature by the key k over the octets over: OK, BAD or UNCHECKED."""
    if sig.version not in (3, 4, 6):
        return UNCHECKED
    # v6 keys make v6 signatures, v4 keys v4 (or old v3) ones
    if (k.version == 6) != (sig.version == 6):
        return BAD
    if sig.pub_alg != k.alg_id:
        return BAD
    hash_id = sig.hash_id
    try:
        data = _signed_data(sig, over) if not (sig.version == 6 and sig.salt is None) else None
    except Exception:  # noqa: BLE001
        return BAD
    probe = _digest(hash_id, b"")
    if probe is None:
        return UNCHECKED
    if sig.version == 6 and (hash_id < 8 or _SALT.get(hash_id) != (len(sig.salt) if sig.salt is not None else None)):
        return BAD
    try:
        digest = _digest(hash_id, data)
        if len(sig.left16) != 2 or sig.left16 != digest[:2]:
            return BAD
        kb, sb, alg = k.body, sig.body, k.alg_id
        if alg in (1, 3):
            if hash_id not in _SUBTLE_HASH:
                return UNCHECKED
            (n, e), _ = _mpis(kb, k.material, 2)
            # up to 8192-bit moduli and 32-bit exponents: anything larger is not a real key and only costs time
            if len(n) > 1024 or len(e) > 4:
                return UNCHECKED
            (s,), _ = _mpis(sb, sig.sig_start, 1)
            return OK if _rsa(n, e, s, hash_id, digest) else BAD
        if alg == 17:
            pub, _ = _mpis(kb, k.material, 4)
            rs, _ = _mpis(sb, sig.sig_start, 2)
            ok = _dsa(pub, rs, digest)
            return UNCHECKED if ok is None else OK if ok else BAD
        if alg == 19:
            curve = _EC.get(k.part.curve)
            if curve is None or hash_id not in _SUBTLE_HASH:
                return UNCHECKED
            size, cls = curve
            o = k.material + 1 + kb[k.material]
            (point,), _ = _mpis(kb, o, 1)
            (r, s), _ = _mpis(sb, sig.sig_start, 2)
            if _pad(r, size) is None or _pad(s, size) is None or not point or point[0] != 4:
                return BAD
            try:
                key = ec.EllipticCurvePublicKey.from_encoded_point(cls(), point)
                h = _SUBTLE_HASH[hash_id]()
                key.verify(encode_dss_signature(int.from_bytes(r, "big"), int.from_bytes(s, "big")), digest, ec.ECDSA(Prehashed(h)))
                return OK
            except (InvalidSignature, ValueError):
                return BAD
        if alg == 22:
            if k.part.curve != "Ed25519":
                return UNCHECKED
            o = k.material + 1 + kb[k.material]
            (point,), _ = _mpis(kb, o, 1)
            (r, s), _ = _mpis(sb, sig.sig_start, 2)
            pr, ps = _pad(r, 32), _pad(s, 32)
            if len(point) != 33 or point[0] != 0x40 or pr is None or ps is None:
                return BAD
            return OK if _ed(False, point[1:], pr + ps, digest) else BAD
        if alg in (27, 28):
            pub_len, sig_len = (32, 64) if alg == 27 else (57, 114)
            pub = kb[k.material:k.material + pub_len]
            raw = sb[sig.sig_start:sig.sig_start + sig_len]
            if len(pub) != pub_len or len(raw) != sig_len:
                return BAD
            return OK if _ed(alg == 28, pub, raw, digest) else BAD
        return UNCHECKED
    except Exception:  # noqa: BLE001
        return BAD


@dataclass
class Verified:
    expires: int | None
    expiry_confirmed: bool
    user_ids: list
    mails: list
    hash: str | None
    subkeys: list
    revoked: bool
    unchecked: bool


_CERTS = (0x10, 0x11, 0x12, 0x13)


def _newest(sigs):
    """The newest signature; for equal times the later one."""
    best = None
    for s in sigs:
        if best is None or (s.created or 0) >= (best.created or 0):
            best = s
    return best


def verify(parts, now: int | None = None) -> Verified:
    """The facts of a parsed key from its verified self-signatures only (the web's verifyKey). now: seconds since
    1970, for signatures that expired or are dated in the future."""
    from .keys import PublicKeyError, signature_packet, uid_mail
    if now is None:
        now = int(time.time())
    primary = parts.primary
    key_id = primary.fp[-16:] if primary.version == 4 else primary.fp[:16]

    def other(s) -> bool:
        # a signature that names another key as its issuer is a third-party one: not a self-signature
        if s.issuer_fp is not None:
            return s.issuer_fp != primary.fp
        if s.issuer_id is not None:
            return s.issuer_id != key_id
        return False

    state = {"unchecked": False, "budget": MAX_CHECKS}
    pk_hashed = key_hashed(primary)

    def usable(s, key) -> bool:
        # what a verified signature must also meet to count (M17); revocations always count. key: the one that made it
        if s.type in _REVOCATIONS:
            return True
        if s.created is None:
            return False
        if s.created + TIME_SLACK < key.created or s.created > now + TIME_SLACK:
            return False
        if s.sig_expiry and s.created + s.sig_expiry <= now:
            return False
        if s.critical_unknown:
            state["unchecked"] = True
            return False
        return True

    def back_signed(binding, sub, over: bytes) -> bool:
        # a valid back-signature (0x19) by the subkey among the binding's embedded signatures
        for raw in binding.embedded:
            try:
                s = signature_packet(raw)
            except (PublicKeyError, IndexError, ValueError):
                s = None
            if s is None or s.type != 0x19:
                continue
            state["budget"] -= 1
            if state["budget"] < 0:
                state["unchecked"] = True
                return False
            r = verify_signature(s, sub, over)
            if r == OK:
                if usable(s, sub):
                    return True
            elif r == UNCHECKED:
                state["unchecked"] = True
        return False

    def valid(sigs, types, over: bytes):
        out = []
        for s in sigs:
            if s.type not in types:
                continue
            if other(s):
                # a revocation by a designated revoker cannot be checked without the revoker's key
                if s.type == 0x20:
                    state["unchecked"] = True
                continue
            state["budget"] -= 1
            if state["budget"] < 0:
                state["unchecked"] = True
                continue
            r = verify_signature(s, primary, over)
            if r == OK:
                if usable(s, primary):
                    out.append(s)
            elif r == UNCHECKED:
                state["unchecked"] = True
        return out

    key_level = valid(parts.key_sigs, (0x1F, 0x20), pk_hashed)
    revoked = any(s.type == 0x20 for s in key_level)
    direct = _newest([s for s in key_level if s.type == 0x1F])
    user_ids, certs = [], []
    for u in parts.uids:
        over = pk_hashed + bytes([0xB4]) + _be32(len(u.body)) + u.body
        ok = valid(u.sigs, _CERTS + (0x30,), over)
        cert = _newest([s for s in ok if s.type in _CERTS])
        revocation = _newest([s for s in ok if s.type == 0x30])
        if cert is None or (revocation is not None and (revocation.created or 0) >= (cert.created or 0)):
            continue
        user_ids.append(u.text)
        certs.append(cert)
    bound = []
    for sub in parts.subkeys:
        over = pk_hashed + key_hashed(sub.key)
        ok = valid(sub.sigs, (0x18, 0x28), over)
        if any(s.type == 0x28 for s in ok):
            continue
        # the newest binding that stands: one that lets the subkey sign needs the subkey's back-signature
        binding = _newest([s for s in ok if s.type == 0x18 and (not (s.flags or 0) & _FLAG_SIGN or back_signed(s, sub.key, over))])
        if binding is not None:
            bound.append((sub.key, binding))
    uid_sig = _newest(certs)
    # v6 keys keep their expiry on the direct-key signature only (RFC 9580 §5.2.3.7): without one nothing confirms it,
    # whatever a user ID certification says (security review 2026-12-15, W16); else the newest certification
    source = direct if primary.version == 6 else (uid_sig or direct)
    hash_sig = _newest(certs + ([direct] if direct else [])) or _newest([b for _, b in bound])
    expiry = source.expiry if source is not None else None
    return Verified(
        expires=primary.created + expiry if expiry else None,
        expiry_confirmed=source is not None,
        user_ids=user_ids,
        mails=list(dict.fromkeys(m for m in (uid_mail(u) for u in user_ids) if m is not None)),
        hash=hash_sig.hash if hash_sig else None,
        subkeys=[k for k, _ in bound],
        revoked=revoked,
        unchecked=state["unchecked"],
    )

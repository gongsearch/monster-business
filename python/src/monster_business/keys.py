"""Public OpenPGP keys and S/MIME certificates in a card: the list "pk" (PROTOCOL.md §8.2, API docs/pgp-keys-draft.md).

A port of the Kotlin PublicKeys (and the web's src/e2e/pgp.js and x509.js): the checks a profile entry must pass, the
facts a key or certificate shows, and the facts the security check (cryptopolicy) reads. A small OpenPGP packet reader
and a small X.509/ASN.1 DER reader. Signatures are not verified: the values shown are hints, the fingerprint is the
trust anchor.

    from monster_business import keys
    for e in contact.get("pk") or []:
        if e.get("t") == keys.SMIME:
            c = keys.cert(e.get("ky"))      # CertFacts or None
        else:
            k = keys.pgp(e.get("ky"))       # PgpFacts or None (None: fingerprint only)
"""
from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import re
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field

LIST = "pk"
"""The card's list of keys (not k: that is the account kind)."""
OPENPGP = "OpenPGP"
SMIME = "SMIME"
TYPES = (OPENPGP, SMIME)
MAX = 5
MAX_ARMOR = 32768
MAX_PEM = 16384
MAX_URL = 200
# user IDs and subkeys read at most (a key of thousands of tiny subkey packets stays cheap to show)
MAX_PARTS = 64

# why a key or certificate is refused (the web's text keys mydata.keys.*)
PRIVATE = "private"
P12 = "p12"
INVALID = "invalid"
MISMATCH = "mismatch"


class PublicKeyError(ValueError):
    """A key or certificate that is refused; reason: private, p12, invalid or mismatch."""

    def __init__(self, reason: str, detail: str | None = None):
        super().__init__(reason + ": " + detail if detail else reason)
        self.reason = reason


# JavaScript's white space (\s and String.trim): the web is the reference
_WS_CHARS = "\t\n\v\f\r " + "".join(map(chr, [0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF]))
_WS = re.escape(_WS_CHARS)
_FP = re.compile(r"[0-9A-F]{40}|[0-9A-F]{64}")
_FP_NOISE = re.compile("[" + _WS + ":]")
_WHITE = re.compile("[" + _WS + "]+")


def _trim(s: str) -> str:
    return s.strip(_WS_CHARS)


def _str(o, key: str) -> str | None:
    """A string field, None when missing or not a string (as JS typeof x === 'string')."""
    v = o.get(key) if isinstance(o, dict) else None
    return v if isinstance(v, str) else None


def _blank(v) -> bool:
    if v is None:
        return True
    if isinstance(v, bool):
        return False
    return _trim(v if isinstance(v, str) else str(v)) == ""


def normalize_fp(v: str | None) -> str:
    """A fingerprint as stored: spaces (and colons) removed, upper case."""
    return _FP_NOISE.sub("", v or "").upper()


def valid_fp(fp: str) -> bool:
    return _FP.fullmatch(fp) is not None


def group_fp(fp: str | None) -> str:
    """A fingerprint in groups of four, for showing."""
    f = normalize_fp(fp)
    return " ".join(f[i:i + 4] for i in range(0, len(f), 4))


def _hex(b: bytes) -> str:
    return b.hex().upper()


# ---------------------------------------------------------------------- base64, armor and PEM

_B64_TEXT = re.compile(r"[A-Za-z0-9+/]*={0,2}")


def from_b64(s: str) -> bytes:
    """Base64 as the web's fromB64 (atob): the padding may be missing. Raises PublicKeyError."""
    if _B64_TEXT.fullmatch(s) is None or len(s) % 4 == 1:
        raise PublicKeyError(INVALID, "base64")
    body = s.rstrip("=")
    try:
        return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise PublicKeyError(INVALID, "base64") from None


def to_b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def lines64(b64: str) -> str:
    """Base64 in lines of 64 characters."""
    return "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))


def crc24(data: bytes) -> int:
    """CRC-24 of the armor (RFC 4880 §6.1)."""
    crc = 0xB704CE
    for x in data:
        crc ^= x << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def _crc_text(b: bytes) -> str:
    return to_b64(crc24(b).to_bytes(3, "big"))


_PUBLIC = "PGP PUBLIC KEY BLOCK"


def armor(data: bytes, crc: bool) -> str:
    """The stored form: header, blank line, base64 in 64-character lines, the CRC line if wanted, footer; \\n line ends."""
    return ("-----BEGIN " + _PUBLIC + "-----\n\n" + lines64(to_b64(data)) + "\n"
            + ("=" + _crc_text(data) + "\n" if crc else "") + "-----END " + _PUBLIC + "-----\n")


_PRIVATE_BLOCK = re.compile("-----BEGIN PGP PRIVATE KEY BLOCK-----|-----BEGIN PGP SECRET KEY BLOCK-----")
_PEM_PRIVATE = re.compile("-----BEGIN (?:ENCRYPTED |RSA |EC |DSA |OPENSSH |ANY )?PRIVATE KEY-----|PuTTY-User-Key-File-")
_ARMOR_HEADER = re.compile(r"[A-Za-z][A-Za-z0-9-]*: ")
_CRC_LINE = re.compile(r"=[A-Za-z0-9+/]{4}")


def is_private_text(text: str | None) -> bool:
    """Whether text is a private key of any kind (OpenPGP or PEM)."""
    return text is not None and (_PRIVATE_BLOCK.search(text) is not None or _PEM_PRIVATE.search(text) is not None)


def dearmor(text: str) -> tuple[bytes, bool]:
    """The bytes of an ASCII-armored public key block, and whether it had a CRC line. Raises PublicKeyError."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if _PRIVATE_BLOCK.search(text):
        raise PublicKeyError(PRIVATE)
    start = text.find("-----BEGIN " + _PUBLIC + "-----")
    if start < 0:
        raise PublicKeyError(INVALID, "no armor")
    end = text.find("-----END " + _PUBLIC + "-----", start)
    if end < 0:
        raise PublicKeyError(INVALID, "no footer")
    rows = [_trim(r) for r in text[start:end].split("\n")[1:]]
    i = 0
    # armor headers (Version:, Comment:, ...) up to the blank line; dropped
    while i < len(rows) and _ARMOR_HEADER.match(rows[i]):
        i += 1
    body = []
    crc = None
    for row in rows[i:]:
        if not row:
            continue
        if _CRC_LINE.fullmatch(row):
            crc = row[1:]
        elif crc is not None:
            raise PublicKeyError(INVALID, "data after the CRC")
        else:
            body.append(row)
    data = from_b64("".join(body))
    if not data:
        raise PublicKeyError(INVALID, "empty")
    if crc is not None and crc != _crc_text(data):
        raise PublicKeyError(INVALID, "CRC")
    return data, crc is not None


# ---------------------------------------------------------------------- OpenPGP packets

@dataclass
class Packet:
    tag: int
    body: bytes
    start: int
    end: int


def packets(b: bytes) -> list[Packet]:
    """Packets (old and new format headers). Raises PublicKeyError on a broken stream."""
    out = []
    p = 0

    def need(n: int):
        if n < 0 or p + n > len(b):
            raise PublicKeyError(INVALID, "truncated")

    while p < len(b):
        start = p
        ctb = b[p]
        p += 1
        if not ctb & 0x80:
            raise PublicKeyError(INVALID, "not a packet")
        body = bytearray()
        if ctb & 0x40:
            tag = ctb & 0x3F
            while True:
                need(1)
                o = b[p]
                p += 1
                partial = False
                if o < 192:
                    n = o
                elif o < 224:
                    need(1)
                    n = ((o - 192) << 8) + b[p] + 192
                    p += 1
                elif o == 255:
                    need(4)
                    n = int.from_bytes(b[p:p + 4], "big")
                    p += 4
                else:
                    partial = True
                    n = 1 << (o & 0x1F)
                need(n)
                body += b[p:p + n]
                p += n
                if not partial:
                    break
        else:
            tag = (ctb >> 2) & 0x0F
            lt = ctb & 3
            if lt == 3:
                n = len(b) - p
            else:
                k = (1, 2, 4)[lt]
                need(k)
                n = int.from_bytes(b[p:p + k], "big")
                p += k
            need(n)
            body += b[p:p + n]
            p += n
        out.append(Packet(tag, bytes(body), start, p))
    return out


# a public key algorithm: the rule name (crypto-policy.json alg), a display name, post-quantum
_ALGS = {
    1: ("RSA", None, False), 2: ("RSA", None, False), 3: ("RSA", None, False), 16: ("ElGamal", None, False),
    17: ("DSA", None, False), 18: ("ECDH", None, False), 19: ("ECDSA", None, False), 20: ("ElGamal", None, False),
    22: ("EdDSA", None, False), 25: ("X25519", None, False), 26: ("X448", None, False), 27: ("Ed25519", None, False),
    28: ("Ed448", None, False),
    # LibrePGP (GnuPG 2.5) Kyber composite
    8: ("ML-KEM", "Kyber (ML-KEM) + ECC", True),
    # draft-ietf-openpgp-pqc
    30: ("ML-DSA", "ML-DSA-65 + Ed25519", True), 31: ("ML-DSA", "ML-DSA-87 + Ed448", True),
    32: ("SLH-DSA", "SLH-DSA-SHAKE-128s", True), 33: ("SLH-DSA", "SLH-DSA-SHAKE-128f", True),
    34: ("SLH-DSA", "SLH-DSA-SHAKE-256s", True),
    35: ("ML-KEM", "ML-KEM-768 + X25519", True), 36: ("ML-KEM", "ML-KEM-1024 + X448", True),
}

# OpenPGP curve OIDs (DER content, hex) -> names
_PGP_CURVES = {
    "2A8648CE3D030107": "P-256", "2B81040022": "P-384", "2B81040023": "P-521", "2B8104000A": "secp256k1",
    "2B2403030208010107": "brainpoolP256r1", "2B240303020801010B": "brainpoolP384r1",
    "2B240303020801010D": "brainpoolP512r1",
    "2B06010401DA470F01": "Ed25519", "2B060104019755010501": "Curve25519", "2B656E": "X25519", "2B656F": "X448",
    "2B6570": "Ed25519", "2B6571": "Ed448",
}

HASHES = {1: "MD5", 2: "SHA1", 3: "RIPEMD160", 8: "SHA256", 9: "SHA384", 10: "SHA512", 11: "SHA224", 12: "SHA3-256",
          14: "SHA3-512"}
"""Signature hash algorithms (RFC 9580 §9.5)."""


def _u32(b: bytes, o: int) -> int:
    if o < 0 or o + 4 > len(b):
        raise PublicKeyError(INVALID, "truncated")
    return int.from_bytes(b[o:o + 4], "big")


@dataclass
class Mpi:
    """An MPI: its bit count, the offset after it, its value without leading zero octets."""
    bits: int
    next: int
    value: bytes


def _mpi(b: bytes, o: int) -> Mpi:
    """An MPI at o. bits counts from the first non-zero octet, not the declared count: a modulus padded with zero
    octets is as weak as its real length (security review K9)."""
    if o < 0 or o + 2 > len(b):
        raise PublicKeyError(INVALID, "MPI")
    declared = (b[o] << 8) | b[o + 1]
    nxt = o + 2 + ((declared + 7) >> 3)
    if nxt > len(b):
        raise PublicKeyError(INVALID, "MPI")
    i = o + 2
    while i < nxt and b[i] == 0:
        i += 1
    bits = (nxt - i) * 8 - (8 - b[i].bit_length()) if i < nxt else 0
    return Mpi(bits, nxt, bytes(b[i:nxt]))


@dataclass
class KeyPart:
    """One public key or subkey: algorithm (as the rules name it), display name, bits (RSA, DSA, ElGamal), curve, post-quantum."""
    alg: str
    name: str
    bits: int | None
    curve: str | None
    pq: bool


@dataclass
class KeyPacket:
    """A key packet; body as it enters signatures, material: offset of the algorithm's fields."""
    version: int
    created: int
    alg_id: int
    part: KeyPart
    fp: str
    body: bytes = field(default=b"", repr=False)
    material: int = 6


def _alg_name(alg: str, bits: int | None, curve: str | None) -> str:
    if bits is not None:
        return f"{alg} {bits}"
    if curve is not None and curve != alg:
        return f"{alg} ({curve})"
    return alg


def key_packet(body: bytes) -> KeyPacket:
    """A key packet (tag 6 or 14)."""
    version = body[0] if body else 0
    if version not in (4, 5, 6):
        raise PublicKeyError(INVALID, f"key version {version}")
    if len(body) < 6:
        raise PublicKeyError(INVALID, "key packet")
    created = _u32(body, 1)
    alg_id = body[5]
    o = 6 if version == 4 else 10
    alg, display, pq = _ALGS.get(alg_id, (f"Unknown {alg_id}", None, False))
    bits = None
    curve = None
    if alg_id in (1, 2, 3, 16, 17, 20):
        bits = _mpi(body, o).bits
    elif alg_id in (18, 19, 22):
        n = body[o] if o < len(body) else 0
        if n == 0 or n == 0xFF or o + 1 + n > len(body):
            raise PublicKeyError(INVALID, "curve")
        oid = _hex(body[o + 1:o + 1 + n])
        curve = _PGP_CURVES.get(oid, "OID " + oid)
    n = len(body)
    if version == 4:
        fp = hashlib.sha1(bytes([0x99]) + (n & 0xFFFF).to_bytes(2, "big") + body).digest()
    else:
        fp = hashlib.sha256(bytes([0x9B if version == 6 else 0x9A]) + n.to_bytes(4, "big") + body).digest()
    return KeyPacket(version, created, alg_id, KeyPart(alg, display or _alg_name(alg, bits, curve), bits, curve, pq), _hex(fp),
                     bytes(body), o)


@dataclass
class Sig:
    """A signature packet: type, hash, creation time, key expiry (seconds after the key's creation), issuer; for
    checking it: the public key algorithm, the body, the end of the hashed part, the left 16 bits of the hash, the salt
    (v6) and where the algorithm's fields start."""
    version: int
    body: bytes = field(default=b"", repr=False)
    type: int | None = None
    pub_alg: int | None = None
    hash_id: int | None = None
    created: int | None = None
    expiry: int | None = None
    issuer_fp: str | None = None
    issuer_id: str | None = None
    hashed_end: int = 0
    left16: bytes = b""
    salt: bytes | None = None
    sig_start: int = 0
    sig_expiry: int | None = None
    """Signature expiration (subpacket 3, hashed): seconds after its creation; None or 0: none."""
    flags: int | None = None
    """Key flags (subpacket 27, hashed): the first octet; 0x02 = may sign data."""
    critical_unknown: bool = False
    """A subpacket marked critical that this client does not know (the signature is then not relied on)."""
    embedded: list = field(default_factory=list, repr=False)
    """Embedded signatures (subpacket 32, either area): a signing subkey's back-signature is one."""

    @property
    def hash(self) -> str | None:
        return None if self.hash_id is None else HASHES.get(self.hash_id, f"Unknown {self.hash_id}")


_KNOWN_SUBPACKETS = frozenset((2, 3, 4, 5, 6, 7, 9, 11, 12, 16, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 39))
"""Signature subpackets this client knows; a critical one outside this set makes a signature unusable. Notations (20)
are not read, so a critical one counts as unknown."""
_MAX_EMBEDDED = 4


def signature_packet(body: bytes) -> Sig | None:
    if not body:
        return None
    version = body[0]
    sig = Sig(version, bytes(body))

    def at(i: int) -> int:
        if i < len(body):
            return body[i]
        raise PublicKeyError(INVALID, "signature")

    if version in (2, 3):
        if len(body) < 19 or at(1) != 5:
            raise PublicKeyError(INVALID, "signature")
        sig.type = at(2)
        sig.created = _u32(body, 3)
        sig.issuer_id = _hex(body[7:15])
        sig.pub_alg = at(15)
        sig.hash_id = at(16)
        sig.left16 = bytes(body[17:19])
        sig.sig_start = 19
    elif version in (4, 5, 6):
        if len(body) < 6:
            raise PublicKeyError(INVALID, "signature")
        sig.type = at(1)
        sig.pub_alg = at(2)
        sig.hash_id = at(3)
        wide = version == 6
        o = 4
        for hashed in (True, False):
            n_len = _u32(body, o) if wide else (at(o) << 8) | at(o + 1)
            o += 4 if wide else 2
            end = o + n_len
            if end > len(body):
                raise PublicKeyError(INVALID, "signature")
            while o < end:
                n = at(o)
                o += 1
                if 192 <= n <= 254:
                    n = ((n - 192) << 8) + at(o) + 192
                    o += 1
                elif n == 255:
                    n = _u32(body, o)
                    o += 4
                if n < 1 or o + n > end:
                    raise PublicKeyError(INVALID, "subpacket")
                t = at(o) & 0x7F
                if at(o) & 0x80 and t not in _KNOWN_SUBPACKETS:
                    sig.critical_unknown = True
                d = body[o + 1:o + n]
                if hashed and t == 2 and len(d) == 4:
                    sig.created = _u32(d, 0)
                if hashed and t == 9 and len(d) == 4:
                    sig.expiry = _u32(d, 0)
                if hashed and t == 3 and len(d) == 4:
                    sig.sig_expiry = _u32(d, 0)
                if hashed and t == 27 and len(d) >= 1:
                    sig.flags = d[0]
                if t == 32 and len(sig.embedded) < _MAX_EMBEDDED:
                    sig.embedded.append(bytes(d))
                if t == 16 and len(d) == 8:
                    sig.issuer_id = _hex(d)
                if t == 33 and len(d) > 1:
                    sig.issuer_fp = _hex(d[1:])
                o += n
            if hashed:
                sig.hashed_end = o
        if o + 2 > len(body):
            raise PublicKeyError(INVALID, "signature")
        sig.left16 = bytes(body[o:o + 2])
        o += 2
        if wide:
            n = at(o)
            o += 1
            if o + n > len(body):
                raise PublicKeyError(INVALID, "signature salt")
            sig.salt = bytes(body[o:o + n])
            o += n
        sig.sig_start = o
    else:
        return None
    return sig


@dataclass
class Uid:
    text: str
    body: bytes = field(repr=False)
    sigs: list = field(default_factory=list, repr=False)


@dataclass
class Sub:
    key: KeyPacket
    sigs: list = field(default_factory=list, repr=False)


@dataclass
class Structure:
    """The structure of one transferable public key: the primary key, its direct signatures, user IDs and subkeys."""
    primary: KeyPacket
    key_sigs: list
    uids: list
    subkeys: list


class PgpFacts:
    """What an OpenPGP public key shows and what the rules read; times in seconds since 1970. User IDs, expiry, hash,
    subkeys and the revocation come from verified self-signatures only (pgpsig, security review K8), checked once,
    when first asked for. bytes: the key's packets of the kinds a public key holds."""

    def __init__(self, structure: Structure, data: bytes):
        self.structure = structure
        self.bytes = data
        self._verified = None

    @property
    def _v(self):
        if self._verified is None:
            from .pgpsig import verify
            self._verified = verify(self.structure)
        return self._verified

    version = property(lambda self: self.structure.primary.version)
    fp = property(lambda self: self.structure.primary.fp)
    created = property(lambda self: self.structure.primary.created)
    primary = property(lambda self: self.structure.primary.part)
    expires = property(lambda self: self._v.expires)
    expiry_confirmed = property(lambda self: self._v.expiry_confirmed)
    user_ids = property(lambda self: self._v.user_ids)
    mails = property(lambda self: self._v.mails)
    hash = property(lambda self: self._v.hash)
    subkeys = property(lambda self: self._v.subkeys)
    revoked = property(lambda self: self._v.revoked)
    unchecked = property(lambda self: self._v.unchecked)

    @property
    def algorithm(self) -> str:
        """The primary key's algorithm and the subkeys' ones that differ, for showing."""
        return " / ".join(dict.fromkeys([self.primary.name] + [s.part.name for s in self.subkeys]))

    @property
    def parts(self) -> list[KeyPart]:
        return [self.primary] + [s.part for s in self.subkeys]


_UID_MAIL = re.compile("<([^<>" + _WS + "]+@[^<>" + _WS + "]+)>")
_BARE_MAIL = re.compile("^[" + _WS + "]*([^<>" + _WS + "]+@[^<>" + _WS + "]+)[" + _WS + "]*$")


def uid_mail(uid: str) -> str | None:
    """The mail address in a user ID ("Name <a@b>" or a bare address), lower case; None if none."""
    m = _UID_MAIL.search(uid) or _BARE_MAIL.fullmatch(uid)
    return m.group(1).lower() if m else None


def _utf8(b: bytes) -> str:
    return b.decode("utf-8", "replace")


_UNSAFE_TEXT = re.compile("[\u0000-\u001f\u007f-\u009f؜‎‏ -‮⁦-⁩]")


def safe_text(s: str) -> str:
    """Control characters (C0, C1, line and paragraph separators) and bidi controls shown as U+FFFD (review K24)."""
    return _UNSAFE_TEXT.sub("�", s)


_KEEP = (2, 6, 13, 14, 17)
"""Packets a transferable public key may hold: key, user ID, user attribute, subkey, signature. Others are dropped."""


def parse_key(data: bytes) -> PgpFacts:
    """One transferable public key (the packets of the first key, up to the next primary key).
    Raises PublicKeyError: private (secret key packets anywhere), invalid."""
    every = packets(data)
    if any(p.tag in (5, 7) for p in every):
        raise PublicKeyError(PRIVATE)
    if not every or every[0].tag != 6:
        raise PublicKeyError(INVALID, "not a public key")
    primary = key_packet(every[0].body)
    if primary.version not in (4, 6):
        raise PublicKeyError(INVALID, f"key version {primary.version}")
    last = next((i for i in range(1, len(every)) if every[i].tag == 6), len(every))
    own = [p for p in every[:last] if p.tag in _KEEP]
    key_sigs, uids, subkeys = [], [], []
    context = key_sigs
    for p in own[1:]:
        if p.tag == 13:
            # at most MAX_PARTS user IDs and subkeys are read (A1): signatures of the others are not needed
            if len(uids) < MAX_PARTS:
                uids.append(Uid(safe_text(_utf8(p.body)), bytes(p.body)))
                context = uids[-1].sigs
            else:
                context = None
        elif p.tag == 17:
            context = None  # user attributes (photos): not shown, their signatures not needed
        elif p.tag == 14:
            if len(subkeys) < MAX_PARTS:
                subkeys.append(Sub(key_packet(p.body)))
                context = subkeys[-1].sigs
            else:
                context = None
        elif p.tag == 2:
            s = signature_packet(p.body)
            if s is not None and context is not None:
                context.append(s)
    kept = b"".join(data[p.start:p.end] for p in own)
    return PgpFacts(Structure(primary, key_sigs, uids, subkeys), kept)


@dataclass
class ReadKey:
    """A pasted or uploaded OpenPGP key: the fingerprint, the normalised armor, the facts."""
    fp: str
    ky: str
    key: PgpFacts


MAX_INPUT = 262144
"""The most a paste or an upload may hold before it is parsed (text characters or bytes; review K11)."""


def read_openpgp(value: str | bytes, given_fp: str = "") -> ReadKey:
    """A pasted or uploaded OpenPGP key (text armor, or bytes: binary or armor). given_fp (optional) must match.
    Raises PublicKeyError."""
    try:
        return _read_openpgp(value, given_fp)
    except PublicKeyError:
        raise
    except Exception as e:  # noqa: BLE001 - a broken structure the checks did not foresee is an invalid key
        raise PublicKeyError(INVALID, str(e)) from e


def _read_openpgp(value, given_fp: str) -> ReadKey:
    if value is None or len(value) > MAX_INPUT:
        raise PublicKeyError(INVALID, "too long")
    if isinstance(value, (bytes, bytearray)) and value and value[0] & 0x80:
        data, crc = bytes(value), True
    elif isinstance(value, (bytes, bytearray)) and value and value[0] == 0x30:
        # DER under OpenPGP: a private key or a .p12 gets its own message (review K24), anything else is no OpenPGP key
        raise PublicKeyError(der_kind(bytes(value)) or INVALID, "DER")
    else:
        text = _utf8(bytes(value)) if isinstance(value, (bytes, bytearray)) else str(value)
        if is_private_text(text):
            raise PublicKeyError(PRIVATE)
        data, crc = dearmor(text)
    key = parse_key(data)
    fp = normalize_fp(given_fp)
    if fp and fp != key.fp:
        raise PublicKeyError(MISMATCH)
    ky = armor(key.bytes, crc)
    if len(ky) > MAX_ARMOR:
        raise PublicKeyError(INVALID, "too long")
    return ReadKey(key.fp, ky, key)


def key_bytes(ky: str | None) -> bytes | None:
    """The binary key of a stored armor: the first key only, in its normal form; None if it does not parse."""
    if ky is None or len(ky) > MAX_ARMOR:
        return None
    try:
        return read_openpgp(ky).key.bytes
    except Exception:  # noqa: BLE001
        return None


def der_kind(b: bytes | None) -> str | None:
    """PRIVATE for DER shaped like a PKCS#8 or PKCS#1/SEC1 private key, P12 for a PKCS#12 file (also BER with
    indefinite lengths), else None. A shape check only (the web's derKind)."""
    if not b or len(b) < 8 or b[0] != 0x30:
        return None

    def at(i: int) -> int:
        return b[i] if i < len(b) else -1
    l1 = at(1)
    o = 2 if l1 == 0x80 else (2 + (l1 & 0x7F) if l1 & 0x80 else 2)
    if at(o) != 0x02 or at(o + 1) != 1:
        return None
    version, nxt = at(o + 2), at(o + 3)
    if version == 3 and nxt == 0x30:
        return P12
    if version in (0, 1) and nxt in (0x30, 0x02, 0x04):
        return PRIVATE
    return None


# ---------------------------------------------------------------------- ASN.1 DER and X.509

@dataclass
class _Tlv:
    tag: int
    start: int
    end: int
    header: int


def _tlv(b: bytes, at: int, limit: int | None = None) -> _Tlv:
    limit = len(b) if limit is None else limit
    o = at
    if o + 2 > limit:
        raise PublicKeyError(INVALID, "ASN.1")
    tag = b[o]
    o += 1
    if tag & 0x1F == 0x1F:
        raise PublicKeyError(INVALID, "ASN.1 tag")
    n = b[o]
    o += 1
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or o + k > limit:
            raise PublicKeyError(INVALID, "ASN.1 length")
        n = int.from_bytes(b[o:o + k], "big")
        o += k
    if o + n > limit:
        raise PublicKeyError(INVALID, "ASN.1 length")
    return _Tlv(tag, o, o + n, at)


def _children(b: bytes, el: _Tlv) -> list[_Tlv]:
    out = []
    o = el.start
    while o < el.end:
        c = _tlv(b, o, el.end)
        out.append(c)
        o = c.end
    return out


def _get(xs: list, i: int):
    return xs[i] if 0 <= i < len(xs) else None


def _expect(el: _Tlv | None, tag: int) -> _Tlv:
    if el is None or el.tag != tag:
        raise PublicKeyError(INVALID, "ASN.1 structure")
    return el


def _oid(b: bytes, el: _Tlv | None) -> str:
    """An OBJECT IDENTIFIER's dotted form."""
    e = _expect(el, 0x06)
    parts = []
    v = 0
    for x in b[e.start:e.end]:
        v = v * 128 + (x & 0x7F)
        if not x & 0x80:
            if not parts:
                parts += [v // 40, v % 40] if v < 80 else [2, v - 80]
            else:
                parts.append(v)
            v = 0
    return ".".join(str(p) for p in parts)


def _latin1(b: bytes, start: int, end: int) -> str:
    return b[start:end].decode("latin-1")


def _asn1_str(b: bytes, el: _Tlv) -> str:
    if el.tag == 0x0C:  # UTF8String, decoded as TextDecoder does
        return _utf8(b[el.start:el.end])
    if el.tag == 0x1E:  # BMPString: UTF-16 code units, as the web reads them
        units = [(b[i] << 8) | b[i + 1] for i in range(el.start, el.end - 1, 2)]
        return b"".join(u.to_bytes(2, "big") for u in units).decode("utf-16-be", "surrogatepass")
    if el.tag == 0x1C:  # UniversalString
        out = []
        for i in range(el.start, el.end - 3, 4):
            cp = int.from_bytes(b[i:i + 4], "big")
            if cp > 0x10FFFF:
                raise PublicKeyError(INVALID, "UniversalString")
            out.append(chr(cp))
        return "".join(out)
    return _latin1(b, el.start, el.end)  # PrintableString, IA5String, T61String, ...


_UTC_TIME = re.compile(r"(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z", re.ASCII)
_GENERALIZED_TIME = re.compile(r"(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.\d+)?Z", re.ASCII)


def _days_from_civil(y: int, m: int, d: int) -> int:
    y -= m <= 2
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (m + (-3 if m > 2 else 9)) + 2) // 5 + d - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _utc(y: int, mo: int, d: int, h: int, mi: int, s: int) -> int:
    """Seconds since 1970 as JavaScript's Date.UTC gives them (fields out of range roll over)."""
    y2, m0 = divmod(y * 12 + mo - 1, 12)
    return (_days_from_civil(y2, m0 + 1, 1) + d - 1) * 86400 + h * 3600 + mi * 60 + s


def _time(b: bytes, el: _Tlv) -> int:
    s = _latin1(b, el.start, el.end)
    if el.tag == 0x17:
        m = _UTC_TIME.fullmatch(s)
        if m:
            y = int(m.group(1))
            return _utc(2000 + y if y < 50 else 1900 + y, int(m.group(2)), int(m.group(3)), int(m.group(4)),
                        int(m.group(5)), int(m.group(6) or 0))
    if el.tag == 0x18:
        m = _GENERALIZED_TIME.fullmatch(s)
        if m:
            return _utc(*(int(m.group(i)) for i in range(1, 7)))
    raise PublicKeyError(INVALID, "time")


_NAME_ATTRS = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "1.2.840.113549.1.9.1": "E"}


def _name(b: bytes, el: _Tlv | None) -> tuple[dict, list]:
    """A Name: CN, O, OU, C (the first value of each) and all mail addresses (E)."""
    seq = _expect(el, 0x30)
    first: dict = {}
    mails: list = []
    for s in _children(b, seq):
        for atv in _children(b, _expect(s, 0x31)):
            c = _children(b, _expect(atv, 0x30))
            key = _NAME_ATTRS.get(_oid(b, _get(c, 0)))
            v = _get(c, 1)
            if key is None or v is None:
                continue
            if key == "E":
                mails.append(safe_text(_asn1_str(b, v)).lower())
            elif key not in first:
                first[key] = safe_text(_asn1_str(b, v))
    return first, mails


_KEY_ALGS = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA", "1.2.840.10045.2.1": "ECDSA", "1.2.840.10040.4.1": "DSA",
    "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA", "2.16.840.1.101.3.4.3.18": "ML-DSA", "2.16.840.1.101.3.4.3.19": "ML-DSA",
    "2.16.840.1.101.3.4.4.1": "ML-KEM", "2.16.840.1.101.3.4.4.2": "ML-KEM", "2.16.840.1.101.3.4.4.3": "ML-KEM",
}
_PQ_NAMES = {
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512", "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
_X509_CURVES = {
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1",
    "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1",
    "1.3.36.3.3.2.8.1.1.13": "brainpoolP512r1",
}
# signature algorithms -> the hash (None: the algorithm hashes itself, e.g. Ed25519, ML-DSA)
_SIG_HASH = {
    "1.2.840.113549.1.1.2": "MD2", "1.2.840.113549.1.1.3": "MD4", "1.2.840.113549.1.1.4": "MD5",
    "1.2.840.113549.1.1.5": "SHA1", "1.2.840.113549.1.1.11": "SHA256", "1.2.840.113549.1.1.12": "SHA384",
    "1.2.840.113549.1.1.13": "SHA512", "1.2.840.113549.1.1.14": "SHA224",
    "1.2.840.10045.4.1": "SHA1", "1.2.840.10045.4.3.1": "SHA224", "1.2.840.10045.4.3.2": "SHA256",
    "1.2.840.10045.4.3.3": "SHA384", "1.2.840.10045.4.3.4": "SHA512", "1.2.840.10040.4.3": "SHA1",
    "2.16.840.1.101.3.4.3.2": "SHA256",
    "1.3.101.112": None, "1.3.101.113": None, "2.16.840.1.101.3.4.3.17": None, "2.16.840.1.101.3.4.3.18": None,
    "2.16.840.1.101.3.4.3.19": None,
}
_HASH_OIDS = {"1.2.840.113549.2.5": "MD5", "1.3.14.3.2.26": "SHA1", "2.16.840.1.101.3.4.2.1": "SHA256",
              "2.16.840.1.101.3.4.2.2": "SHA384", "2.16.840.1.101.3.4.2.3": "SHA512", "2.16.840.1.101.3.4.2.4": "SHA224"}
_RSA_PSS = "1.2.840.113549.1.1.10"
_EMAIL_PROTECTION = "1.3.6.1.5.5.7.3.4"
_ANY_EKU = "2.5.29.37.0"


def _int_bits(b: bytes, el: _Tlv) -> int:
    """The bit length of an INTEGER's content (without its sign byte)."""
    i = el.start
    while i < el.end and b[i] == 0:
        i += 1
    if i >= el.end:
        return 0
    return (el.end - i - 1) * 8 + b[i].bit_length()


def _signature_hash(b: bytes, alg_el: _Tlv | None) -> str | None:
    c = _children(b, _expect(alg_el, 0x30))
    o = _oid(b, _get(c, 0))
    if o == _RSA_PSS:
        # RSASSA-PSS-params: [0] hashAlgorithm, default SHA-1
        params = _get(c, 1)
        if params is not None and params.tag == 0x30:
            first = _get(_children(b, params), 0)
            if first is not None and first.tag == 0xA0:
                return _HASH_OIDS.get(_oid(b, _children(b, _children(b, first)[0])[0]), "Unknown")
        return "SHA1"
    return _SIG_HASH[o] if o in _SIG_HASH else "Unknown " + o


def _public_key(b: bytes, spki: _Tlv | None) -> KeyPart:
    c = _children(b, _expect(spki, 0x30))
    bits_el = _get(c, 1)
    a = _children(b, _expect(_get(c, 0), 0x30))
    o = _oid(b, _get(a, 0))
    params = _get(a, 1)
    alg = _KEY_ALGS.get(o, "Unknown " + o)
    name = alg
    bits = None
    curve = None
    if alg == "RSA":
        bs = _expect(bits_el, 0x03)
        seq = _tlv(b, bs.start + 1, bs.end)
        bits = _int_bits(b, _children(b, _expect(seq, 0x30))[0])
        name = f"RSA {bits}"
    elif alg == "ECDSA" and params is not None and params.tag == 0x06:
        co = _oid(b, params)
        curve = _X509_CURVES.get(co, "OID " + co)
        name = f"ECDSA ({curve})"
    elif alg == "ECDSA" and params is not None and params.tag == 0x30:
        # explicit curve parameters (RFC 5480 forbids them for certificates): no named curve to judge
        curve = "explicit"
        name = "ECDSA (explicit parameters)"
    elif alg == "DSA" and params is not None and params.tag == 0x30:
        bits = _int_bits(b, _children(b, params)[0])
        name = f"DSA {bits}"
    elif o in _PQ_NAMES:
        name = _PQ_NAMES[o]
    return KeyPart(alg, name, bits, curve, alg in ("ML-DSA", "ML-KEM"))


@dataclass
class CertFacts:
    """What a certificate shows and what the rules read; times in seconds since 1970."""
    fp: str
    subject_cn: str | None
    subject_o: str | None
    issuer_cn: str | None
    issuer_o: str | None
    mails: list[str]
    not_before: int
    not_after: int
    for_mail: bool
    self_signed: bool
    key: KeyPart
    hash: str | None

    @property
    def validity_days(self) -> int:
        return (self.not_after - self.not_before) // 86400


def parse_certificate(der: bytes) -> CertFacts:
    """A certificate's facts from its DER. Raises PublicKeyError(invalid)."""
    try:
        cert = _expect(_tlv(der, 0), 0x30)
        if cert.end != len(der):
            raise PublicKeyError(INVALID, "trailing data")
        top = _children(der, cert)
        fields = _children(der, _expect(_get(top, 0), 0x30))
        i = 0
        if _get(fields, 0) is not None and fields[0].tag == 0xA0:  # version
            i += 1
        _expect(_get(fields, i), 0x02)  # serial
        # the signature algorithm inside the signed part must be the one outside (RFC 5280 §4.1.1.2, review K24)
        inner_alg = _expect(_get(fields, i + 1), 0x30)
        outer_alg = _expect(_get(top, 1), 0x30)
        if der[inner_alg.header:inner_alg.end] != der[outer_alg.header:outer_alg.end]:
            raise PublicKeyError(INVALID, "signature algorithm")
        i += 2
        issuer_el = _get(fields, i)
        validity = _children(der, _expect(_get(fields, i + 1), 0x30))
        subject_el = _get(fields, i + 2)
        spki = _get(fields, i + 3)
        ext = next((f for f in fields[i + 4:] if f.tag == 0xA3), None)
        subject, subject_mails = _name(der, subject_el)
        issuer, _ = _name(der, issuer_el)
        ext_mails = []
        eku = None
        if ext is not None:
            seq = _children(der, ext)[0]
            for x in _children(der, _expect(seq, 0x30)):
                parts = _children(der, _expect(x, 0x30))
                xid = _oid(der, _get(parts, 0))
                value = _expect(parts[-1], 0x04)
                inner = _tlv(der, value.start, value.end)
                if xid == "2.5.29.17":
                    for gn in _children(der, _expect(inner, 0x30)):
                        if gn.tag == 0x81:
                            ext_mails.append(safe_text(_latin1(der, gn.start, gn.end)).lower())
                elif xid == "2.5.29.37":
                    eku = [_oid(der, e) for e in _children(der, _expect(inner, 0x30))]
        not_before = _time(der, validity[0])
        not_after = _time(der, validity[1])
        key = _public_key(der, spki)
        mails = ext_mails or subject_mails
        return CertFacts(
            fp=_hex(hashlib.sha256(der).digest()), subject_cn=subject.get("CN"), subject_o=subject.get("O"),
            issuer_cn=issuer.get("CN"), issuer_o=issuer.get("O"), mails=list(dict.fromkeys(mails)),
            not_before=not_before, not_after=not_after,
            for_mail=eku is None or _EMAIL_PROTECTION in eku or _ANY_EKU in eku,
            self_signed=der[issuer_el.header:issuer_el.end] == der[subject_el.header:subject_el.end],
            key=key, hash=_signature_hash(der, _get(top, 1)))
    except PublicKeyError:
        raise
    except Exception:  # noqa: BLE001 - any broken structure
        raise PublicKeyError(INVALID, "certificate") from None


def is_pfx(b: bytes) -> bool:
    """A PKCS#12 file (PFX: SEQUENCE { INTEGER 3, ContentInfo ... })."""
    try:
        c = _children(b, _expect(_tlv(b, 0), 0x30))
        version = _get(c, 0)
        auth = _get(c, 1)
        return (version is not None and version.tag == 0x02 and version.end - version.start == 1
                and b[version.start] == 3 and auth is not None and auth.tag == 0x30)
    except Exception:  # noqa: BLE001
        return False


_SIGNED_DATA = "1.2.840.113549.1.7.2"


def _first_of_pkcs7(b: bytes) -> bytes | None:
    """The first certificate of a PKCS#7 SignedData (ContentInfo) bundle, or None if b is none."""
    try:
        ci = _children(b, _expect(_tlv(b, 0), 0x30))
        if _oid(b, _get(ci, 0)) != _SIGNED_DATA or _get(ci, 1) is None or ci[1].tag != 0xA0:
            return None
        sd = _children(b, _expect(_children(b, ci[1])[0], 0x30))
        certs = next((x for x in sd if x.tag == 0xA0), None)
        first = _get(_children(b, certs), 0) if certs is not None else None
        return b[first.header:first.end] if first is not None else None
    except Exception:  # noqa: BLE001
        return None


def _from_der(b: bytes) -> bytes:
    """DER bytes from binary input: a certificate, the first one of a PKCS#7 bundle or a DER chain; PKCS#12 refused."""
    if is_pfx(b):
        raise PublicKeyError(P12)
    kind = der_kind(b)
    if kind is not None:
        raise PublicKeyError(kind)
    p7 = _first_of_pkcs7(b)
    if p7 is not None:
        return p7
    return b[:_tlv(b, 0).end]


def _pem_block(text: str, label: str) -> bytes | None:
    """The first BEGIN … END block of a label (str.find, linear: a lazy regex is quadratic without an END)."""
    begin = "-----BEGIN " + label + "-----"
    start = text.find(begin)
    if start < 0:
        return None
    end = text.find("-----END " + label + "-----", start + len(begin))
    if end < 0:
        return None
    return from_b64(_WHITE.sub("", text[start + len(begin):end]))


def pem(der: bytes) -> str:
    """The stored form: header, base64 in 64-character lines, footer, \\n line ends."""
    return "-----BEGIN CERTIFICATE-----\n" + lines64(to_b64(der)) + "\n-----END CERTIFICATE-----\n"


_BARE_B64 = re.compile(r"[A-Za-z0-9+/]+={0,2}")


@dataclass
class ReadCert:
    fp: str
    ky: str
    cert: CertFacts
    der: bytes = field(repr=False)


def read_certificate(value: str | bytes, given_fp: str = "") -> ReadCert:
    """A pasted or uploaded certificate (PEM text, a chain, PKCS#7, DER bytes, or bare base64). given_fp (optional)
    must match. Raises PublicKeyError: private, p12, invalid, mismatch."""
    try:
        return _read_certificate(value, given_fp)
    except PublicKeyError:
        raise
    except Exception as e:  # noqa: BLE001 - a broken structure the checks did not foresee is an invalid certificate
        raise PublicKeyError(INVALID, str(e)) from e


def _read_certificate(value, given_fp: str) -> ReadCert:
    if value is None or len(value) > MAX_INPUT:
        raise PublicKeyError(INVALID, "too long")
    if isinstance(value, (bytes, bytearray)) and value and value[0] == 0x30:
        der = _from_der(bytes(value))
    else:
        text = _utf8(bytes(value)) if isinstance(value, (bytes, bytearray)) else str(value)
        if _PEM_PRIVATE.search(text) or _PRIVATE_BLOCK.search(text):
            raise PublicKeyError(PRIVATE)
        der = _pem_block(text, "CERTIFICATE")
        if der is None:
            der = _pem_block(text, "X509 CERTIFICATE")
        if der is None:
            p7 = _pem_block(text, "PKCS7")
            if p7 is not None:
                der = _first_of_pkcs7(p7)
            else:
                bare = _WHITE.sub("", text)
                if _BARE_B64.fullmatch(bare) is None:
                    raise PublicKeyError(INVALID, "no certificate")
                der = _from_der(from_b64(bare))
        if der is None:
            raise PublicKeyError(INVALID, "no certificate")
        if is_pfx(der):
            raise PublicKeyError(P12)
    c = parse_certificate(der)
    fp = normalize_fp(given_fp)
    if fp and fp != c.fp:
        raise PublicKeyError(MISMATCH)
    ky = pem(der)
    if len(ky) > MAX_PEM:
        raise PublicKeyError(INVALID, "too long")
    return ReadCert(c.fp, ky, c, der)


def cert_bytes(ky: str | None) -> bytes | None:
    """The DER of a stored PEM (the first certificate, checked), or None."""
    if ky is None or len(ky) > MAX_PEM:
        return None
    try:
        return read_certificate(ky).der
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------------- the card's list

_PARSED: "OrderedDict[str, PgpFacts]" = OrderedDict()
"""Facts by stored armor: the key's signatures are checked once (at most 200 kept)."""


def pgp(ky: str | None) -> PgpFacts | None:
    """Facts of a stored OpenPGP key (the first key in its armor), or None (fingerprint only, or not readable)."""
    if _blank(ky) or len(ky) > MAX_ARMOR:
        return None
    if ky in _PARSED:
        _PARSED.move_to_end(ky)
        return _PARSED[ky]
    try:
        k = read_openpgp(ky).key
    except Exception:  # noqa: BLE001
        return None
    _PARSED[ky] = k
    while len(_PARSED) > 200:
        _PARSED.popitem(last=False)
    return k


def cert(ky: str | None) -> CertFacts | None:
    """Facts of a stored certificate (the first one), or None."""
    if ky is None or len(ky) > MAX_PEM:
        return None
    try:
        return read_certificate(ky).cert
    except Exception:  # noqa: BLE001
        return None


def binary(e: dict) -> bytes | None:
    """The bytes of a stored entry's key (binary OpenPGP or certificate DER) for export, or None when the entry is
    not valid (K10)."""
    x = exportable_key(e)
    if x is None:
        return None
    return cert_bytes(x.ky) if x.t == SMIME else key_bytes(x.ky)


_MAX_KEY_INPUT = 262144
_HTTPS = re.compile("https://", re.IGNORECASE | re.ASCII)
# the clients' link check (Kotlin Contact.URL, the web's WEB_URL)
_URL = re.compile(
    r"(?:https?://)?(?:[a-z0-9._%+~-]+(?::[a-z0-9._%+~-]*)?@)?(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})(?::\d{1,5})?(?:[/?#][-a-z0-9@:%_+.~#?&/=]*)?", re.IGNORECASE | re.ASCII)


def check_key(k: dict) -> None:
    """A key entry checked and normalised in place (the web's checkKey): fp upper case without spaces, ky in its stored
    form, fp taken from ky when blank. Raises PublicKeyError (reason: private, p12, invalid, mismatch)."""
    if k.get("t") not in TYPES or len(_str(k, "l") or "") > 64:
        raise PublicKeyError(INVALID, "type")
    if "PRIVATE KEY" in (_str(k, "fp") or ""):
        raise PublicKeyError(PRIVATE)
    u = _str(k, "u")
    if u is not None and (len(u) > MAX_URL or not _HTTPS.match(u) or not _URL.fullmatch(u)):
        raise PublicKeyError(INVALID, "link")
    fp = normalize_fp(_str(k, "fp"))
    ky = _str(k, "ky")
    if not _blank(ky):
        if len(ky) > _MAX_KEY_INPUT:
            raise PublicKeyError(INVALID, "too long")
        r = read_certificate(ky, fp) if k.get("t") == SMIME else read_openpgp(ky, fp)
        k["fp"] = r.fp
        k["ky"] = r.ky
        return
    if k.get("t") == SMIME:
        raise PublicKeyError(INVALID, "certificate missing")
    if not valid_fp(fp):
        raise PublicKeyError(INVALID, "fingerprint")
    k["fp"] = fp
    k.pop("ky", None)


def valid_keys(p: dict) -> bool:
    """The checks of the list in a profile: blank entries dropped, at most 5, each one checked. False: refuse."""
    raw = p.get(LIST)
    kept = [e for e in (raw if isinstance(raw, list) else []) if isinstance(e, dict)
            and not (_blank(e.get("fp")) and _blank(e.get("ky")))]
    p[LIST] = kept
    if len(kept) > MAX:
        return False
    try:
        for k in kept:
            check_key(k)
    except PublicKeyError:
        return False
    return True


def problem(e: dict) -> str | None:
    """Why an entry is refused (private, p12, invalid, mismatch), or None when it is fine."""
    try:
        check_key(copy.deepcopy(e))
        return None
    except PublicKeyError as x:
        return x.reason


# ---------------------------------------------------------------------- shown

@dataclass
class KeyWarning:
    """revoked, expired, notYetValid, notForMail, selfSigned or noMail (with its date when there is one)."""
    key: str
    at: int | None = None


def warnings(e: dict, mails=None, now: int | None = None) -> list[KeyWarning]:
    """The warnings of an entry. mails: the card's mail addresses (None: not compared); now: seconds since 1970."""
    import time
    now = int(time.time()) if now is None else now
    out: list[KeyWarning] = []
    own = None if mails is None else {_trim(m).lower() for m in mails}
    if e.get("t") == SMIME:
        c = cert(_str(e, "ky"))
        if c is None:
            return out
        if c.not_after < now:
            out.append(KeyWarning("expired", c.not_after))
        if c.not_before > now:
            out.append(KeyWarning("notYetValid", c.not_before))
        if not c.for_mail:
            out.append(KeyWarning("notForMail"))
        if c.self_signed:
            out.append(KeyWarning("selfSigned"))
        if own is not None and not any(m in own for m in c.mails):
            out.append(KeyWarning("noMail"))
    else:
        k = pgp(_str(e, "ky"))
        if k is None:
            return out
        if k.revoked:
            out.append(KeyWarning("revoked"))
        if k.expires is not None and k.expires < now:
            out.append(KeyWarning("expired", k.expires))
        if own is not None and not any(m in own for m in k.mails):
            out.append(KeyWarning("noMail"))
    return out


def computed_fp(e: dict) -> str | None:
    """The fingerprint computed from the entry's key: from ky when there is one (None when it does not read or the
    stored fp differs: security review K1, K10, K17), else the stored fp when valid."""
    ky = _str(e, "ky")
    stored = normalize_fp(_str(e, "fp"))
    if _blank(ky):
        return stored if valid_fp(stored) else None
    facts = cert(ky) if e.get("t") == SMIME else pgp(ky)
    if facts is None:
        return None
    return facts.fp if facts.fp == stored else None


def entry_error(e: dict) -> str | None:
    """Why an entry cannot be shown: INVALID (no key reads, or no ky and no valid fp), MISMATCH (the stored fp is not
    the key's), or None."""
    ky = _str(e, "ky")
    if _blank(ky):
        return None if valid_fp(normalize_fp(_str(e, "fp"))) else INVALID
    facts = cert(ky) if e.get("t") == SMIME else pgp(ky)
    if facts is None:
        return INVALID
    return None if normalize_fp(_str(e, "fp")) == facts.fp else MISMATCH


@dataclass
class Exportable:
    """What may be downloaded, shared or exported of an entry: its key in normal form, with the computed fp."""
    t: str
    fp: str
    ky: str


def exportable_key(e: dict) -> Exportable | None:
    t = e.get("t")
    if t not in TYPES:
        return None
    ky = _str(e, "ky")
    if ky is None or len(ky) > (MAX_PEM if t == SMIME else MAX_ARMOR):
        return None
    try:
        r = read_certificate(ky) if t == SMIME else read_openpgp(ky)
    except Exception:  # noqa: BLE001
        return None
    if normalize_fp(_str(e, "fp")) != r.fp:
        return None
    return Exportable(t, r.fp, r.ky)


_FILE_UNSAFE = re.compile(r"[^A-Za-z0-9_-]+")


def file_name(name: str | None, e) -> str:
    """A file name: <name>-<last 16 of the computed fp>.asc / .cer; only [A-Za-z0-9_-] before the extension, at most
    64 (K17). e: an Exportable (or None), or an entry (its exportable key is used)."""
    x = e if isinstance(e, Exportable) or e is None else exportable_key(e)
    fp = re.sub(r"[^A-Za-z0-9]", "", x.fp if x else "")[-16:]
    ext = ".cer" if x is not None and x.t == SMIME else ".asc"
    base = _FILE_UNSAFE.sub("-", unicodedata.normalize("NFKD", name if name is not None else "key")).strip("-")
    base = base[:max(0, 64 - len(ext) - (len(fp) + 1 if fp else 0))].rstrip("-")
    return (base or "key") + ("-" + fp if fp else "") + ext

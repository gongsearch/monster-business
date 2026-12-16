#!/usr/bin/env python3
"""An independent check of business-v1.json, written from PROTOCOL.md alone (not from the library's code).

It needs Python 3.10+ and pyca/cryptography 46 or newer (ML-KEM and ML-DSA):

    python3 -m pip install "cryptography>=46"
    python3 vectors/check_vectors.py [vectors/business-v1.json]

Besides the single steps it runs a whole pull (PROTOCOL.md §8) against a stand-in server holding the scenario's state,
so it is also a small example of a company client in Python. It is not a library: no error handling beyond what the
checks need, no network.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import sys
import time
import unicodedata
import uuid
from datetime import datetime, timedelta

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ---------------------------------------------------------------------- §2 encodings and primitives

def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unb64url(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(value) -> str:
    """Sorted keys, no spaces, UTF-8 as is (§2.1)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf(key: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(key)


def derive(account_key: bytes, purpose: str) -> bytes:
    return hmac_sha256(account_key, ("monster-account:" + purpose).encode())


def aead_open(key: bytes, sealed: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(sealed[:12], sealed[12:], aad)


def aead_seal(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


# ---------------------------------------------------------------------- §3 identities, signatures, boxes

XWING_LABEL = b"\\.//^\\"  # 5c 2e 2f 2f 5e 5c


class Identity:
    """An account's key pairs, from the 32-byte identity seed (§3.1)."""

    def __init__(self, seed: bytes):
        self.seed = seed
        expanded = hashlib.shake_256(hkdf(seed, "monster-xwing-v1")).digest(96)
        self.mlkem = MLKEM768PrivateKey.from_seed_bytes(expanded[:64])
        self.x25519 = X25519PrivateKey.from_private_bytes(expanded[64:])
        self.x25519_public = self.x25519.public_key().public_bytes_raw()
        self.ed25519 = Ed25519PrivateKey.from_private_bytes(hkdf(seed, "monster-ed25519-v1"))
        from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
        self.mldsa = MLDSA65PrivateKey.from_seed_bytes(hkdf(seed, "monster-mldsa65-v1"))
        self.bundle = (b"\x01" + self.mlkem.public_key().public_bytes_raw() + self.x25519_public
                       + self.ed25519.public_key().public_bytes_raw() + self.mldsa.public_key().public_bytes_raw())
        self.fingerprint = hashlib.sha256(self.bundle).digest()

    def decapsulate(self, ct: bytes) -> bytes:
        """X-Wing decapsulation (draft-connolly-cfrg-xwing-kem)."""
        ct_m, ct_x = ct[:1088], ct[1088:1120]
        ss_m = self.mlkem.decapsulate(ct_m)
        ss_x = self.x25519.exchange(X25519PublicKey.from_public_bytes(ct_x))
        return hashlib.sha3_256(ss_m + ss_x + ct_x + self.x25519_public + XWING_LABEL).digest()


def bundle_parts(bundle: bytes):
    if len(bundle) != 3201 or bundle[0] != 1:
        raise ValueError("not a public bundle")
    return bundle[1:1217], bundle[1217:1249], bundle[1249:3201]  # X-Wing, Ed25519, ML-DSA-65


def frame(context: str, recipient_fp: bytes, message: bytes) -> bytes:
    ctx = context.encode("ascii")
    return b"monster-sig-v1" + len(ctx).to_bytes(2, "big") + ctx + recipient_fp + message


def verify(bundle: bytes, context: str, recipient_fp: bytes, message: bytes, signature: bytes) -> bool:
    """Both halves of the hybrid signature must hold (§3.3)."""
    if len(signature) != 64 + 3309:
        return False
    _, ed, ml = bundle_parts(bundle)
    framed = frame(context, recipient_fp, message)
    try:
        Ed25519PublicKey.from_public_bytes(ed).verify(signature[:64], framed)
        MLDSA65PublicKey.from_public_bytes(ml).verify(signature[64:], framed)
        return True
    except InvalidSignature:
        return False


def box_open(me: Identity, context: str, box: bytes):
    """(plaintext, sender fingerprint or None, signature or None) (§3.4)."""
    if len(box) < 1 + 1120 + 29 or box[0] != 1:
        raise ValueError("not a box")
    secret = me.decapsulate(box[1:1121])
    label = ("monster-box-v1:" + context).encode()
    inner = aead_open(hkdf(secret, "monster-box-v1:" + context), box[1121:], label)
    if inner[0] == 0:
        return inner[1:], None, None
    if inner[0] != 1 or len(inner) < 1 + 32 + 3373:
        raise ValueError("damaged box")
    return inner[1 + 32 + 3373:], inner[1:33], inner[33:33 + 3373]


def box_seal(recipient_bundle: bytes, context: str, plaintext: bytes) -> bytes:
    """An unsigned box (the consent name, §7)."""
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
    xwing, _, _ = bundle_parts(recipient_bundle)
    pk_m, pk_x = xwing[:1184], xwing[1184:]
    ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ephemeral = X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
    secret = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + XWING_LABEL).digest()
    label = ("monster-box-v1:" + context).encode()
    return b"\x01" + ct_m + ct_x + aead_seal(hkdf(secret, "monster-box-v1:" + context), b"\x00" + plaintext, label)


def view_aad(view_id: str, key_version: int) -> bytes:
    return uuid.UUID(view_id).bytes + key_version.to_bytes(4, "big")


# ---------------------------------------------------------------------- §6 attestations

def norm(x: str) -> str:
    s = unicodedata.normalize("NFKC", x).lower()
    s = s.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
    s = "".join(c for c in unicodedata.normalize("NFD", s) if not unicodedata.category(c).startswith("M"))
    s = re.sub(r"str\.?(?![^\W\d_])", "strasse", s)
    return "".join(c for c in s if c.isalpha() or c.isnumeric())


def match_key(t: str, v: dict):
    def val(k):
        x = v.get(k)
        return x if isinstance(x, str) and x != "" else None
    if t == "mail":
        return val("a").strip().lower() if val("a") else None
    if t == "name":
        return norm(val("g").strip().split()[0]) + "|" + norm(val("f")) if val("g") and val("f") else None
    if t == "birthday":
        return val("d") if val("d") and re.fullmatch(r"\d{4}-\d{2}-\d{2}", val("d")) else None
    if t == "address":
        return norm(val("s")) + "|" + norm(val("pc") or "") + "|" + norm(val("c")) if val("s") and val("c") else None
    if t == "company":
        return norm(val("c")) if val("c") else None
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


def iso(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def vf_hash(t: str, salt: str, key: str) -> str:
    return b64(hashlib.sha256(("monster-vf-v1\n" + t + "\n" + salt + "\n" + key).encode()).digest())


def level(t: str, value, attestation_bundle: bytes, user: str, now: datetime) -> int:
    """The highest level of the value's valid attestations of type t for the account user (0: none). Statements of
    version 2 only, naming that account (u). A mail address also through a maildomain statement less than 366 days
    old at now, counting as level 1."""
    if not isinstance(value, dict) or t == "phone":
        return 0
    best = 0
    for a in (value.get("vf") or [])[:5]:
        try:
            st = json.loads(a["st"])
            st_t = st.get("t")
            if st_t != t and not (t == "mail" and st_t == "maildomain"):
                continue
            key = domain_key(value.get("a")) if st_t == "maildomain" else match_key(st_t, value)
            if st.get("v") != 2 or st.get("u") != user or key is None or vf_hash(st_t, a["s"], key) != st.get("h"):
                continue
            lv = int(st.get("l", 0))
            if st_t == "maildomain":
                if not now - iso(st["at"]) < timedelta(days=366):
                    continue
                lv = min(lv, 1)
            if verify(attestation_bundle, "monster-attestation", bytes(32), a["st"].encode(), unb64(a["sg"])):
                best = max(best, lv)
        except (KeyError, ValueError, TypeError):
            continue
    return best


# ---------------------------------------------------------------------- the single steps

def check_steps(v: dict):
    ids = v["ids"]
    company_id = ids["company"]
    k = v["apiKey"]
    m = re.fullmatch(r"mcm_([A-Za-z0-9_-]{8,24})\.([A-Za-z0-9_-]{43})", k["key"])
    assert m and m.group(1) == k["id"]
    secret = unb64url(m.group(2))
    auth = hmac_sha256(secret, b"monster-bkey:auth")
    wrap_key = hmac_sha256(secret, b"monster-bkey:wrap")
    assert auth.hex() == k["authHex"] and wrap_key.hex() == k["wrapKeyHex"]
    assert k["loginBody"] == {"key": k["id"] + "." + b64(auth)}

    lg = v["login"]
    r = lg["response"]
    ak = aead_open(wrap_key, unb64(r["wrap"]), ("monster-bkey:" + k["id"]).encode())
    assert ak.hex() == lg["accountKeyHex"]
    wrapped = unb64(r["identity"])
    assert wrapped[0] == 1
    seed = aead_open(derive(ak, "identity"), wrapped[1:], ("monster-identity:" + company_id).encode())
    assert seed.hex() == lg["identitySeedHex"]
    me = Identity(seed)
    assert b64(me.bundle) == r["publicKey"], "the bundle derived from the seed differs from the server's"
    assert me.fingerprint.hex() == lg["fingerprintHex"] and b64url(me.fingerprint) == lg["fingerprintUrl"]

    p = v["profile"]
    assert aead_open(derive(ak, "profile"), unb64(p["data"]), p["aad"].encode()).decode() == p["plaintext"]
    li = v["list"]
    assert aead_open(derive(ak, "connections"), unb64(li["data"]), li["aad"].encode()).decode() == li["plaintext"]

    anna = unb64(v["scenario"]["server"]["keys"][ids["anna"]])
    ie = v["inboxEvent"]
    text, sender, sig = box_open(me, ie["context"], unb64(ie["data"]))
    assert sender == hashlib.sha256(anna).digest() and sender.hex() == ie["senderFingerprintHex"]
    assert frame(ie["context"], me.fingerprint, text).hex() == ie["signatureFrameHex"]
    assert verify(anna, ie["context"], me.fingerprint, text, sig) and text.decode() == ie["plaintext"]
    mk = v["mailboxKey"]
    text, sender, sig = box_open(me, mk["context"], unb64(mk["data"]))
    assert verify(anna, mk["context"], me.fingerprint, text, sig) and text.decode() == mk["plaintext"]
    group = json.loads(text)
    vw = v["view"]
    assert view_aad(vw["id"], vw["keyVersion"]).hex() == vw["aadHex"]
    assert aead_open(unb64(group["k"]), unb64(vw["data"]), view_aad(group["p"], group["kv"])).decode() == vw["plaintext"]

    at = v["attestation"]
    att = unb64(at["key"]["bundle"])
    assert b64(hashlib.sha256(att).digest()) == at["key"]["fp"]
    assert match_key("mail", {"a": at["value"]}) == at["matchKey"]
    assert vf_hash(at["type"], at["s"], at["matchKey"]) == at["h"] == json.loads(at["st"])["h"]
    assert verify(att, "monster-attestation", bytes(32), at["st"].encode(), unb64(at["sg"]))
    assert json.loads(at["st"])["u"] == at["user"]

    def entry(x):
        return {"a": at["value"], "vf": [{"st": x["st"], "sg": x["sg"], "s": x["s"]}]}
    now = iso(v["scenario"]["now"])
    assert level("mail", entry(at), att, at["user"], now) == at["level"]
    for x in at["notAccepted"]:
        assert level("mail", entry(x), att, x["user"], now) == 0, x["why"]
    md = at["maildomain"]
    for raw, want in md["matchKeys"]:
        assert domain_key(raw) == want, (raw, domain_key(raw), want)
    assert domain_key(md["value"]) == md["matchKey"]
    assert vf_hash("maildomain", md["attestation"]["s"], md["matchKey"]) == json.loads(md["attestation"]["st"])["h"]
    assert level("mail", {"a": md["value"], "vf": [md["attestation"]]}, att, md["user"], iso(md["now"])) == md["level"]
    for x in md["notAccepted"]:
        assert level("mail", {"a": x["value"], "vf": [x["attestation"]]}, att, x["user"], iso(md["now"])) == 0, x["why"]
    for raw, want in at["norm"]:
        assert norm(raw) == want, (raw, norm(raw), want)

    cn = v["consentName"]
    ben = Identity(bytes.fromhex(cn["recipientSeedHex"]))
    text, sender, _ = box_open(ben, cn["context"], unb64(cn["data"]))
    assert sender is None and text.decode() == cn["plaintext"]
    mine = box_seal(ben.bundle, cn["context"], cn["plaintext"].encode())  # sealing, opened again
    assert box_open(ben, cn["context"], mine)[0].decode() == cn["plaintext"]

    w = v["webhook"]
    assert hmac.compare_digest(hmac_sha256(w["secret"].encode(), w["body"].encode()).hex(), w["signature"])

    n = v["negative"]
    text, sender, sig = box_open(me, ie["context"], unb64(n["forgedInboxEvent"]["data"]))
    assert sender != hashlib.sha256(anna).digest() or not verify(anna, ie["context"], me.fingerprint, text, sig)
    for case, call in (("wrongContext", lambda: box_open(me, n["wrongContext"]["context"], unb64(n["wrongContext"]["data"]))),
                       ("wrongKeyVersion", lambda: aead_open(unb64(group["k"]), unb64(n["wrongKeyVersion"]["data"]),
                                                             bytes.fromhex(n["wrongKeyVersion"]["aadHex"])))):
        try:
            call()
            raise AssertionError(case + " opened")
        except InvalidTag:
            pass
    assert hmac_sha256(w["secret"].encode(), n["webhook"]["body"].encode()).hex() != n["webhook"]["signature"]


# ---------------------------------------------------------------------- §8 a whole pull

class Stand:
    """The stand-in server of PROTOCOL.md §10."""

    def __init__(self, state: dict):
        self.s = json.loads(json.dumps(state))
        self.consents, self.applied = [], []

    def post(self, path: str, body: dict) -> dict:
        s = self.s
        if path == "/api/b/v1/login":
            return s["login"]
        if path == "/api/v2/account/data":
            return s["accountData"]
        if path == "/api/v2/list/get":
            return {"data": s["list"]["data"], "version": s["list"]["version"], "inbox": s["inbox"]}
        if path == "/api/v2/list/put":
            if body["version"] != s["list"]["version"]:
                return {"rc": 5, "version": s["list"]["version"]}
            s["list"] = {"data": body["data"], "version": s["list"]["version"] + 1}
            s["inbox"] = [e for e in s["inbox"] if e["id"] not in body.get("applied", [])]
            self.applied += body.get("applied", [])
            return {"rc": 0, "version": s["list"]["version"]}
        if path == "/api/v2/keys":
            return {"keys": {i: s["keys"][i] for i in body["ids"] if i in s["keys"]}, "rot": {}, "gone": []}
        if path == "/api/v2/sync":
            ups = [s["mailboxes"][x["m"]] for x in body["mailboxes"] if x["m"] in s["mailboxes"]]
            return {"upserts": ups, "deletes": [], "retry": [], "cursor": "c1", "full": True}
        if path == "/api/v2/views/read":
            return {"views": {i: s["views"][i] for i in body["ids"] if i in s["views"]}}
        if path == "/api/v2/consent/add":
            self.consents.append(body)
            return {}
        if path in ("/api/logout", "/api/account/logout"):
            return {}
        raise AssertionError("not a route of a company client: " + path)

    def get(self, path: str) -> bytes:
        if path.startswith("/api/business/request?id="):  # whose data request it is (§5.3); None: 404
            found = self.s.get("requests", {}).get(path.split("=", 1)[1])
            return None if found is None else json.dumps(found).encode()
        assert path == "/api/verify/key"
        return json.dumps(self.s["verifyKey"]).encode()


EVENT_MAX_AGE = 180 * 86400000
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


class Client:
    """The steps of §4–§8, as short as the checks allow."""

    def __init__(self, server: Stand, api_key: str, attestation_pins: list):
        self.pins = attestation_pins
        m = re.fullmatch(r"mcm_([A-Za-z0-9_-]{8,24})\.([A-Za-z0-9_-]{43})", api_key)
        key_id, secret = m.group(1), unb64url(m.group(2))
        self.t = server
        r = server.post("/api/b/v1/login", {"key": key_id + "." + b64(hmac_sha256(secret, b"monster-bkey:auth"))})
        self.user = r["userid"]
        self.ak = aead_open(hmac_sha256(secret, b"monster-bkey:wrap"), unb64(r["wrap"]), ("monster-bkey:" + key_id).encode())
        wrapped = unb64(r["identity"])
        self.me = Identity(aead_open(derive(self.ak, "identity"), wrapped[1:], ("monster-identity:" + self.user).encode()))
        assert b64(self.me.bundle) == r["publicKey"]
        self.mark = 0  # §5.1: the highest lv seen (kept on disk by a real client)

    # §5 the list
    def _open_list(self, data):
        lst = json.loads(aead_open(derive(self.ak, "connections"), unb64(data), ("monster-list:" + self.user).encode()))
        assert lst.get("lv", 0) >= self.mark, "list_rollback"
        self.mark = lst.get("lv", 0)
        for part in ("in", "out", "req", "sent", "inv"):
            lst.setdefault(part, [])
        lst.setdefault("fps", {})
        return lst

    def bundles(self, lst, ids):
        r = self.t.post("/api/v2/keys", {"ids": sorted(set(ids))})
        out = {}
        for i, enc in r["keys"].items():
            fp = b64url(hashlib.sha256(unb64(enc)).digest())
            pinned = lst["fps"].get(i)
            if pinned is None:
                lst["fps"][i] = fp
            elif pinned != fp:
                continue  # changed key without a rotation statement: not used (§5.4)
            out[i] = unb64(enc)
        return out

    def _merge(self, lst, inbox, now):
        """§5.3, as far as a pull needs it: every entry is deleted, merged or not (a changed key aside)."""
        applied, opened = [], []
        for e in inbox:
            try:
                text, sender, sig = box_open(self.me, "inbox:" + self.user, unb64(e["data"]))
                if len(text) > 8192:
                    raise ValueError("too long")
                ev = json.loads(text)
                if not isinstance(ev, dict) or not UUID.fullmatch(str(ev.get("f"))):
                    raise ValueError("not an event")
                opened.append((e["id"], ev, sender, sig, text))
            except Exception:
                applied.append(e["id"])  # unreadable: dropped
        senders = self.bundles(lst, [o[1]["f"] for o in opened])
        for eid, ev, sender, sig, text in opened:
            applied.append(eid)
            b = senders.get(ev["f"])
            if b is None or sender != hashlib.sha256(b).digest() or not verify(b, "inbox:" + self.user, self.me.fingerprint, text, sig):
                continue  # not from its sender: dropped
            i, t = ev.get("i"), ev.get("t")
            if not i or not isinstance(t, (int, float)) or i in lst.get("ev", {}) or t < now - EVENT_MAX_AGE or t <= lst.get("evf", 0):
                continue  # replayed or too old
            self._apply(lst, ev, ev["f"], now)
            lst.setdefault("ev", {})[i] = min(int(t), now)
        return applied

    def _mine(self, dr):
        """True for the answer to a data request of this account: the public route names the company (§5.3)."""
        if not isinstance(dr, dict) or not isinstance(dr.get("id"), str):
            return False
        found = self.t.get("/api/business/request?id=" + dr["id"])
        return found is not None and (json.loads(found).get("request") or {}).get("u") == self.user

    def _apply(self, lst, ev, sender, now):
        if ev.get("type") == "shared":
            if ev.get("o") != sender:
                return
            mine = self._mine(ev.get("dr"))
            # only what was asked for: a customer who shares already, or the answer to a data request of this account
            if not mine and not any(x.get("o") == sender for x in lst["in"]):
                return
            if not any(x.get("m") == ev.get("m") for x in lst["in"]):
                entry = {"m": ev["m"], "o": sender, "c": ev.get("c", "")}
                if mine:
                    entry["dr"] = ev["dr"]
                entry["b"] = [b["id"] for b in lst.get("ab", []) if b.get("auto")]
                lst["in"].append(entry)
        elif ev.get("type") == "removed":
            entry = next((x for x in lst["in"] if x.get("m") == ev.get("m")), None)
            if entry and entry.get("o") == sender:
                lst["in"].remove(entry)
                lst.setdefault("nts", []).append({"m": entry["m"], "o": sender, "ref": (entry.get("dr") or {}).get("ref"),
                                                  "c": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})

    def update(self, change=None):
        for _ in range(10):
            r = self.t.post("/api/v2/list/get", {})
            lst = self._open_list(r["data"])
            applied = self._merge(lst, r.get("inbox", []), int(time.time() * 1000))
            if change:
                change(lst)
            lst["lv"] = lst.get("lv", 0) + 1
            data = b64(aead_seal(derive(self.ak, "connections"), canonical(lst).encode(), ("monster-list:" + self.user).encode()))
            w = self.t.post("/api/v2/list/put", {"data": data, "version": r["version"], "applied": applied})
            if w["rc"] == 0:
                self.mark = lst["lv"]
                return lst
        raise RuntimeError("conflict")

    # §8 the pull
    def pull(self, now: datetime):
        lst = self.update()
        owners = self.bundles(lst, [e["o"] for e in lst["in"]])
        sync = self.t.post("/api/v2/sync", {"mailboxes": [{"m": e["m"]} for e in lst["in"]]})
        ups = {u["mailbox"]: u for u in sync["upserts"]}
        keys = {}
        for e in lst["in"]:
            u, b = ups.get(e["m"]), owners.get(e["o"])
            if not u or not b:
                continue
            text, sender, sig = box_open(self.me, "mailbox:" + e["m"], unb64(u["wrappedKey"]))
            if sender == hashlib.sha256(b).digest() and verify(b, "mailbox:" + e["m"], self.me.fingerprint, text, sig):
                keys[e["m"]] = json.loads(text)
        views = self.t.post("/api/v2/views/read", {"ids": sorted({k["p"] for k in keys.values()})})["views"]
        att = json.loads(self.t.get("/api/verify/key"))
        att_bundle = unb64(att["bundle"])
        # pinned: compared with the fingerprints built into the client, not with the one in the same answer
        assert b64(hashlib.sha256(att_bundle).digest()) in self.pins
        customers = []
        for e in lst["in"]:
            if e["m"] not in ups:
                continue  # the mailbox is gone (revoked or expired): not a customer any more
            k, contact = keys.get(e["m"]), None
            vw = views.get(k["p"]) if k else None
            if vw and vw["keyVersion"] == k["kv"]:
                contact = json.loads(aead_open(unb64(k["k"]), unb64(vw["data"]), view_aad(k["p"], k["kv"])))["c"]
                # individual mail addresses: an entry {id, t, al: 1} takes a and vf from pa of the mailbox key,
                # and is left out without them
                pa = k.get("pa") or {}
                mails = []
                for x in contact.get("m", []):
                    if x.get("al") == 1 and x.get("al") is not True:
                        own = pa.get(x.get("id"))
                        if not own or not own.get("a"):
                            continue
                        x["a"] = own["a"]
                        x.pop("vf", None)
                        if own.get("vf"):
                            x["vf"] = own["vf"][:5]
                    mails.append(x)
                if "m" in contact:
                    contact["m"] = mails
            dr = e.get("dr") or {}

            def entry(i):
                if contact is None or i is None:
                    return None
                if i == "n":
                    return contact.get("n")
                return next((x for part in ("m", "p", "a", "e") for x in contact.get(part, []) if x.get("id") == i), None)
            fields = [{"t": f["t"], "e": f["e"], "l": f["l"], "s": f["s"], "verified": level(f["t"], entry(f["e"]), att_bundle, e["o"], now)}
                      for f in dr.get("f", [])]
            customers.append({"userId": e["o"], "since": e.get("c"), "request": dr.get("id"), "ref": dr.get("ref"),
                              "fields": fields, "contact": contact})
        # the removal notices last, once the customers were read (§7: never confirmed before the pull succeeded)
        removed = []
        if lst.get("nts"):
            prof = self.t.post("/api/v2/account/data", {})
            name = json.loads(aead_open(derive(self.ak, "profile"), unb64(prof["data"]), ("monster-profile:" + self.user).encode())).get("n", {})
            for n in lst["nts"]:
                to = self.bundles(lst, [n["o"]])[n["o"]]
                box = box_seal(to, "consent:" + n["o"], canonical({"n": name}).encode())
                self.t.post("/api/v2/consent/add", {"user": n["o"], "counterpart": self.user, "action": "notice_seen", "name": b64(box)})
                removed.append({"userId": n["o"], "ref": n.get("ref"), "at": n.get("c")})
            done = {n["m"] for n in lst["nts"]}
            lst = self.update(lambda l: l.__setitem__("nts", [x for x in l.get("nts", []) if x["m"] not in done]))
        return {"customers": customers, "removed": removed}, lst


def check_scenario(v: dict):
    sc = v["scenario"]
    server = Stand(sc["server"])
    client = Client(server, sc["apiKey"], [v["attestation"]["key"]["fp"]])  # the vectors' key stands in for the pinned one
    got, lst = client.pull(iso(sc["now"]))  # attestation ages are counted at the scenario's now
    want = sc["expect"]
    assert canonical(got["customers"]) == canonical(want["pull"]["customers"]), "customers differ"
    assert [{"userId": r["userId"], "ref": r["ref"]} for r in got["removed"]] == want["pull"]["removed"]
    assert sorted(server.applied) == sorted(want["inboxApplied"]) and not server.s["inbox"]
    assert [{k: c[k] for k in ("user", "counterpart", "action")} for c in server.consents] == \
        [{k: c[k] for k in ("user", "counterpart", "action")} for c in want["consent"]]
    wl = want["list"]
    final = json.loads(aead_open(derive(client.ak, "connections"), unb64(server.s["list"]["data"]), ("monster-list:" + client.user).encode()))
    assert canonical(final["in"]) == canonical(wl["in"]) and final.get("nts", []) == wl["nts"]
    assert final["fps"] == wl["fps"] and sorted(final["ev"]) == sorted(wl["ev"]) and final["x-web"] == wl["x-web"]


# ---------------------------------------------------------------------- §8.1 withdrawn values

KINDS = ("m", "p", "a", "e", "sm", "im", "ba", "pa", "pk", "lg", "bk", "tx", "rl", "wl", "sz", "o", "w", "cp", "rh", "aw")
PARTS = ("g", "f", "m", "p", "s", "c", "lf", "nn", "ad", "pg", "pf", "pr", "ab")


def value_hash(value, key=None) -> str:
    """16 hex digits of HMAC-SHA256 under the state key over the canonical JSON of a value (an entry without id t l pf
    al vf g gy); without a key the plain SHA-256 of the earlier form."""
    if isinstance(value, dict):
        value = {k: x for k, x in value.items() if k not in ("id", "t", "l", "pf", "al", "vf", "g", "gy")}
    text = canonical(value).encode("utf-8")
    return (hmac.new(key, text, hashlib.sha256) if key is not None else hashlib.sha256(text)).hexdigest()[:16]


def card_state(card: dict, key=None) -> dict:
    """What a pull keeps of a card: entry ids (rh, aw: their own name), name-part letters, the addresses of al: 1 mail
    entries, value hashes, the dates with a year."""
    st, hashes = {}, {}
    for kind in KINDS:
        if kind in ("rh", "aw"):
            x = card.get(kind)
            if isinstance(x, dict) and x:
                st[kind] = [kind]
                hashes[kind] = {kind: value_hash(x, key)}
            continue
        h = {}
        for x in card.get(kind) or []:
            if isinstance(x, dict) and isinstance(x.get("id"), str) and x["id"] and x["id"] not in h:
                h[x["id"]] = value_hash(x, key)
        if h:
            st[kind] = sorted(h)
            hashes[kind] = h
    name = card.get("n") if isinstance(card.get("n"), dict) else {}
    letters = [k for k in PARTS if isinstance(name.get(k), str) and name[k]]
    if letters:
        st["n"] = letters
        hashes["n"] = {k: value_hash(name[k], key) for k in letters}
    own = {}
    for x in card.get("m") or []:
        if isinstance(x, dict) and type(x.get("al")) is int and x["al"] == 1 and isinstance(x.get("id"), str) and x["id"] \
                and isinstance(x.get("a"), str) and x["a"]:
            own.setdefault(x["id"], x["a"])
    if own:
        st["al"] = own
    if hashes:
        st["vk" if key is not None else "v"] = hashes
    years = sorted({x["id"] for x in card.get("e") or [] if isinstance(x, dict) and isinstance(x.get("id"), str) and x["id"]
                    and isinstance(x.get("d"), str) and len(x["d"]) > 4 and x["d"][:4].isascii() and x["d"][:4].isdigit() and x["d"][4] == "-"})
    if years:
        st["y"] = years
    return st


def withdrawn_values(previous, result: dict, key=None):
    """The withdrawn list and the next state, from PROTOCOL.md §8.1. key: the state key (hashes kept as vk); a
    previous state that has only plain hashes (v) is compared by those once more."""
    gone = {r["userId"] for r in result["removed"]}
    first = {}
    for c in result["customers"]:
        first.setdefault(c["userId"], c.get("contact"))
    out, nxt = [], {}
    for user, card in first.items():
        if user in gone:
            continue
        old = (previous or {}).get(user)
        if card is None:
            if old is not None:
                nxt[user] = old
            continue
        nxt[user] = now = card_state(card, key)
        if previous is None or old is None:
            continue
        at = result["at"]
        part = "vk" if key is not None and "vk" in old else "v"
        compared = now if part in now or key is None else card_state(card)  # the earlier form: its plain hashes

        def differs(kind, i, old=old, part=part, compared=compared):
            was = old.get(part, {}).get(kind, {}).get(i)
            return was is not None and compared.get(part, {}).get(kind, {}).get(i) != was

        for kind in KINDS:
            for i in sorted(old.get(kind, [])):
                if i not in now.get(kind, []):
                    out.append({"userId": user, "kind": kind, "id": i, "reason": "removed", "at": at})
                    continue
                if kind == "m" and i in old.get("al", {}):
                    current = [x.get("a") for x in card["m"] if isinstance(x, dict) and x.get("id") == i][0]
                    if current != old["al"][i]:
                        out.append({"userId": user, "kind": "m", "id": i, "reason": "replaced", "address": old["al"][i], "at": at})
                        continue
                if differs(kind, i):
                    why = "reduced" if kind == "e" and i in old.get("y", []) and i not in now.get("y", []) else "replaced"
                    out.append({"userId": user, "kind": kind, "id": i, "reason": why, "at": at})
        for k in PARTS:
            if k in old.get("n", []) and k not in now.get("n", []):
                out.append({"userId": user, "kind": "n", "id": k, "reason": "removed", "at": at})
            elif k in old.get("n", []) and differs("n", k):
                out.append({"userId": user, "kind": "n", "id": k, "reason": "replaced", "at": at})
    return out, nxt


def check_withdrawn(v: dict):
    for case in v["withdrawn"]["cases"]:
        got, nxt = withdrawn_values(case["previous"], case["current"])
        assert got == case["expect"], (case["name"], got)
        assert canonical(nxt) == canonical(case["next"]), (case["name"], nxt)
    keyed = v["withdrawnKeyed"]
    key = hmac.new(bytes.fromhex(keyed["accountKeyHex"]), b"monster-account:withdrawn-state", hashlib.sha256).digest()
    assert key.hex() == keyed["stateKeyHex"]
    for case in keyed["cases"]:
        got, nxt = withdrawn_values(case["previous"], case["current"], key)
        assert got == case["expect"], (case["name"], got)
        assert canonical(nxt) == canonical(case["next"]), (case["name"], nxt)


def check_match_keys(m: dict):
    for raw, want in m["norm"]:
        assert norm(raw) == want, (raw, norm(raw), want)
    for (g, f), want in m["name"]:
        assert match_key("name", {"g": g, "f": f}) == want
    for (s, pc, c), want in m["address"]:
        assert match_key("address", {"s": s, "pc": pc, "c": c}) == want
    for raw, want in m["mail"]:
        assert match_key("mail", {"a": raw}) == want
    for h in m["hash"]:
        assert vf_hash(h["t"], h["salt"], h["key"]) == h["h"]


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "business-v1.json")
    with open(path, encoding="utf-8") as f:
        vectors = json.load(f)
    with open(os.path.join(os.path.dirname(path), "match-keys.json"), encoding="utf-8") as f:
        check_match_keys(json.load(f))
    print("match keys: ok")
    check_steps(vectors)
    print("single steps: ok")
    check_scenario(vectors)
    print("whole pull: ok")
    check_withdrawn(vectors)
    print("withdrawn values: ok")

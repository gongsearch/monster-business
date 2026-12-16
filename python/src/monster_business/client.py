"""A company's own systems at mycontact.monster (PROTOCOL.md): log in with an API key, then pull your customers."""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.parse
from dataclasses import dataclass, field

from .crypto import (Identity, SecurityError, aead_open, attestation_level, b64, clean_vf, derive, fingerprint, from_json,
                     hmac_sha256, seal_box, to_json, unb64, unb64url, view_aad, well_formed)
from .http import ApiError, Transport
from .lists import Lists, entries, now_iso
from .marks import FileMarks, default_state_dir
from .withdrawals import MemoryState, fingerprint as card_fingerprint, next_state, state_key, withdrawn

log = logging.getLogger("monster_business")

SERVER = "https://mycontact.monster"
# the attestation key (base64 of SHA-256 of its bundle), pinned (§6): production, and the development server's
ATTESTATION_KEY = "pV6+dYqHCycn1iQMg/Rpuh7qI99mH0+RZtk2x3jijro="
DEVELOPMENT_ATTESTATION_KEY = "HGaJ4ZKDmdCCJr7dO6tE6cGF0jP6bjnmSTY+eFoUsOg="


def attestation_keys_for(server: str) -> list:
    """The accepted attestation keys for server: $MONSTER_ATTESTATION_FP (comma-separated, for a key rotation) if set,
    else production's, plus the development key for a server on this machine."""
    env = os.environ.get("MONSTER_ATTESTATION_FP", "").strip()
    if env:
        return [x.strip() for x in env.split(",") if x.strip()]
    try:
        host = urllib.parse.urlsplit(server.strip()).hostname
    except ValueError:
        host = None
    if host in ("localhost", "127.0.0.1", "::1"):
        return [ATTESTATION_KEY, DEVELOPMENT_ATTESTATION_KEY]
    return [ATTESTATION_KEY]
_KEY = re.compile(r"mcm_([A-Za-z0-9_-]{8,24})\.([A-Za-z0-9_-]{43})")
# the longest address taken from a mailbox key's pa (RFC 5321 allows 254)
_MAX_ADDRESS = 320


def merge_aliases(card: dict, pa) -> dict:
    """Fills in the aliased mail entries of a card ({id, t, al: 1}, without an address) from pa = {entry id: {a, vf}} of
    the customer's mailbox key (individual mail addresses, PROTOCOL.md §8): a, and vf (at most 5; none if pa has none).
    An aliased entry without a usable pa entry is left out, not shown empty. Other entries stay as they are."""
    mails = card.get("m")
    if not isinstance(mails, list):
        return card
    out = []
    for e in mails:
        if not isinstance(e, dict) or not (type(e.get("al")) is int and e.get("al") == 1):
            out.append(e)
            continue
        own = pa.get(str(e.get("id"))) if isinstance(pa, dict) and e.get("id") is not None else None
        a = own.get("a") if isinstance(own, dict) else None
        if not isinstance(a, str) or not a.strip() or len(a) > _MAX_ADDRESS:
            continue
        e["a"] = a
        vf = clean_vf(own.get("vf"))
        if vf is not None:
            e["vf"] = vf
        else:
            e.pop("vf", None)
        out.append(e)
    card["m"] = out
    return card


@dataclass
class Field:
    """One field of a data request and how the customer answered it.

    type: name, company, mail, phone, address or birthday. entry: the answering entry of the contact ("n" for the name,
    else an entry's id), None if declined. level: the entry's level when the customer answered. status: "ok",
    "unverified" (below the level asked for) or "declined". verified: the level the entry has now, checked here
    (0 none, 1 mail address confirmed by code, 2 German eID or the EU VAT register). level and status are what the
    customer's client says; nobody else vouches for them: where a level matters, use verified.
    """
    type: str
    entry: str | None
    level: int
    status: str
    verified: int = 0

    def to_json(self) -> dict:
        return {"t": self.type, "e": self.entry, "l": self.level, "s": self.status, "verified": self.verified}


@dataclass
class Customer:
    """A customer who answered one of your data requests. Use user_id as the key in your systems.

    contact: the customer's current card (n name, m mails, p phones, a addresses, e events; sm, im, ba, pa, pk (public keys) when the
    customer shows them to your group), or None while it cannot be read (the customer's key changed and is not confirmed yet, or the view is not there).
    request: the data request answered (one of your account: looked up). ref: its reference as the customer's answer
    names it; the answer is signed by the customer only, so match it against your records before you attach the data.
    """
    user_id: str
    since: str | None
    request: str | None
    ref: str | None
    fields: list = field(default_factory=list)
    contact: dict | None = None

    def entry(self, f: Field):
        """The entry answering this field: the name object, or the mail/phone/address/event with its id."""
        if self.contact is None or f.entry is None:
            return None
        if f.entry == "n":
            return self.contact.get("n")
        for part in ("m", "p", "a", "e"):
            for e in self.contact.get(part) or []:
                if isinstance(e, dict) and str(e.get("id")) == f.entry:
                    return e
        return None

    def to_json(self) -> dict:
        return {"userId": self.user_id, "since": self.since, "request": self.request, "ref": self.ref,
                "fields": [f.to_json() for f in self.fields], "contact": self.contact}


@dataclass
class Removal:
    """A customer who stopped sharing: delete their data unless the law requires keeping them.

    mailbox identifies the notice for MonsterBusiness.confirm_removed (not part of the JSON)."""
    user_id: str
    ref: str | None
    at: str | None
    mailbox: str | None = None

    def to_json(self) -> dict:
        return {"userId": self.user_id, "ref": self.ref, "at": self.at}


@dataclass
class Pull:
    """All customers now, those who stopped sharing and are not confirmed yet, and the values customers withdrew since
    the previous pull whose state was saved (PROTOCOL.md §8.1): dicts {userId, kind, id, reason, address?, at}.

    state is what to keep once the pull is handed over (saved by the pull, or by MonsterBusiness.confirm_removed)."""
    at: str
    customers: list
    removed: list
    withdrawn: list = field(default_factory=list)
    state: dict | None = field(default=None, repr=False, compare=False)

    def to_json(self) -> dict:
        return {"at": self.at, "customers": [c.to_json() for c in self.customers], "removed": [r.to_json() for r in self.removed],
                "withdrawn": [dict(w) for w in self.withdrawn]}


class MonsterBusiness:
    """A logged-in company client. Not thread-safe: one per thread, or a lock around it.

        with MonsterBusiness.login(os.environ["MONSTER_API_KEY"]) as monster:
            pull = monster.pull()
    """

    def __init__(self, transport, user_id: str, account_key: bytes, identity: Identity, marks=None, attestation_keys=None, clock=None):
        self.t = transport
        self.user_id = user_id
        self._ak = account_key
        self._me = identity
        # default: FileMarks in the default state directory, so the rollback mark and the state for withdrawn values
        # (§8.1) survive a restart; pass MemoryMarks() only on purpose (the first pull after a restart then reports no
        # withdrawn values)
        self.lists = Lists(transport, user_id, account_key, identity, marks if marks is not None else FileMarks(default_state_dir()))
        # where the state for withdrawn values is kept: the marks' store if it keeps that too, else memory
        store = self.lists.marks
        self.withdrawal_state = store if hasattr(store, "load_withdrawals") and hasattr(store, "save_withdrawals") else MemoryState()
        self._attestation_key = None
        self._attestation_keys = list(attestation_keys) if attestation_keys is not None else [ATTESTATION_KEY]
        self._clock = clock  # the time attestation ages are counted against (None: now; the vectors fix it)

    # ------------------------------------------------------------------ login (§4)

    @classmethod
    def login(cls, api_key: str, server: str = SERVER, marks=None, transport=None, attestation_keys=None, clock=None) -> "MonsterBusiness":
        """Logs in with an API key (mcm_…). marks: where the list's rollback mark and the state for withdrawn values
        are kept (default: FileMarks in $MONSTER_STATE_DIR, else $XDG_STATE_HOME/monster-business, else
        ~/.local/state/monster-business; MemoryMarks() only on purpose). attestation_keys: the accepted fingerprints of the
        attestation key (base64 of SHA-256 of its bundle); default $MONSTER_ATTESTATION_FP or the built-in production
        key (and the development key for a server on this machine). clock: a function giving the time (an aware
        datetime) attestation ages are counted against; for tests, the default is now."""
        m = _KEY.fullmatch(api_key.strip())
        if m is None:
            raise ValueError("This is not an API key of mycontact.monster.")
        key_id, secret = m.group(1), unb64url(m.group(2))
        t = transport if transport is not None else Transport(server)
        auth = hmac_sha256(secret, b"monster-bkey:auth")
        wrap_key = hmac_sha256(secret, b"monster-bkey:wrap")
        r = t.post("/api/b/v1/login", {"key": key_id + "." + b64(auth)})
        account_key = aead_open(wrap_key, unb64(r["wrap"]), ("monster-bkey:" + key_id).encode("ascii"))
        wrapped = unb64(r["identity"])
        if not wrapped or wrapped[0] != 1:
            raise SecurityError("unknown identity wrap")
        user_id = r["userid"]
        identity = Identity(aead_open(derive(account_key, "identity"), wrapped[1:], ("monster-identity:" + user_id).encode("ascii")))
        if b64(identity.bundle) != r["publicKey"]:
            raise SecurityError("identity_mismatch: the server's public key is not this account's")
        keys = attestation_keys if attestation_keys is not None else attestation_keys_for(server)
        return cls(t, user_id, account_key, identity, marks, keys, clock)

    def close(self) -> None:
        """Ends the session on the server."""
        try:
            self.t.post("/api/account/logout", {})
        except Exception:  # noqa: BLE001 - gone already
            pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ the pull (§8)

    def pull(self, confirm: bool = True) -> Pull:
        """All customers now, the customers who stopped sharing (removal notices not confirmed yet), and the values
        customers withdrew since the previous pull (§8.1).

        With confirm (the default) the removals are confirmed into the customers' logs at the end, after the customers
        were read, and the state for withdrawn values is saved: an error before that leaves them for the next pull. A
        notice that cannot be confirmed now is still returned and comes again with the next pull. To be sure no removal
        or withdrawn value is lost even if your program stops right after this call, pull with confirm=False, store the
        result, then call confirm_removed(pull).
        """
        previous = self.withdrawal_state.load_withdrawals(self.user_id)
        lst = self.lists.load()
        removed = self._notices(lst)
        result = Pull(now_iso(), self._customers(lst), removed)
        plain = result.to_json()
        key = state_key(self._ak)
        result.withdrawn = withdrawn(previous, plain, key)
        result.state = next_state(previous, plain, key)
        if confirm:
            try:
                self._save_state(result)
            except Exception as e:  # noqa: BLE001 - not saved: the withdrawn values come again with the next pull
                log.warning("The state of withdrawn values could not be saved: %s", e)
            if removed:
                try:
                    self.confirm_removed(removed)
                except Exception as e:  # noqa: BLE001 - not confirmed: they come again with the next pull
                    log.warning("Removal notices could not be confirmed: %s", e)
        return result

    def _save_state(self, pull: Pull) -> None:
        if pull.state is not None:
            self.withdrawal_state.save_withdrawals(self.user_id, pull.state)

    def usage(self) -> dict:
        """The metering counters of this and earlier months ({months: [{month, update, customer}], plan})."""
        return self.t.post("/api/v2/business/usage", {})

    def _my_name(self) -> dict:
        r = self.t.post("/api/v2/account/data", {})
        if not r.get("data"):
            return {}
        profile = from_json(aead_open(derive(self._ak, "profile"), unb64(r["data"]), ("monster-profile:" + self.user_id).encode("ascii")))
        n = profile.get("n") if isinstance(profile, dict) else None
        return n if isinstance(n, dict) else {}

    @staticmethod
    def _notices(lst: dict) -> list:
        """The removal notices of the list (nts, §7), not confirmed yet."""
        return [Removal(n["o"], n.get("ref") if isinstance(n.get("ref"), str) else None,
                        n.get("c") if isinstance(n.get("c"), str) else None, None if n.get("m") is None else str(n.get("m")))
                for n in entries(lst, "nts") if isinstance(n.get("o"), str)]

    def confirm_removed(self, removed) -> list:
        """Confirms removals of an earlier pull(confirm=False) into the customers' sharing logs (notice_seen, §7) and
        drops their notices. Returns those confirmed; the others come again with the next pull.

        Given the Pull itself, it first saves its state for withdrawn values (§8.1), so the next pull reports only what
        was withdrawn after it; if that fails, it raises after the removals were tried, and the withdrawn values come
        again with the next pull."""
        if isinstance(removed, Pull):
            pull = removed
            error = None
            try:
                self._save_state(pull)
            except Exception as e:  # noqa: BLE001 - raised below, after the removals
                error = e
            done = self.confirm_removed(pull.removed)
            if error is not None:
                raise error
            return done
        wanted = {r.mailbox for r in removed if r.mailbox is not None}
        if not wanted:
            return []
        lst = self.lists.load()
        notices = [n for n in entries(lst, "nts") if n.get("m") is not None and str(n.get("m")) in wanted and isinstance(n.get("o"), str)]
        if not notices:
            return []
        name = self._my_name()
        done = []
        for n in notices:
            try:
                to = self.lists.key_of(lst, n["o"])
                box = seal_box(to, "consent:" + n["o"], to_json({"n": name}))
                self.t.post("/api/v2/consent/add", {"user": n["o"], "counterpart": self.user_id, "action": "notice_seen", "name": b64(box)})
                done.append(n)
            except Exception as e:  # noqa: BLE001 - stays for the next pull
                log.warning("A removal notice could not be confirmed: %s", e)
        if not done:
            return []
        ids = {str(n.get("m")) for n in done}

        def drop(l):
            l["nts"] = [x for x in l.get("nts") or [] if not (isinstance(x, dict) and str(x.get("m")) in ids)]
        self.lists.update(drop)
        return self._notices({"nts": done})

    def _verify_key(self) -> bytes:
        if self._attestation_key is None:
            r = from_json(self.t.get("/api/verify/key"))
            bundle = unb64(r["bundle"])
            # pinned: the fingerprint in the same answer proves nothing
            if b64(fingerprint(bundle)) not in self._attestation_keys:
                raise SecurityError("the attestation key is not one of the pinned keys")
            self._attestation_key = bundle
        return self._attestation_key

    @staticmethod
    def _group_key(raw) -> dict:
        """A mailbox key of the shape {k: base64 of 32 bytes, kv: int >= 1, p: view id (UUID), pa?: object}; else
        SecurityError."""
        g = from_json(raw)
        if not isinstance(g, dict) or not isinstance(g.get("k"), str) or not isinstance(g.get("p"), str):
            raise SecurityError("a mailbox key of the wrong shape")
        kv = g.get("kv", 1)
        if isinstance(kv, bool) or not isinstance(kv, int) or kv < 1 or kv > 0x7FFFFFFF:
            raise SecurityError("a mailbox key version that is not a number")
        if len(unb64(g["k"])) != 32:
            raise SecurityError("a mailbox key of the wrong length")
        view_aad(g["p"], kv)  # the view id must be a UUID
        pa = g.get("pa")
        if pa is not None and not isinstance(pa, dict):
            raise SecurityError("a mailbox key whose pa is not an object")
        return {"k": g["k"], "kv": kv, "p": g["p"], "pa": pa}

    def _customers(self, lst: dict) -> list:
        ins = entries(lst, "in")
        if not ins:
            return []
        sync = self.t.post("/api/v2/sync", {"mailboxes": [{"m": e.get("m")} for e in ins]})
        upserts = {str(u.get("mailbox")): u for u in sync.get("upserts") or [] if isinstance(u, dict)}
        owners = self.lists.keys(lst, [e.get("o") for e in ins if isinstance(e.get("o"), str)])
        group_keys = {}
        for e in ins:
            m, owner = str(e.get("m")), e.get("o")
            up, k = upserts.get(m), owners.get(owner) if isinstance(owner, str) else None
            if up is None or k is None or k.changed:
                continue
            context = "mailbox:" + m
            try:
                # signed by the customer's pinned key only (§8.3): never unsigned, never by one of our own identities
                opened = self.lists.open_box(lst, context, unb64(up["wrappedKey"]))
                group_keys[m] = self._group_key(opened.verified_by(k.bundle, context))
            except Exception as x:  # noqa: BLE001 - this customer's card stays unavailable
                log.warning("A mailbox key does not open: %s", x)
        ids = sorted({g["p"] for g in group_keys.values()})
        views = {}
        if ids:
            got = self.t.post("/api/v2/views/read", {"ids": ids}).get("views")
            views = got if isinstance(got, dict) else {}
        out = []
        for e in ins:
            m = str(e.get("m"))
            if m not in upserts:
                continue  # the mailbox is gone: no longer a customer
            try:
                out.append(self._customer(e, group_keys.get(m), views))
            except Exception as x:  # noqa: BLE001 - one entry that does not check out: reported without its card
                log.warning("A customer is not readable: %s", x)
                dr = e.get("dr") if isinstance(e.get("dr"), dict) else {}
                out.append(Customer(_str(e.get("o")) or "", _str(e.get("c")), _str(dr.get("id")), _str(dr.get("ref")), [], None))
        return out

    def _customer(self, e: dict, g: dict | None, views: dict) -> Customer:
        contact = None
        view = views.get(g["p"]) if g else None
        if g and isinstance(view, dict) and not isinstance(view.get("keyVersion"), bool) and view.get("keyVersion") == g["kv"]:
            try:
                opened = from_json(aead_open(unb64(g["k"]), unb64(view["data"]), view_aad(g["p"], g["kv"])))
                contact = opened.get("c") if isinstance(opened, dict) and isinstance(opened.get("c"), dict) else None
                if contact is not None:
                    # what the caller gets can be encoded: a lone surrogate becomes U+FFFD
                    contact = well_formed(merge_aliases(contact, g.get("pa")))
                    # a card that cannot be walked or written (the withdrawal step, to_json) is unavailable, on its
                    # own (security review 2026-12-15, M7)
                    card_fingerprint(contact)
                    to_json(contact)
            except Exception as x:  # noqa: BLE001 - also RecursionError, UnicodeEncodeError
                contact = None
                log.warning("A view does not open: %s", type(x).__name__)
        dr = e.get("dr") if isinstance(e.get("dr"), dict) else {}
        c = Customer(str(e.get("o")), e.get("c"), dr.get("id"), dr.get("ref"), [], contact)
        for f in dr.get("f") or []:
            if not isinstance(f, dict):
                continue
            level = f.get("l", 0)
            fld = Field(str(f.get("t", "")), _str(f.get("e")), level if isinstance(level, int) and not isinstance(level, bool) else 0,
                        str(f.get("s", "")))
            try:
                now = self._clock() if self._clock is not None else None
                fld.verified = attestation_level(fld.type, c.entry(fld), self._verify_key(), c.user_id, now)
            except Exception:  # noqa: BLE001 - the key could not be had: nothing is marked
                fld.verified = 0
            c.fields.append(fld)
        return c


def _str(v) -> str | None:
    return v if isinstance(v, str) else None

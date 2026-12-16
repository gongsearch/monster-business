"""Hostile or broken input that must not stop a pull or lose a removal (security review 2026-12-13, B11 B12 B21 B22 B24).

    python3 -m unittest discover -s tests
"""
import copy
import hashlib
import json
import os
import tempfile
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from datetime import datetime, timezone

from monster_business import ApiError, FileMarks, MemoryMarks, MonsterBusiness, WebhookSeen, verify_webhook
from monster_business.crypto import (_XWING_LABEL, Identity, _frame, _parts, aead_open, aead_seal, b64, derive, from_json, hkdf,
                                     hmac_sha256, seal_box, to_json, unb64, view_aad)
from test_vectors import Stand, load

V = load("business-v1.json")
IDS = V["ids"]
COMPANY = Identity(bytes.fromhex(V["login"]["identitySeedHex"]))
AK = bytes.fromhex(V["login"]["accountKeyHex"])
FAR_FUTURE = 4102444800000


def seal_signed(sender: Identity, recipient_bundle: bytes, context: str, plaintext: bytes) -> bytes:
    """A signed box (PROTOCOL.md §3.4), as the apps write them."""
    framed = _frame(context, hashlib.sha256(recipient_bundle).digest(), plaintext)
    signature = (Ed25519PrivateKey.from_private_bytes(hkdf(sender.seed, "monster-ed25519-v1")).sign(framed)
                 + MLDSA65PrivateKey.from_seed_bytes(hkdf(sender.seed, "monster-mldsa65-v1")).sign(framed))
    xwing, _, _ = _parts(recipient_bundle)
    pk_m, pk_x = xwing[:1184], xwing[1184:]
    ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    ephemeral = X25519PrivateKey.generate()
    ct_x = ephemeral.public_key().public_bytes_raw()
    ss_x = ephemeral.exchange(X25519PublicKey.from_public_bytes(pk_x))
    secret = hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL).digest()
    label = ("monster-box-v1:" + context).encode("ascii")
    inner = b"\x01" + sender.fingerprint + signature + plaintext
    return b"\x01" + ct_m + ct_x + aead_seal(hkdf(secret, "monster-box-v1:" + context), inner, label)


class Hostile(Stand):
    """The stand-in server, with routes that fail on demand."""

    def __init__(self, state):
        super().__init__(state)
        self.fail = {}

    def post(self, path, body):
        if path in self.fail:
            raise self.fail[path]
        return super().post(path, body)


def list_of(server) -> dict:
    return json.loads(aead_open(derive(AK, "connections"), unb64(server.s["list"]["data"]), ("monster-list:" + IDS["company"]).encode()))


def put_list(server, lst) -> None:
    data = aead_seal(derive(AK, "connections"), to_json(lst), ("monster-list:" + IDS["company"]).encode())
    server.s["list"]["data"] = b64(data)


def with_carl(server, key_plaintext: bytes, signer=None, unsigned=False, mig=False):
    """Carl, a second customer whose mailbox key is key_plaintext (signed by Carl unless told otherwise)."""
    carl = Identity(os.urandom(32))
    carl_id = str(uuid.uuid4())
    m = str(uuid.uuid4())
    server.s["keys"][carl_id] = b64(carl.bundle)
    lst = list_of(server)
    lst["in"].append({"m": m, "o": carl_id, "c": "2026-12-13T11:00:00Z", "b": [lst["ab"][0]["id"]],
                      "dr": {"id": "rq_carlcarlcarl1", "ref": "K-1003", "f": [{"t": "name", "e": "n", "l": 0, "s": "ok"}]}})
    if mig:
        lst["mig"] = {m: 1}
    put_list(server, lst)
    context = "mailbox:" + m
    if unsigned:
        wrapped = seal_box(COMPANY.bundle, context, key_plaintext)
    else:
        wrapped = seal_signed(signer or carl, COMPANY.bundle, context, key_plaintext)
    server.s["mailboxes"][m] = {"mailbox": m, "wrappedKey": b64(wrapped), "keyVersion": 1, "viewVersion": 1, "updated": "2026-12-13T11:00:01Z"}
    return carl, carl_id


def carl_view(server, kv=1):
    """A real view for Carl, so only the key decides whether his card opens."""
    k = os.urandom(32)
    view_id = str(uuid.uuid4())
    data = aead_seal(k, to_json({"c": {"n": {"g": "Carl"}}, "v": 1}), view_aad(view_id, kv))
    server.s["views"][view_id] = {"data": b64(data), "keyVersion": kv, "version": 1}
    return k, view_id


def pull(server, confirm=True):
    with MonsterBusiness.login(V["scenario"]["apiKey"], transport=server, marks=MemoryMarks()) as monster:
        return (monster.pull() if confirm else monster.pull(confirm=False)).to_json()


class StateSurvivesARestartByDefault(unittest.TestCase):
    def test_default_marks_are_files_in_the_state_directory(self):
        with tempfile.TemporaryDirectory() as d:
            old = os.environ.get("MONSTER_STATE_DIR")
            os.environ["MONSTER_STATE_DIR"] = d
            try:
                with MonsterBusiness.login(V["scenario"]["apiKey"], transport=Stand(V["scenario"]["server"])) as monster:
                    self.assertIsInstance(monster.lists.marks, FileMarks)
                    self.assertIs(monster.withdrawal_state, monster.lists.marks)
                    self.assertEqual(os.path.dirname(monster.withdrawal_state.state_path), d)
            finally:
                if old is None:
                    del os.environ["MONSTER_STATE_DIR"]
                else:
                    os.environ["MONSTER_STATE_DIR"] = old


class OneCustomerCannotStopAPull(unittest.TestCase):
    """B12: a customer whose data do not check out is reported without a card; the others and the removals come."""

    def _check(self, got, carl_id):
        self.assertEqual(["K-1002"], [r["ref"] for r in got["removed"]])
        by_id = {c["userId"]: c for c in got["customers"]}
        self.assertIsNotNone(by_id[IDS["anna"]]["contact"])
        self.assertIn(carl_id, by_id)
        self.assertIsNone(by_id[carl_id]["contact"])
        self.assertEqual("K-1003", by_id[carl_id]["ref"])

    def test_mailbox_key_without_view_id(self):
        server = Hostile(V["scenario"]["server"])
        k, _ = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1}))
        self._check(pull(server), carl_id)

    def test_mailbox_key_view_id_not_a_string(self):
        server = Hostile(V["scenario"]["server"])
        k, _ = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": 5}))
        self._check(pull(server), carl_id)

    def test_mailbox_key_infinite_version(self):
        server = Hostile(V["scenario"]["server"])
        k, view_id = carl_view(server)
        raw = ('{"k":"%s","kv":1e400,"p":"%s"}' % (b64(k), view_id)).encode()
        _, carl_id = with_carl(server, raw)
        self._check(pull(server), carl_id)

    def test_mailbox_key_not_an_object(self):
        server = Hostile(V["scenario"]["server"])
        _, carl_id = with_carl(server, b'["k"]')
        self._check(pull(server), carl_id)

    def test_mailbox_key_pa_not_an_object(self):
        server = Hostile(V["scenario"]["server"])
        k, view_id = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": view_id, "pa": [1]}))
        self._check(pull(server), carl_id)

    def test_view_with_infinite_number(self):
        server = Hostile(V["scenario"]["server"])
        k = os.urandom(32)
        view_id = str(uuid.uuid4())
        server.s["views"][view_id] = {"data": b64(aead_seal(k, b'{"c":{"n":{"g":"Carl"}},"v":1e400}', view_aad(view_id, 1))),
                                      "keyVersion": 1, "version": 1}
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": view_id}))
        self._check(pull(server), carl_id)

    def test_a_good_key_opens(self):
        server = Hostile(V["scenario"]["server"])
        k, view_id = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": view_id}))
        got = pull(server)
        self.assertEqual({"n": {"g": "Carl"}}, {c["userId"]: c for c in got["customers"]}[carl_id]["contact"])

    def test_event_with_infinite_time(self):
        """Python read 1e400 as infinity, took the event as fresh and then failed on it in every pull."""
        server = Hostile(V["scenario"]["server"])
        carl = Identity(os.urandom(32))
        carl_id = str(uuid.uuid4())
        server.s["keys"][carl_id] = b64(carl.bundle)
        event = ('{"c":"2026-12-13T11:00:00Z","f":"%s","i":"inf-event-1","m":"%s","o":"%s","t":1e400,"type":"shared"}'
                 % (carl_id, uuid.uuid4(), carl_id)).encode()
        box = seal_signed(carl, COMPANY.bundle, "inbox:" + IDS["company"], event)
        server.s["inbox"].append({"id": "inf", "data": b64(box)})
        got = pull(server)
        self.assertEqual(["K-1002"], [r["ref"] for r in got["removed"]])
        self.assertNotIn(carl_id, [c["userId"] for c in got["customers"]])
        self.assertIn("inf", server.applied)
        self.assertEqual([], server.s["inbox"])

    def test_json_refuses_non_finite_numbers(self):
        for raw in (b'{"t":1e400}', b'{"t":-1e400}', b'{"t":NaN}', b'{"t":Infinity}'):
            with self.assertRaises(ValueError):
                from_json(raw)
        with self.assertRaises(ValueError):
            to_json({"t": float("inf")})


class OnlyTheCustomerSignsAMailboxKey(unittest.TestCase):
    """B21 (§8.3): a mailbox key counts only if signed by the customer's pinned key."""

    def test_signed_by_the_company_itself(self):
        server = Hostile(V["scenario"]["server"])
        k, view_id = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": view_id}), signer=COMPANY)
        self.assertIsNone({c["userId"]: c for c in pull(server)["customers"]}[carl_id]["contact"])

    def test_unsigned_even_when_converted(self):
        server = Hostile(V["scenario"]["server"])
        k, view_id = carl_view(server)
        _, carl_id = with_carl(server, to_json({"k": b64(k), "kv": 1, "p": view_id}), unsigned=True, mig=True)
        self.assertIsNone({c["userId"]: c for c in pull(server)["customers"]}[carl_id]["contact"])


class RemovalsAreNotLost(unittest.TestCase):
    """B11: a notice is confirmed (and dropped) only after the pull succeeded; until then it comes again."""

    def test_error_after_the_notices(self):
        server = Hostile(V["scenario"]["server"])
        server.fail["/api/v2/views/read"] = ApiError(402, "credit_low")
        with self.assertRaises(ApiError):
            pull(server)
        self.assertEqual([], server.consents)
        self.assertEqual(1, len(list_of(server)["nts"]))
        del server.fail["/api/v2/views/read"]
        got = pull(server)
        self.assertEqual(["K-1002"], [r["ref"] for r in got["removed"]])
        self.assertEqual(1, len(server.consents))
        self.assertEqual([], list_of(server)["nts"])

    def test_confirmation_fails(self):
        server = Hostile(V["scenario"]["server"])
        server.fail["/api/v2/consent/add"] = ApiError(500, "internal")
        got = pull(server)
        self.assertEqual(["K-1002"], [r["ref"] for r in got["removed"]])
        self.assertEqual(1, len(list_of(server)["nts"]))
        del server.fail["/api/v2/consent/add"]
        self.assertEqual(["K-1002"], [r["ref"] for r in pull(server)["removed"]])
        self.assertEqual([], pull(server)["removed"])

    def test_confirm_later(self):
        server = Hostile(V["scenario"]["server"])
        with MonsterBusiness.login(V["scenario"]["apiKey"], transport=server, marks=MemoryMarks()) as monster:
            first = monster.pull(confirm=False)
            self.assertEqual(["K-1002"], [r.ref for r in first.removed])
            self.assertEqual([], server.consents)
            self.assertEqual(["K-1002"], [r.ref for r in monster.pull(confirm=False).removed])
            done = monster.confirm_removed(first.removed)
            self.assertEqual(["K-1002"], [r.ref for r in done])
            self.assertEqual(1, len(server.consents))
            self.assertEqual([], monster.pull(confirm=False).removed)
            self.assertEqual([], monster.confirm_removed(first.removed))
        self.assertNotIn("mailbox", first.to_json()["removed"][0])


class Webhook(unittest.TestCase):
    """B24: a malformed signature header is just wrong."""

    def test_non_ascii_signature(self):
        body = b'{"type":"update","at":"2026-12-13T10:15:02Z"}'
        good = hmac_sha256(b"s3cret", body).hex()
        for sig in ("ä" * 64, good[:-1] + "ä", "\udcff" * 64, "", " "):
            self.assertFalse(verify_webhook("s3cret", body, sig))
        self.assertFalse(verify_webhook("s3cret", body, None))
        self.assertFalse(verify_webhook("s3cret", body, b"bytes"))


class Marks(unittest.TestCase):
    """B22 (the same rule as the Java library): only a missing file is empty; a damaged one fails closed."""

    def test_missing_damaged(self):
        with tempfile.TemporaryDirectory() as d:
            marks = FileMarks(d)
            self.assertIsNone(marks.get("a"))
            marks.put("a", 7)
            self.assertEqual(7, FileMarks(d).get("a"))
            for damaged in ("{", "[]", "\x00"):
                with open(os.path.join(d, "list-marks.json"), "w", encoding="utf-8") as f:
                    f.write(damaged)
                with self.assertRaises(ValueError):
                    marks.get("a")
                with self.assertRaises(ValueError):
                    marks.put("b", 1)

    def test_withdrawn_state(self):
        """The state for withdrawn values (§8.1): its own file, mode 600, per account; a damaged one fails closed."""
        with tempfile.TemporaryDirectory() as d:
            marks = FileMarks(d)
            self.assertIsNone(marks.load_withdrawals("company"))
            marks.save_withdrawals("company", {"cust": {"m": ["m1"]}})
            marks.save_withdrawals("other", {})
            marks.put("a", 7)
            path = os.path.join(d, "withdrawn-state.json")
            self.assertEqual(0o600, os.stat(path).st_mode & 0o777)
            self.assertEqual({"cust": {"m": ["m1"]}}, FileMarks(d).load_withdrawals("company"))
            self.assertEqual(["list-marks.json", "withdrawn-state.json"], sorted(os.listdir(d)))
            for damaged in ("{", "[]", "\x00"):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(damaged)
                with self.assertRaises(ValueError):
                    marks.load_withdrawals("company")
                with self.assertRaises(ValueError):
                    marks.save_withdrawals("company", {})
            self.assertEqual(7, marks.get("a"))

    def test_state_directory_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            FileMarks(os.path.join(d, "state"))
            self.assertEqual(0o700, os.stat(os.path.join(d, "state")).st_mode & 0o777)


class WebhookOnceAndNeverUnsigned(unittest.TestCase):
    """Security review 2026-12-15, M19: an empty secret is refused; WebhookSeen takes each signed call once."""

    def _call(self):
        body = json.dumps({"type": "update", "at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "n": os.urandom(4).hex()}).encode()
        return body, hmac_sha256(b"s3cret", body).hex()

    def test_empty_secret(self):
        body = b'{"type":"update","at":"2026-12-15T10:00:00Z"}'
        with self.assertRaises(ValueError):
            verify_webhook("", body, hmac_sha256(b"", body).hex())
        with self.assertRaises(ValueError):
            WebhookSeen().verify("", body, hmac_sha256(b"", body).hex())

    def test_each_call_once(self):
        seen = WebhookSeen()
        body, sig = self._call()
        self.assertTrue(seen.verify("s3cret", body, sig))
        self.assertFalse(seen.verify("s3cret", body, sig))  # the replay
        self.assertTrue(verify_webhook("s3cret", body, sig))  # the plain check still takes it
        other, other_sig = self._call()
        self.assertTrue(seen.verify("s3cret", other, other_sig))
        self.assertFalse(seen.verify("s3cret", other, sig))  # a wrong signature is not remembered either

    def test_bounded(self):
        seen = WebhookSeen(max_entries=3)
        for _ in range(10):
            body, sig = self._call()
            self.assertTrue(seen.verify("s3cret", body, sig))
        self.assertLessEqual(len(seen._seen), 3)


if __name__ == "__main__":
    unittest.main()

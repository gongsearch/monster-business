"""The package against the test vectors of PROTOCOL.md (../vectors) and the cases they do not cover yet.

    python3 -m unittest discover -s tests
"""
import copy
import json
import os
import unittest
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from monster_business import ApiError, MemoryMarks, MonsterBusiness, SecurityError, next_state, state_key, verify_webhook, withdrawn
from monster_business.client import merge_aliases
from monster_business.crypto import (Identity, aead_open, attestation_level, b64, b64url, derive, domain_key, fingerprint, hkdf, match_key,
                                     norm, unb64, vf_hash)
from monster_business.lists import Lists

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "..", "vectors")


def load(name):
    with open(os.path.join(VECTORS, name), encoding="utf-8") as f:
        return json.load(f)


class Stand:
    """The stand-in server of PROTOCOL.md §10."""

    def __init__(self, state):
        self.s = copy.deepcopy(state)
        self.s.setdefault("rot", {})
        self.consents, self.applied, self.calls = [], [], []

    def post(self, path, body):
        self.calls.append(path)
        s = self.s
        if path == "/api/b/v1/login":
            return s["login"]
        if path == "/api/account/logout":
            return {}
        if path == "/api/v2/account/data":
            return s["accountData"]
        if path == "/api/v2/list/get":
            return {"data": s["list"]["data"], "version": s["list"]["version"], "inbox": copy.deepcopy(s["inbox"])}
        if path == "/api/v2/list/put":
            if body["version"] != s["list"]["version"]:
                return {"rc": 5, "version": s["list"]["version"]}
            s["list"] = {"data": body["data"], "version": s["list"]["version"] + 1}
            s["inbox"] = [e for e in s["inbox"] if e["id"] not in body["applied"]]
            self.applied += body["applied"]
            return {"rc": 0, "version": s["list"]["version"]}
        if path == "/api/v2/keys":
            return {"keys": {i: s["keys"][i] for i in body["ids"] if i in s["keys"]},
                    "rot": {i: s["rot"][i] for i in body["ids"] if i in s["rot"]}, "gone": []}
        if path == "/api/v2/sync":
            return {"upserts": [s["mailboxes"][x["m"]] for x in body["mailboxes"] if x["m"] in s["mailboxes"]],
                    "deletes": [], "retry": [], "cursor": "c1", "full": True}
        if path == "/api/v2/views/read":
            return {"views": {i: s["views"][i] for i in body["ids"] if i in s["views"]}}
        if path == "/api/v2/consent/add":
            self.consents.append(body)
            return {}
        raise AssertionError("not a route of a company client: " + path)

    def get(self, path):
        if path.startswith("/api/business/request?id="):  # whose data request it is (PROTOCOL.md §5.3)
            found = self.s.get("requests", {}).get(path.split("=", 1)[1])
            if found is None:
                raise ApiError(404, "data_request_not_found")
            return json.dumps(found).encode()
        assert path == "/api/verify/key"
        return json.dumps(self.s["verifyKey"]).encode()


def at(text):
    """The aware datetime of an ISO time ending in Z."""
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def canonical(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class VectorsTest(unittest.TestCase):
    v = load("business-v1.json")

    def test_match_keys(self):
        m = load("match-keys.json")
        for raw, want in m["norm"]:
            self.assertEqual(want, norm(raw), raw)
        for (g, f), want in m["name"]:
            self.assertEqual(want, match_key("name", {"g": g, "f": f}))
        for (s, pc, c), want in m["address"]:
            self.assertEqual(want, match_key("address", {"s": s, "pc": pc, "c": c}))
        for raw, want in m["mail"]:
            self.assertEqual(want, match_key("mail", {"a": raw}))
        for h in m["hash"]:
            self.assertEqual(h["h"], vf_hash(h["t"], h["salt"], h["key"]))

    def test_identity(self):
        lg = self.v["login"]
        me = Identity(bytes.fromhex(lg["identitySeedHex"]))
        self.assertEqual(lg["xwingSeedHex"], hkdf(me.seed, "monster-xwing-v1").hex())
        self.assertEqual(lg["response"]["publicKey"], b64(me.bundle))
        self.assertEqual(lg["fingerprintUrl"], b64url(me.fingerprint))

    def test_attestation(self):
        a = self.v["attestation"]
        key = unb64(a["key"]["bundle"])

        def entry(x):
            return {"a": a["value"], "vf": [{"st": x["st"], "sg": x["sg"], "s": x["s"]}]}
        self.assertEqual(2, json.loads(a["st"])["v"])
        self.assertEqual(a["level"], attestation_level("mail", entry(a), key, a["user"]))
        self.assertEqual(0, attestation_level("mail", dict(entry(a), a="other@example.org"), key, a["user"]))
        self.assertEqual(0, attestation_level("name", entry(a), key, a["user"]))
        for x in a["notAccepted"]:
            self.assertEqual(0, attestation_level("mail", entry(x), key, x["user"]), x["why"])

    def test_maildomain(self):
        """Individual addresses: a maildomain attestation holds for any address at its domain, for 366 days."""
        a = self.v["attestation"]
        md = a["maildomain"]
        key = unb64(a["key"]["bundle"])
        now = at(md["now"])
        for raw, want in md["matchKeys"]:
            self.assertEqual(want, domain_key(raw), raw)
        self.assertEqual(md["matchKey"], domain_key(md["value"]))
        self.assertEqual(md["user"], json.loads(md["attestation"]["st"])["u"])
        self.assertEqual(json.loads(md["attestation"]["st"])["h"], vf_hash("maildomain", md["attestation"]["s"], md["matchKey"]))

        def entry(value, x):
            return {"a": value, "vf": [x]}
        self.assertEqual(md["level"], attestation_level("mail", entry(md["value"], md["attestation"]), key, md["user"], now))
        self.assertEqual(0, attestation_level("name", entry(md["value"], md["attestation"]), key, md["user"], now))
        self.assertEqual(0, attestation_level("mail", entry(md["value"], md["attestation"]), key, md["user"], now + timedelta(days=366)))
        for x in md["notAccepted"]:
            self.assertEqual(0, attestation_level("mail", entry(x["value"], x["attestation"]), key, x["user"], now), x["why"])

    def test_merge_aliases(self):
        vf = [{"st": "{}", "sg": "x", "s": "y"}]
        card = {"m": [{"id": "m1", "t": "Work", "al": 1}, {"id": "m2", "t": "Home", "al": 1},
                      {"id": "m3", "t": "Other", "a": "real@example.org"}, {"id": "m4", "al": 1}, {"id": "m5", "al": True}]}
        pa = {"m1": {"a": "acme.k7q2m9ab@example.org", "vf": vf}, "m3": {"a": "not-used@example.org"}, "m4": {"vf": vf}}
        got = merge_aliases(card, pa)["m"]
        self.assertEqual(["m1", "m3", "m5"], [e["id"] for e in got])
        self.assertEqual({"id": "m1", "t": "Work", "al": 1, "a": "acme.k7q2m9ab@example.org", "vf": vf}, got[0])
        self.assertEqual("real@example.org", got[1]["a"])
        self.assertEqual([], merge_aliases({"m": [{"id": "m1", "al": 1}]}, None)["m"])

    def test_negative(self):
        me = Identity(bytes.fromhex(self.v["login"]["identitySeedHex"]))
        anna = unb64(self.v["scenario"]["server"]["keys"][self.v["ids"]["anna"]])
        n = self.v["negative"]
        forged = me.open_box(self.v["inboxEvent"]["context"], unb64(n["forgedInboxEvent"]["data"]))
        with self.assertRaises(SecurityError):
            forged.verified_by(anna, self.v["inboxEvent"]["context"])
        with self.assertRaises(Exception):
            me.open_box(n["wrongContext"]["context"], unb64(n["wrongContext"]["data"]))

    def test_webhook(self):
        w = self.v["webhook"]
        self.assertFalse(verify_webhook(w["secret"], w["body"].encode(), w["signature"]))  # from 2026: too old now
        self.assertTrue(verify_webhook(w["secret"], w["body"].encode(), w["signature"], max_age=timedelta(days=36500)))
        n = self.v["negative"]["webhook"]
        self.assertFalse(verify_webhook(w["secret"], n["body"].encode(), n["signature"], max_age=timedelta(days=36500)))
        from monster_business.crypto import hmac_sha256
        body = json.dumps({"type": "update", "at": datetime.now(timezone.utc).isoformat()}).encode()
        self.assertTrue(verify_webhook("s3cret", body, hmac_sha256(b"s3cret", body).hex()))

    def test_scenario(self):
        sc = self.v["scenario"]
        server = Stand(sc["server"])
        with MonsterBusiness.login(sc["apiKey"], transport=server, marks=MemoryMarks(), attestation_keys=[sc["server"]["verifyKey"]["fp"]],
                                   clock=lambda: at(sc["now"])) as monster:
            pull = monster.pull().to_json()
            ak = monster._ak
        want = sc["expect"]
        self.assertEqual(canonical(want["pull"]["customers"]), canonical(pull["customers"]))
        self.assertEqual(want["pull"]["removed"], [{"userId": r["userId"], "ref": r["ref"]} for r in pull["removed"]])
        self.assertEqual([], pull["withdrawn"])  # a first pull: nothing to compare with (§8.1)
        self.assertEqual(sorted(want["inboxApplied"]), sorted(server.applied))
        self.assertEqual([], server.s["inbox"])
        self.assertEqual([(c["user"], c["counterpart"], c["action"]) for c in want["consent"]],
                         [(c["user"], c["counterpart"], c["action"]) for c in server.consents])
        # the consent box opens for Ben and names the company
        ben = Identity(bytes.fromhex(self.v["consentName"]["recipientSeedHex"]))
        opened = ben.open_box("consent:" + self.v["ids"]["ben"], unb64(server.consents[0]["name"]))
        self.assertFalse(opened.signed)
        self.assertEqual(want["consent"][0]["name"], json.loads(opened.plaintext))
        company = self.v["ids"]["company"]
        final = json.loads(aead_open(derive(ak, "connections"), unb64(server.s["list"]["data"]), ("monster-list:" + company).encode()))
        wl = want["list"]
        self.assertEqual(canonical(wl["in"]), canonical(final["in"]))
        self.assertEqual(wl["nts"], final.get("nts", []))
        self.assertEqual(wl["fps"], final["fps"])
        self.assertEqual(sorted(wl["ev"]), sorted(final["ev"]))
        self.assertEqual(wl["x-web"], final["x-web"])
        self.assertIn("/api/account/logout", server.calls)

    def test_withdrawn(self):
        """Withdrawn values (§8.1): the pure comparison of a state and a pull's result, and the next state."""
        for case in self.v["withdrawn"]["cases"]:
            self.assertEqual(case["expect"], withdrawn(case["previous"], case["current"]), case["name"])
            self.assertEqual(canonical(case["next"]), canonical(next_state(case["previous"], case["current"])), case["name"])

    def test_withdrawn_keyed(self):
        """The keyed state (§8.1): hashes under the state key, kept as vk; a state of the earlier form once more."""
        section = self.v["withdrawnKeyed"]
        key = state_key(bytes.fromhex(section["accountKeyHex"]))
        self.assertEqual(section["stateKeyHex"], key.hex())
        for case in section["cases"]:
            self.assertEqual(case["expect"], withdrawn(case["previous"], case["current"], key), case["name"])
            self.assertEqual(canonical(case["next"]), canonical(next_state(case["previous"], case["current"], key)), case["name"])

    def test_withdrawn_in_a_pull(self):
        """The first pull reports none and stores the state; a state holding an entry the card no longer has reports it,
        again with each pull(confirm=False) until confirm_removed(pull) saves the state."""
        sc = self.v["scenario"]
        server = Stand(sc["server"])
        marks = MemoryMarks()
        with MonsterBusiness.login(sc["apiKey"], transport=server, marks=marks, attestation_keys=[sc["server"]["verifyKey"]["fp"]],
                                   clock=lambda: at(sc["now"])) as monster:
            first = monster.pull()
            self.assertEqual([], first.withdrawn)
            state = marks.load_withdrawals(monster.user_id)
            self.assertEqual(len([c for c in first.customers if c.contact is not None]), len(state))
            anna = self.v["ids"]["anna"]
            state[anna]["m"].append("m9")
            marks.save_withdrawals(monster.user_id, state)
            second = monster.pull(confirm=False)
            self.assertEqual([(anna, "m", "m9", "removed")], [(w["userId"], w["kind"], w["id"], w["reason"]) for w in second.withdrawn])
            self.assertEqual(second.withdrawn, second.to_json()["withdrawn"])
            self.assertEqual(1, len(monster.pull(confirm=False).withdrawn))  # not confirmed: it comes again
            monster.confirm_removed(second)
            self.assertEqual([], monster.pull(confirm=False).withdrawn)

    def test_attestation_key_is_pinned(self):
        """The stand-in's key is the vectors' own, not a pinned one: nothing is verified, the pull goes on (B19)."""
        sc = self.v["scenario"]
        with MonsterBusiness.login(sc["apiKey"], transport=Stand(sc["server"]), marks=MemoryMarks()) as monster:
            pull = monster.pull().to_json()
        anna = next(c for c in pull["customers"] if c["userId"] == self.v["ids"]["anna"])
        self.assertIsNotNone(anna["contact"])
        self.assertEqual([0, 0, 0], [f["verified"] for f in anna["fields"]])

    def test_attestation_pins(self):
        from monster_business.client import ATTESTATION_KEY, DEVELOPMENT_ATTESTATION_KEY, attestation_keys_for
        if os.environ.get("MONSTER_ATTESTATION_FP"):
            self.skipTest("MONSTER_ATTESTATION_FP is set")
        self.assertEqual([ATTESTATION_KEY], attestation_keys_for("https://mycontact.monster"))
        self.assertEqual([ATTESTATION_KEY], attestation_keys_for("https://localhost.example.org"))
        self.assertEqual([ATTESTATION_KEY, DEVELOPMENT_ATTESTATION_KEY], attestation_keys_for("http://127.0.0.1:8090"))
        os.environ["MONSTER_ATTESTATION_FP"] = "a=, b="
        try:
            self.assertEqual(["a=", "b="], attestation_keys_for("https://mycontact.monster"))
        finally:
            del os.environ["MONSTER_ATTESTATION_FP"]

    def test_second_pull_is_quiet(self):
        sc = self.v["scenario"]
        server = Stand(sc["server"])
        marks = MemoryMarks()
        with MonsterBusiness.login(sc["apiKey"], transport=server, marks=marks) as monster:
            monster.pull()
            again = monster.pull().to_json()
        self.assertEqual([], again["removed"])
        self.assertEqual(len(sc["expect"]["pull"]["customers"]), len(again["customers"]))
        self.assertEqual(1, len(server.consents))

    def test_rollback_is_refused(self):
        sc = self.v["scenario"]
        server = Stand(sc["server"])
        old = copy.deepcopy(server.s["list"])
        marks = MemoryMarks()
        with MonsterBusiness.login(sc["apiKey"], transport=server, marks=marks) as monster:
            monster.pull()
            server.s["list"] = {"data": old["data"], "version": server.s["list"]["version"]}  # the server hands out the old list
            with self.assertRaises(SecurityError):
                monster.pull()
            server.s["list"] = {"data": None, "version": server.s["list"]["version"]}
            with self.assertRaises(SecurityError):
                monster.pull()


class KeyChangeTest(unittest.TestCase):
    """Rotation statements (§5.4), which the vectors do not cover yet."""
    v = load("business-v1.json")

    @staticmethod
    def _sign(seed: bytes, context: str, recipient_fp: bytes, message: bytes) -> bytes:
        from monster_business.crypto import _frame
        framed = _frame(context, recipient_fp, message)
        ed = Ed25519PrivateKey.from_private_bytes(hkdf(seed, "monster-ed25519-v1")).sign(framed)
        ml = MLDSA65PrivateKey.from_seed_bytes(hkdf(seed, "monster-mldsa65-v1")).sign(framed)
        return ed + ml

    def _pull(self, rot_for_ben):
        """Ben's key changed after he was pinned; the scenario's inbox has his removal, signed with the old key."""
        sc = self.v["scenario"]
        server = Stand(sc["server"])
        ids = self.v["ids"]
        old_seed = bytes.fromhex(self.v["consentName"]["recipientSeedHex"])
        new = Identity(os.urandom(32))
        server.s["keys"][ids["ben"]] = b64(new.bundle)
        if rot_for_ben is not None:
            server.s["rot"][ids["ben"]] = rot_for_ben(old_seed, new)
        with MonsterBusiness.login(sc["apiKey"], transport=server, marks=MemoryMarks()) as monster:
            pull = monster.pull().to_json()
            ak = monster._ak
        final = json.loads(aead_open(derive(ak, "connections"), unb64(server.s["list"]["data"]), ("monster-list:" + ids["company"]).encode()))
        return server, pull, final, new

    def test_changed_key_waits(self):
        server, pull, final, _ = self._pull(None)
        ids = self.v["ids"]
        # the removal is signed by Ben's old key, but his key changed without a statement: it waits in the inbox
        self.assertEqual(1, len(server.s["inbox"]))
        self.assertEqual([], pull["removed"])
        self.assertEqual(self.v["scenario"]["expect"]["list"]["fps"][ids["ben"]], final["fps"][ids["ben"]])
        self.assertTrue(any(e["o"] == ids["ben"] for e in final["in"]))

    def test_rotation_is_followed(self):
        def statement(old_seed, new):
            old = Identity(old_seed)
            return [b64(old.bundle + self._sign(old_seed, "rotate", old.fingerprint, new.bundle))]
        server, pull, final, new = self._pull(statement)
        ids = self.v["ids"]
        self.assertEqual(b64url(new.fingerprint), final["fps"][ids["ben"]])
        self.assertEqual(1, final["rtd"][ids["ben"]])
        # the removal was signed with the old key: after the re-pin it no longer verifies and is dropped
        self.assertEqual([], server.s["inbox"])

    def test_forged_rotation_is_refused(self):
        def statement(old_seed, new):
            old = Identity(old_seed)
            other = os.urandom(32)  # signed by someone else, not by Ben's old key
            return [b64(old.bundle + self._sign(other, "rotate", old.fingerprint, new.bundle))]
        server, pull, final, _ = self._pull(statement)
        ids = self.v["ids"]
        self.assertNotIn(ids["ben"], final.get("rtd", {}))
        self.assertEqual(1, len(server.s["inbox"]))


class LoginTest(unittest.TestCase):
    v = load("business-v1.json")

    def test_not_a_key(self):
        with self.assertRaises(ValueError):
            MonsterBusiness.login("mcm_short.x", transport=Stand(self.v["scenario"]["server"]))

    def test_foreign_public_key(self):
        server = Stand(self.v["scenario"]["server"])
        server.s["login"] = dict(server.s["login"], publicKey=b64(Identity(os.urandom(32)).bundle))
        with self.assertRaises(SecurityError):
            MonsterBusiness.login(self.v["scenario"]["apiKey"], transport=server, marks=MemoryMarks())

    def test_https_only(self):
        from monster_business.http import Transport
        with self.assertRaises(ValueError):
            Transport("http://example.org")
        Transport("http://127.0.0.1:8090")

    def test_api_error(self):
        e = ApiError(402, "credit_low", {"error": "credit_low"})
        self.assertEqual((402, "credit_low"), (e.status, e.error))


if __name__ == "__main__":
    unittest.main()

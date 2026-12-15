"""Public keys in a card (PROTOCOL.md §8.2): ../vectors/pgp-vectors.json (a copy of the API's dev/pgp-vectors.json)
against monster_business.keys and monster_business.cryptopolicy.

    python3 -m unittest discover -s tests
"""
import base64
import copy
import json
import os
import unittest

from monster_business import cryptopolicy, keys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "..", "vectors")

with open(os.path.join(VECTORS, "pgp-vectors.json"), encoding="utf-8") as f:
    V = json.load(f)
NOW = V["now"]


def value(c):
    return base64.b64decode(c["inputB64"]) if "inputB64" in c else c["input"]


def part(k):
    return {"alg": k.alg, "bits": k.bits, "curve": k.curve}


def facts(f):
    return {"kind": f.kind, "keyVersion": f.key_version, "hash": f.hash, "validityDays": f.validity_days,
            "expires": f.expires, "postQuantum": f.post_quantum, "keys": [part(k) for k in f.keys]}


def verdict(r):
    return {"level": r.level, "reasons": [x.reason for x in r.reasons]}


class PublicKeysTest(unittest.TestCase):
    def test_openpgp(self):
        policy = cryptopolicy.built_in()
        self.assertEqual(V["policyVersion"], policy["version"])
        for c in V["openpgp"]:
            with self.subTest(c["name"]):
                if "refused" in c:
                    with self.assertRaises(keys.PublicKeyError) as e:
                        keys.read_openpgp(value(c), c.get("fp") or "")
                    self.assertEqual(c["refused"], e.exception.reason)
                    continue
                r = keys.read_openpgp(value(c), c.get("fp") or "")
                x = c["expect"]
                k = r.key
                self.assertEqual(x["fp"], r.fp)
                self.assertEqual(x["ky"], r.ky)
                self.assertEqual(x["version"], k.version)
                self.assertEqual(x["created"], k.created)
                self.assertEqual(x["expires"], k.expires)
                self.assertEqual(x["userIds"], k.user_ids)
                self.assertEqual(x["mails"], k.mails)
                self.assertEqual(x["alg"], k.primary.alg)
                self.assertEqual(x["name"], k.primary.name)
                self.assertEqual(x["hash"], k.hash)
                self.assertEqual(x["subkeys"], [{"version": s.version, "created": s.created, "alg": s.part.alg, "name": s.part.name,
                                                 "bits": s.part.bits, "curve": s.part.curve, "pq": s.part.pq, "fp": s.fp}
                                                for s in k.subkeys])
                f = cryptopolicy.key_facts(k)
                self.assertEqual(x["facts"], facts(f))
                self.assertEqual(x["policy"], verdict(cryptopolicy.evaluate(policy, f, NOW)))
                # K8: only verified self-signatures count; a revoked key is shown as revoked, worse than insecure
                self.assertEqual(x.get("shown", x["policy"]), verdict(cryptopolicy.key_verdict(policy, k, NOW)))
                self.assertEqual(x.get("revoked", False), k.revoked)
                self.assertEqual(x.get("unchecked", False), k.unchecked)
                self.assertEqual(x.get("expiryConfirmed", True), k.expiry_confirmed)
                # the stored form reads again to the same key (K10)
                self.assertEqual(r.ky, keys.read_openpgp(r.ky).ky)
                entry = {"t": keys.OPENPGP, "fp": r.fp, "ky": r.ky}
                self.assertEqual(x["warnings"], [w.key for w in keys.warnings(entry, None, NOW)])

    def test_smime(self):
        policy = cryptopolicy.built_in()
        for c in V["smime"]:
            with self.subTest(c["name"]):
                if "refused" in c:
                    with self.assertRaises(keys.PublicKeyError) as e:
                        keys.read_certificate(value(c), c.get("fp") or "")
                    self.assertEqual(c["refused"], e.exception.reason)
                    continue
                r = keys.read_certificate(value(c), c.get("fp") or "")
                x = c["expect"]
                cert = r.cert
                self.assertEqual(x["fp"], r.fp)
                self.assertEqual(x["ky"], r.ky)
                self.assertEqual(x["subject"], {"CN": cert.subject_cn, "O": cert.subject_o})
                self.assertEqual(x["issuer"], {"CN": cert.issuer_cn, "O": cert.issuer_o})
                self.assertEqual(x["mails"], cert.mails)
                self.assertEqual(x["notBefore"], cert.not_before)
                self.assertEqual(x["notAfter"], cert.not_after)
                self.assertEqual(x["validityDays"], cert.validity_days)
                self.assertEqual(x["forMail"], cert.for_mail)
                self.assertEqual(x["selfSigned"], cert.self_signed)
                self.assertEqual(x["alg"], cert.key.alg)
                self.assertEqual(x["name"], cert.key.name)
                self.assertEqual(x["hash"], cert.hash)
                f = cryptopolicy.cert_facts(cert)
                self.assertEqual(x["facts"], facts(f))
                self.assertEqual(x["policy"], verdict(cryptopolicy.evaluate(policy, f, NOW)))
                entry = {"t": keys.SMIME, "fp": r.fp, "ky": r.ky}
                self.assertEqual(x["warnings"], [w.key for w in keys.warnings(entry, None, NOW)])

    def test_evaluator(self):
        for c in V["evaluator"]:
            with self.subTest(c["name"]):
                f = c["facts"]
                parts = [keys.KeyPart(k["alg"], k["alg"], k.get("bits"), k.get("curve"), False) for k in f["keys"]]
                facts_ = cryptopolicy.Facts(f["kind"], f.get("keyVersion"), f.get("hash"), f.get("validityDays"), f.get("expires"),
                                            f["postQuantum"], parts)
                r = cryptopolicy.evaluate({"rules": c["rules"]}, facts_, NOW)
                out = {"level": r.level, "reasons": [{"level": x.level, "reason": x.reason, "source": x.source} for x in r.reasons]}
                self.assertEqual(c["expect"], out)

    def test_profiles(self):
        """Only the list pk of each case (the rest of a card is the customer's client's business): refused or normalised."""
        for c in V["profiles"]:
            with self.subTest(c["name"]):
                p = {"pk": copy.deepcopy(c["in"].get("pk", []))}
                ok = keys.valid_keys(p)
                if c.get("refused"):
                    self.assertFalse(ok)
                    continue
                self.assertTrue(ok)
                self.assertEqual(c["out"].get("pk", []), p["pk"])

    def test_problems_and_names(self):
        self.assertEqual(keys.PRIVATE, keys.problem({"t": "OpenPGP", "fp": "-----BEGIN PGP PRIVATE KEY BLOCK-----"}))
        self.assertIsNone(keys.problem({"t": "OpenPGP", "fp": "8726 2f46 9a77 8bc6 7918 5f8c 9653 bb98 c800 5424"}))
        self.assertEqual("8726 2F46 9A77 8BC6 7918 5F8C 9653 BB98 C800 5424", keys.group_fp("87262f469a778bc679185f8c9653bb98c8005424"))
        self.assertEqual("Ann-Lee-9653BB98C8005424.asc",
                         keys.file_name("Ann Lee", keys.Exportable("OpenPGP", "87262F469A778BC679185F8C9653BB98C8005424", "")))
        # K17: only [A-Za-z0-9_-] from the name, at most 64 characters; no valid key: no fingerprint part
        self.assertEqual("key.asc", keys.file_name("../..", {"t": "OpenPGP", "fp": "87262F469A778BC679185F8C9653BB98C8005424"}))
        self.assertEqual("Rene.asc", keys.file_name("Ren\u00e9\u202e", None))
        self.assertLessEqual(len(keys.file_name("x" * 200, keys.Exportable("S/MIME", "AB" * 32, ""))), 64)
        policy = cryptopolicy.built_in()
        self.assertEqual("DSA ist veraltet und sollte nicht mehr verwendet werden.", cryptopolicy.reason_text(policy, "dsa", "de-DE"))
        self.assertEqual("x", cryptopolicy.reason_text(policy, "x", "de"))
        self.assertLess(cryptopolicy.compare_versions("2026-12-14.2", "2026-12-14.10"), 0)
        self.assertGreater(cryptopolicy.compare_versions("2026-12-15.1", "2026-12-14.10"), 0)
        # K21: a version not of the form is older than every well-formed one
        self.assertLess(cryptopolicy.compare_versions("9", "2026-12-14.1"), 0)
        self.assertGreater(cryptopolicy.compare_versions("2026-12-14.1", "2027"), 0)

    def test_built_in_policy(self):
        p = cryptopolicy.built_in()
        self.assertEqual(1, p["v"])
        self.assertEqual("2026-12-14.1", p["version"])
        self.assertTrue(p["rules"])
        self.assertIs(p, cryptopolicy.current())
        # a file without a valid signature is ignored
        forged = dict(p, version="2099-01-01.1", sig=base64.b64encode(bytes(64)).decode())
        self.assertIs(p, cryptopolicy.newer(p, cryptopolicy.verify_policy(forged, bytes(32))))
        self.assertEqual('{"a":[1,2.5,"ü"],"b":null}', cryptopolicy.canonical({"b": None, "a": [1.0, 2.5, "ü"]}))

    def test_signed_policy(self):
        sp = V["signedPolicy"]
        key = base64.b64decode(sp["attestationKey"])
        ok = cryptopolicy.verify_policy(sp["file"], key)
        self.assertIsNotNone(ok)
        self.assertNotIn("sig", ok)
        self.assertNotIn("fp", ok)
        self.assertIsNone(cryptopolicy.verify_policy(sp["tampered"], key))


if __name__ == "__main__":
    unittest.main()


class Hardening(unittest.TestCase):
    """Security review 2026-12-14 A1: received keys never stall the parser."""

    def test_begin_markers_are_cheap(self):
        import time
        markers = "-----BEGIN CERTIFICATE-----\n" * (512 * 1024 // 28)
        start = time.monotonic()
        for _ in range(3):
            self.assertIsNone(keys.cert(markers))
            self.assertIsNone(keys.binary({"t": "SMIME", "ky": markers}))
            self.assertIsNone(keys.pgp("-----BEGIN PGP PUBLIC KEY BLOCK-----\n" * 14000))
            self.assertIsNotNone(keys.problem({"t": "SMIME", "fp": "A" * 64, "ky": markers}))
            with self.assertRaises(keys.PublicKeyError):
                keys.read_certificate(markers)
        self.assertLess(time.monotonic() - start, 3)

    def test_null_in_rule_lists(self):
        """A10: a rule naming JSON null matches a missing fact (as the web and the app)."""
        f = cryptopolicy.Facts("smime", None, None, 10, None, False, [keys.KeyPart("ECDSA", "ECDSA", None, None, False)])

        def level(rule):
            return cryptopolicy.evaluate({"v": 1, "version": "x", "rules": [dict(kind="smime", level="weak", reason="r", **rule)]}, f).level
        self.assertEqual("weak", level({"hash": [None]}))
        self.assertEqual("weak", level({"curves": [None, "P-256"]}))
        self.assertEqual("weak", level({"hash": None}))
        self.assertIsNone(level({"hash": ["SHA1"]}))

    def test_policy_never_older(self):
        """A5/K13: within the process, an older signed policy never replaces the one in force."""
        newer = dict(cryptopolicy.built_in(), version="9999-01-02.1")
        older = dict(cryptopolicy.built_in(), version="9999-01-01.1")
        self.assertEqual("9999-01-02.1", cryptopolicy.newer(newer, older)["version"])
        self.assertEqual("9999-01-02.1", cryptopolicy.newer(older, newer)["version"])

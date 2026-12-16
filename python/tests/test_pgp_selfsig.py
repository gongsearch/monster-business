"""A key's own signatures beyond verifying (security review M17): ../vectors/pgp-selfsig-vectors.json (creation time,
expiration, critical subpackets, back-signatures of signing subkeys) against monster_business.pgpsig.

    python3 -m unittest discover -s tests
"""
import base64
import json
import os
import unittest

from monster_business import keys, pgpsig

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "..", "..", "vectors", "pgp-selfsig-vectors.json"), encoding="utf-8") as f:
    V = json.load(f)


class SelfSignatures(unittest.TestCase):
    def test_cases(self):
        self.assertGreaterEqual(len(V["cases"]), 20)
        for c in V["cases"]:
            with self.subTest(c["name"]):
                key = keys.parse_key(base64.b64decode(c["inputB64"]))
                r = pgpsig.verify(key.structure, V["now"])
                got = {"userIds": r.user_ids, "subkeys": [k.fp for k in r.subkeys], "revoked": r.revoked, "unchecked": r.unchecked}
                self.assertEqual(c["expect"], got)

    def test_expiry_follows_the_clock(self):
        # the certification of the second user ID expires 30 days after its creation: shown before, not after
        c = next(c for c in V["cases"] if c["name"].startswith("expired certification"))
        key = keys.parse_key(base64.b64decode(c["inputB64"]))
        created = key.created
        self.assertEqual(2, len(pgpsig.verify(key.structure, created + 29 * 86400).user_ids))
        self.assertEqual(1, len(pgpsig.verify(key.structure, created + 30 * 86400).user_ids))


if __name__ == "__main__":
    unittest.main()

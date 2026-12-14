"""Earlier identities in the connection list (PROTOCOL.md §5): only X-Wing keys and bundles (oxk), never seeds. The same
vectors as the web's test/e2e/oldkeys.test.js and the app's OldKeysTest: identity seed = bytes 0x80..0x9f.

    python3 -m unittest discover -s tests
"""
import json
import os
import unittest

from monster_business.crypto import Identity, SecurityError, b64, fingerprint, seal_box, unb64
from monster_business.lists import drop_seeds

SEED = "gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8="
LEGACY = '{"in":[],"oid":["' + SEED + '"],"lv":7}'
X = "VKzq8wqLLr60EGWuai3ZsWyADgmHru6A1aVRR3H7Q/Y="
FP = "7c2ca1ce2a5fc45e777e7b6918fdbabb49aebeb5658be25e228555c6a16275c7"


class OldKeysTest(unittest.TestCase):
    def test_seeds_become_xwing_keys_and_bundles(self):
        full = Identity(bytes(range(0x80, 0xA0)))
        lst = json.loads(LEGACY)
        self.assertTrue(drop_seeds(lst))
        self.assertNotIn("oid", lst)
        self.assertEqual([{"x": X, "b": b64(full.bundle)}], lst["oxk"])
        self.assertEqual(FP, fingerprint(unb64(lst["oxk"][0]["b"])).hex())
        self.assertNotIn(SEED, json.dumps(lst))
        self.assertFalse(drop_seeds(lst))

    def test_decrypt_only_opens_but_holds_no_seed(self):
        full = Identity(bytes(range(0x80, 0xA0)))
        reader = Identity.decrypt_only(unb64(X), full.bundle)
        self.assertIsNone(reader.seed)
        self.assertEqual(full.fingerprint, reader.fingerprint)
        self.assertEqual(b"hi", reader.open_box("inbox:u", seal_box(full.bundle, "inbox:u", b"hi")).plaintext)
        with self.assertRaises(SecurityError):
            Identity.decrypt_only(unb64(X), Identity(os.urandom(32)).bundle)


if __name__ == "__main__":
    unittest.main()

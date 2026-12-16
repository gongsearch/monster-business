"""The inbox rules against vectors/inbox-vectors.json (written by the web's reference implementation)."""
import copy
import json
import unittest
from pathlib import Path

from monster_business import inboxrules as rules

V = json.loads((Path(__file__).resolve().parents[2] / "vectors" / "inbox-vectors.json").read_text(encoding="utf-8"))
NOW = V["now"]


def same(a, b):
    """JSON equality: numbers by value, null is not missing, true is not 1."""
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    return type(a) is type(b) and a == b


class InboxVectors(unittest.TestCase):
    def check(self, name, expected, got):
        if not same(expected, got):
            self.fail("%s\nexpected: %s\n     got: %s" % (name, json.dumps(expected), json.dumps(got)))

    def test_limits(self):
        lim = V["limits"]
        for key, value in (("plaintextMax", rules.PLAINTEXT_MAX), ("depthMax", rules.DEPTH_MAX), ("nameMax", rules.NAME_MAX),
                           ("mailMax", rules.MAIL_MAX), ("reqMax", rules.REQ_MAX), ("pbrMax", rules.PBR_MAX),
                           ("pbrPerSender", rules.PBR_PER_SENDER), ("pbxMax", rules.PBX_MAX), ("pbxPerSender", rules.PBX_PER_SENDER),
                           ("dliMax", rules.DLI_MAX), ("pbiMax", rules.PBI_MAX), ("inPerOwner", rules.IN_PER_OWNER),
                           ("outPerRecipient", rules.OUT_PER_RECIPIENT), ("sbwMax", rules.SBW_MAX), ("ntsMax", rules.NTS_MAX),
                           ("linkDays", rules.LINK_DAYS), ("listBudget", rules.LIST_BUDGET)):
            self.assertEqual(lim[key], value, key)
        self.assertEqual(V["types"], rules.TYPES)
        self.assertEqual(V["permissions"], rules.PERMISSIONS)
        self.assertEqual(V["nameFields"], rules.NAME_FIELDS)

    def test_text(self):
        for c in V["text"]:
            self.assertEqual(c["out"], rules.text(c["in"], c["max"]), json.dumps(c))

    def test_read(self):
        for c in V["read"]:
            if "hex" in c:
                data = bytes.fromhex(c["hex"])
            elif "repeat" in c:
                r = c["repeat"]
                data = (r["prefix"] + r["fill"] * r["count"] + r.get("then", "") * r["count"] + r["suffix"]).encode()
            else:
                data = c["text"].encode()
            self.assertEqual(c["bytes"], len(data), c["name"])
            self.check(c["name"], c.get("event"), rules.read(data, NOW))

    def test_apply(self):
        self.assertGreaterEqual(len(V["apply"]), 70)
        for c in V["apply"]:
            cleaned = rules.clean(c.get("event"), NOW)
            self.check(c["name"] + " (cleaned)", c.get("cleaned"), cleaned)
            lst = copy.deepcopy(c["list"])
            applied = cleaned is not None and rules.apply(lst, cleaned, c["sender"], NOW, V["me"], c.get("team"), set(c.get("requests") or []))
            self.assertEqual(c["result"], "applied" if applied else "dropped", c["name"])
            self.check(c["name"] + " (after)", c["after"], lst)

    def test_tidy(self):
        for c in V["tidy"]:
            self.check(c["name"], c["after"], rules.tidy(copy.deepcopy(c["list"]), NOW))

    def test_fit(self):
        lst = rules.parts({})
        for i in range(30):
            for part in ("pbx", "pbr", "req", "out"):
                lst[part].append({"c": "2026-12-%02dT00:00:00Z" % (1 + i % 28), "x": "y" * 1000, "i": i})
        size = lambda l: len(json.dumps(l).encode())  # noqa: E731
        self.assertTrue(rules.fit(lst, size, 70_000))
        self.assertEqual(0, len(lst["pbx"]))
        self.assertEqual(30, len(lst["req"]))
        self.assertFalse(rules.fit(lst, size, 20_000))
        self.assertEqual(0, len(lst["req"]))
        self.assertEqual(30, len(lst["out"]))


if __name__ == "__main__":
    unittest.main()

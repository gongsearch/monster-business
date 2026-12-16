"""The inbox rules in a pull (PROTOCOL.md §5.3; security review 2026-12-15, M1, M2, M3, M6): only what the company
asked for becomes a customer, and no entry can stop the pull or stay in the inbox for ever."""
import json
import os
import unittest
import uuid

from monster_business import ApiError
from monster_business.crypto import Identity, b64, from_json, to_json, well_formed
from test_hardening import COMPANY, FAR_FUTURE, IDS, V, Hostile, list_of, pull, put_list, seal_signed


class Server(Hostile):
    def __init__(self):
        super().__init__(V["scenario"]["server"])
        self.get_fails = None
        self.s["inbox"] = []  # only what a test posts

    def get(self, path):
        if self.get_fails is not None and path.startswith("/api/business/request"):
            raise self.get_fails
        return super().get(path)

    def stranger(self):
        who, user = Identity(os.urandom(32)), str(uuid.uuid4())
        self.s["keys"][user] = b64(who.bundle)
        return who, user

    def post_event(self, who, text: bytes):
        entry = {"id": str(uuid.uuid4()), "data": b64(seal_signed(who, COMPANY.bundle, "inbox:" + IDS["company"], text))}
        self.s["inbox"].append(entry)
        return entry["id"]


def shared(user, dr=None, **more):
    e = {"type": "shared", "f": user, "o": user, "m": str(uuid.uuid4()), "c": "2026-12-15T10:00:00Z",
         "i": uuid.uuid4().hex[:16], "t": FAR_FUTURE}
    if dr is not None:
        e["dr"] = {"id": dr, "ref": "K-9", "f": []}
    e.update(more)
    return e


class OnlyWhatWasAskedFor(unittest.TestCase):
    def customers(self, server):
        """Who shares with the company after a pull (the list's in part)."""
        pull(server)
        return {e["o"] for e in list_of(server)["in"]}

    def test_a_stranger_does_not_become_a_customer(self):
        server = Server()
        who, user = server.stranger()
        server.post_event(who, to_json(shared(user)))
        self.assertNotIn(user, self.customers(server))
        self.assertEqual([], server.s["inbox"])  # dropped, not kept
        self.assertFalse(any(e["o"] == user for e in list_of(server)["in"]))

    def test_the_answer_to_another_company_s_request(self):
        server = Server()
        who, user = server.stranger()
        server.s["requests"] = dict(server.s.get("requests", {}), rq_of_someone_else={"request": {"u": str(uuid.uuid4())}})
        server.post_event(who, to_json(shared(user, "rq_of_someone_else")))
        server.post_event(who, to_json(shared(user, "rq_nobody_knows_it")))  # 404
        self.assertNotIn(user, self.customers(server))
        self.assertEqual([], server.s["inbox"])

    def test_the_answer_to_my_request(self):
        server = Server()
        who, user = server.stranger()
        server.s["requests"] = dict(server.s.get("requests", {}), rq_this_is_mine_1={"request": {"u": IDS["company"]}})
        server.post_event(who, to_json(shared(user, "rq_this_is_mine_1", extra={"dropped": 1})))
        self.assertIn(user, self.customers(server))
        entry = next(e for e in list_of(server)["in"] if e["o"] == user)
        self.assertEqual({"id": "rq_this_is_mine_1", "ref": "K-9", "f": []}, entry["dr"])
        self.assertNotIn("extra", entry)

    def test_a_lookup_that_fails_for_now_keeps_the_entry(self):
        server = Server()
        who, user = server.stranger()
        server.s["requests"] = dict(server.s.get("requests", {}), rq_asked_later_01={"request": {"u": IDS["company"]}})
        kept = server.post_event(who, to_json(shared(user, "rq_asked_later_01")))
        server.get_fails = ApiError(503, None)
        self.assertNotIn(user, self.customers(server))
        self.assertEqual([kept], [e["id"] for e in server.s["inbox"]])
        server.get_fails = None
        self.assertIn(user, self.customers(server))
        self.assertEqual([], server.s["inbox"])


class NoEntryStopsAPull(unittest.TestCase):
    def test_deep_long_and_odd_events_are_dropped(self):
        server = Server()
        who, user = server.stranger()
        deep = to_json(shared(user))[:-1] + b',"x":' + b"[" * 5000 + b"]" * 5000 + b"}"
        server.post_event(who, deep[:8100] if len(deep) <= 8192 else b'{"x":' + b"[" * 3000 + b"]" * 3000 + b"}")
        server.post_event(who, to_json(shared(user, x="y" * 9000)))  # over 8192 bytes
        server.post_event(who, b"[1]")
        server.post_event(who, b"null")
        server.post_event(who, b'{"type":"shared","f":"constructor","i":"a","t":1}')
        server.post_event(who, to_json(shared(user)).replace(b'"t":%d' % FAR_FUTURE, b'"t":1e999'))
        server.post_event(who, to_json(shared(user)).replace(b'"t":%d' % FAR_FUTURE, b'"t":' + b"9" * 400))
        server.post_event(who, to_json(dict(shared(user), type="no_such_type")))
        got = pull(server)
        self.assertEqual(len(V["scenario"]["expect"]["pull"]["customers"]) - 1, len(got["customers"]))  # all but Anna, whose answer is not in this inbox
        self.assertEqual([], server.s["inbox"])

    def test_what_waits_is_capped_when_the_list_is_written(self):
        server = Server()
        lst = list_of(server)
        lst["pbr"] = [{"pb": str(uuid.uuid4()), "r": str(uuid.uuid4()), "nm": "x" * 5000, "c": "2026-12-01T00:00:00Z"} for _ in range(300)]
        lst["dlr"] = [{"r": str(uuid.uuid4()), "nm": "boss", "p": ["access"]} for _ in range(40)]
        lst["req"] = [{"r": "not-a-uuid"}] * 20
        put_list(server, lst)
        who, user = server.stranger()
        server.post_event(who, b"[1]")  # something to merge: the list is written
        pull(server)
        after = list_of(server)
        self.assertEqual(([], [], []), (after["pbr"], after["dlr"], after["req"]))  # none came through a link of the account

    def test_a_lone_surrogate_never_makes_a_list_unwritable(self):
        value = from_json(b'{"n":"a\\ud800b"}')
        self.assertEqual(b'{"n":"a\\ud800b"}', to_json(value))
        self.assertEqual({"n": "a�b"}, well_formed(value))
        server = Server()
        lst = list_of(server)
        lst["x-web"]["odd"] = "\ud83d"
        server.s["list"]["data"] = None
        put_list(server, lst)
        who, user = server.stranger()
        server.post_event(who, b"[1]")
        pull(server)
        self.assertEqual("\ud83d", list_of(server)["x-web"]["odd"])
        self.assertEqual(json.loads(to_json(lst["x-web"])), list_of(server)["x-web"])


if __name__ == "__main__":
    unittest.main()

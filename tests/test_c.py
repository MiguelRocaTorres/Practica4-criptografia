import secrets
import time
import unittest
from cryptography.exceptions import InvalidTag
from client import as_exchange, make_authenticator, tgs_exchange, verify_ap_rep
from p4_kdc import SERVICE, SERVICE_PASSWORD, build_realm, enc, pack
from service import Service

class TestKerberos(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kdc = build_realm()
        cls.tgt, cls.key = as_exchange(cls.kdc, "alice", "Primavera-2026!")
        cls.ticket, cls.skey = tgs_exchange(
            cls.kdc, cls.tgt, cls.key, "alice", SERVICE)

    def setUp(self):
        self.service = Service(SERVICE, SERVICE_PASSWORD)
        self.now = int(time.time())

    def auth(self, offset=0, name="alice", key=None):
        return make_authenticator(key or self.skey, name, self.now + offset)

    def accept(self, authenticator, now=None):
        return self.service.accept(self.ticket, authenticator,
                                   self.now if now is None else now)

    def assert_rejected(self, authenticator, now=None):
        with self.assertRaises(PermissionError):
            self.accept(authenticator, now)

    def test_wrong_password_fails(self):
        with self.assertRaises(InvalidTag):
            as_exchange(self.kdc, "alice", "wrong")

    def test_fresh_authenticator_accepted(self):
        authenticator, t = self.auth()
        name, ap_rep = self.accept(authenticator)
        self.assertEqual(name, "alice")
        self.assertTrue(verify_ap_rep(self.skey, ap_rep, t))

    def test_wrong_name_rejected(self):
        self.assert_rejected(self.auth(name="bob")[0])

    def test_301_seconds_ahead_rejected(self):
        self.assert_rejected(self.auth(301)[0])

    def test_120_seconds_ahead_accepted(self):
        self.assertEqual(self.accept(self.auth(120)[0])[0], "alice")

    def test_random_key_rejected(self):
        self.assert_rejected(self.auth(key=secrets.token_bytes(16))[0])

    def test_skew_boundaries(self):
        for offset in (-300, 300):
            self.accept(self.auth(offset)[0])
        self.assert_rejected(self.auth(-301)[0])

    def test_garbage_rejected(self):
        with self.assertRaises(PermissionError):
            self.service.accept(b"junk", self.auth()[0])
        self.assert_rejected(b"junk")

    def test_bad_ap_rep(self):
        authenticator, t = self.auth()
        self.assertFalse(verify_ap_rep(self.skey, authenticator, t))  # reflected
        wrong_key = enc(secrets.token_bytes(16), pack({"t": t}))
        self.assertFalse(verify_ap_rep(self.skey, wrong_key, t))
        wrong_time = enc(self.skey, pack({"t": t + 1}))
        self.assertFalse(verify_ap_rep(self.skey, wrong_time, t))

    def test_replay_rejected_fresh_accepted(self):
        first = self.auth()[0]
        self.accept(first)
        self.assert_rejected(first)
        self.accept(self.auth()[0])  # same ticket and time, new authenticator

    def test_replay_works_without_cache(self):
        self.service = Service(SERVICE, SERVICE_PASSWORD, replay_cache=False)
        first = self.auth()[0]
        self.accept(first)
        self.accept(first)

    def test_future_entry_kept_for_two_skews(self):
        early = self.auth(300)[0]
        self.accept(early)
        self.assert_rejected(early, now=self.now + 600)
        self.assertEqual(len(self.service.cache), 1)

    def test_old_entries_removed(self):
        self.accept(self.auth()[0])
        self.accept(self.auth(301)[0], now=self.now + 301)
        self.assertEqual(len(self.service.cache), 1)

    def test_cache_size_after_20_minutes(self):
        for i in range(1200):
            self.accept(self.auth(i)[0], now=self.now + i)
        self.assertEqual(len(self.service.cache), 301)

if __name__ == "__main__":
    unittest.main()
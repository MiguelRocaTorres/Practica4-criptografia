import secrets
import unittest
import dh
import mitm
import rsa
from basics import modinv

TOY_PUB, TOY_PRIV = (3233, 17), (3233, 2753)

def quiet(_):
    pass

class TestRSA(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = rsa.generate_keypair(2048)

    def test_published_primality_values(self):
        self.assertFalse(rsa.is_probable_prime(561))
        self.assertFalse(rsa.is_probable_prime(2**67 - 1))
        self.assertTrue(rsa.is_probable_prime(2**89 - 1))
        self.assertTrue(rsa.is_probable_prime(2**127 - 1))

    def test_all_primes_below_10000(self):
        sieve = [False, False] + [True] * 9998
        for i in range(2, 100):
            for j in range(i * i, 10000, i):
                sieve[j] = False
        self.assertEqual(sum(sieve), 1229)
        for n in range(10000):
            self.assertEqual(rsa.is_probable_prime(n), sieve[n], n)

    def test_carmichael_numbers(self):
        for n in (561, 1105, 1729, 41041, 825265, 1171 * 2341 * 3511):
            self.assertFalse(rsa.is_probable_prime(n), n)

    def test_random_prime_length(self):
        for bits in (2, 8, 64, 256):
            self.assertEqual(rsa.random_prime(bits).bit_length(), bits)

    def test_toy_key(self):
        self.assertEqual((61 * 53, 60 * 52), (3233, 3120))
        self.assertEqual(modinv(17, 3120), 2753)
        self.assertEqual(rsa.encrypt(TOY_PUB, 65), 2790)
        self.assertEqual(rsa.decrypt(TOY_PRIV, 2790), 65)

    def test_encrypt_rejects_out_of_range(self):
        for m in (-1, 3233, 4000):
            with self.assertRaises(ValueError):
                rsa.encrypt(TOY_PUB, m)

    def test_2048_round_trip(self):
        self.assertEqual(self.pub[0].bit_length(), 2048)
        for _ in range(50):
            m = secrets.randbelow(self.pub[0])
            self.assertEqual(rsa.decrypt(self.priv, rsa.encrypt(self.pub, m)), m)
            self.assertTrue(rsa.verify(self.pub, m, rsa.sign(self.priv, m)))

    def test_forgery(self):
        self.assertEqual(rsa.sign(TOY_PRIV, 2), 1027)
        self.assertEqual(rsa.sign(TOY_PRIV, 3), 1857)
        m, s = rsa.forge_product(TOY_PUB, 2, 1027, 3, 1857)
        self.assertEqual((m, s), (6, 2902))
        self.assertEqual(s, rsa.sign(TOY_PRIV, 6))
        self.assertTrue(rsa.verify(TOY_PUB, m, s))

class TestDH(unittest.TestCase):
    def test_published_values(self):
        A, B = pow(5, 6, 23), pow(5, 15, 23)
        self.assertEqual((A, B), (8, 19))
        self.assertEqual(dh.dh_shared(23, B, 6), 2)
        self.assertEqual(dh.dh_shared(23, A, 15), 2)

    def test_rejects_out_of_range(self):
        for bad in (-1, 0, 1, 22, 23, 24):
            with self.assertRaises(ValueError):
                dh.dh_shared(23, bad, 6)

    def test_exchange_with_safe_prime(self):
        p = dh.safe_prime(256)
        self.assertEqual(p.bit_length(), 256)
        self.assertTrue(rsa.is_probable_prime(p))
        self.assertTrue(rsa.is_probable_prime((p - 1) // 2))
        a, A = dh.dh_keypair(p, 2)
        b, B = dh.dh_keypair(p, 2)
        self.assertEqual(dh.dh_shared(p, B, a), dh.dh_shared(p, A, b))

class TestMITM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = dh.safe_prime(256)
        cls.keys = rsa.generate_keypair(2048)

    def test_interception(self):
        msg = b"x" * 32
        self.assertEqual(mitm.run_unsigned(self.p, msg, quiet), (msg, msg))

    def test_substitution_detected(self):
        self.assertFalse(mitm.run_signed(self.p, self.keys, True, quiet))

    def test_honest_signed_exchange(self):
        self.assertTrue(mitm.run_signed(self.p, self.keys, False, quiet))

if __name__ == "__main__":
    unittest.main()
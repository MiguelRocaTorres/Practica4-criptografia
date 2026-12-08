import hashlib
from basics import xor_bytes
from dh import dh_keypair, dh_shared, safe_prime
from rsa import generate_keypair, sign, verify

G = 2

def to_bytes(x: int, p: int) -> bytes:
    return x.to_bytes((p.bit_length() + 7) // 8, "big")

def derive_key(p: int, secret: int) -> bytes:
    return hashlib.sha256(to_bytes(secret, p)).digest()

def hash_public(p: int, public: int, n: int) -> int:
    """H(B): SHA-256 of the public value, reduced mod n."""
    return int.from_bytes(hashlib.sha256(to_bytes(public, p)).digest(), "big") % n

def crypt(msg: bytes, key: bytes) -> bytes:
    if len(msg) > len(key):
        raise ValueError("message longer than 32 bytes")
    return xor_bytes(msg, key[:len(msg)])

class Party:
    def __init__(self, p: int):
        self.p = p
        self._private, self.public = dh_keypair(p, G)
        self.key = None

    def agree(self, other_public: int) -> None:
        self.key = derive_key(self.p, dh_shared(self.p, other_public, self._private))

class Alice(Party):
    def agree_signed(self, bob_public: int, signature: int, bob_rsa_pub) -> None:
        h = hash_public(self.p, bob_public, bob_rsa_pub[0])
        if not verify(bob_rsa_pub, h, signature):
            raise PermissionError("bad signature: public value is not Bob's")
        self.agree(bob_public)

class Bob(Party):
    def __init__(self, p: int, rsa_keys=None):
        super().__init__(p)
        self.rsa_pub, self._rsa_priv = rsa_keys or (None, None)

    def signed_public(self) -> tuple[int, int]:
        h = hash_public(self.p, self.public, self.rsa_pub[0])
        return self.public, sign(self._rsa_priv, h)

class Mallory:
    def __init__(self, p: int):
        self.to_alice = Party(p) 
        self.to_bob = Party(p)   

    def relay(self, ciphertext: bytes) -> tuple[bytes, bytes]:
        """Returns (plaintext she read, ciphertext re-encrypted for Bob)."""
        plain = crypt(ciphertext, self.to_alice.key)
        return plain, crypt(plain, self.to_bob.key)

def run_unsigned(p: int, msg: bytes, log=print) -> tuple[bytes, bytes]:
    alice, bob, mallory = Alice(p), Bob(p), Mallory(p)

    log(f"Alice   -> Mallory : A  = {alice.public:x}")
    mallory.to_alice.agree(alice.public)
    log(f"Mallory -> Bob     : A' = {mallory.to_bob.public:x}")
    bob.agree(mallory.to_bob.public)
    log(f"Bob     -> Mallory : B  = {bob.public:x}")
    mallory.to_bob.agree(bob.public)
    log(f"Mallory -> Alice   : B' = {mallory.to_alice.public:x}")
    alice.agree(mallory.to_alice.public)

    c1 = crypt(msg, alice.key)
    log(f"Alice   -> Mallory : {c1.hex()}")
    seen, c2 = mallory.relay(c1)
    log(f"Mallory reads      : {seen!r}")
    log(f"Mallory -> Bob     : {c2.hex()}")
    received = crypt(c2, bob.key)
    log(f"Bob reads          : {received!r}")
    return seen, received

def run_signed(p: int, rsa_keys, tamper: bool, log=print) -> bool:
    """True if Alice accepts the value that reaches her."""
    alice, bob, mallory = Alice(p), Bob(p, rsa_keys), Mallory(p)
    public, signature = bob.signed_public()
    log(f"Bob     -> Mallory : B  = {public:x}")
    if tamper:
        public = mallory.to_alice.public 
        log(f"Mallory -> Alice   : B' = {public:x} (with Bob's signature)")
    else:
        log("Mallory -> Alice   : B unchanged")
    try:
        alice.agree_signed(public, signature, bob.rsa_pub)
    except PermissionError as err:
        log(f"Alice REJECTS      : {err}")
        return False
    log("Alice accepts")
    return True

if __name__ == "__main__":
    prime = safe_prime(256)
    keys = generate_keypair(2048)
    print("=== Unsigned exchange, Mallory in the middle ===")
    run_unsigned(prime, b"Meet at the library at 18:00")
    print("\n=== Signed, Mallory substitutes B ===")
    run_signed(prime, keys, tamper=True)
    print("\n=== Signed, nothing changed ===")
    run_signed(prime, keys, tamper=False)
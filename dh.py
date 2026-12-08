import secrets
import time
from rsa import is_probable_prime, random_prime

def safe_prime(bits: int) -> int:
    """p = 2q + 1 with p and q both prime, p of exactly `bits` bits."""
    if bits < 3:
        raise ValueError("a safe prime needs at least 3 bits")
    while True:
        q = random_prime(bits - 1)
        p = 2 * q + 1
        if is_probable_prime(p):
            return p

def dh_keypair(p: int, g: int) -> tuple[int, int]:
    """Returns (private, public)."""
    while True:
        private = 2 + secrets.randbelow(p - 3)  
        public = pow(g, private, p)
        if 2 <= public <= p - 2: 
            return private, public

def dh_shared(p: int, other_public: int, mine_private: int) -> int:
    if not 2 <= other_public <= p - 2:
        raise ValueError("public value out of range 2 .. p-2")
    return pow(other_public, mine_private, p)

if __name__ == "__main__":
    RUNS = 10
    start = time.perf_counter()
    for _ in range(RUNS):
        p = safe_prime(256)
    mean = (time.perf_counter() - start) / RUNS
    print(f"256-bit safe prime: {mean:.3f} s (mean of {RUNS} runs)")

    a, A = dh_keypair(p, 2)
    b, B = dh_keypair(p, 2)
    print("p =", p)
    print("shared secrets match:", dh_shared(p, B, a) == dh_shared(p, A, b))
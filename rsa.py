import secrets
import time
from basics import egcd, modinv

SMALL_PRIMES = [n for n in range(2, 1000)
                if all(n % d for d in range(2, int(n ** 0.5) + 1))]

def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin, after trial division by small primes."""
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p

    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3) 
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def random_prime(bits: int) -> int:
    """A random prime of exactly `bits` bits."""
    if bits < 2:
        raise ValueError("a prime needs at least 2 bits")
    while True:
        n = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(n):
            return n

def generate_keypair(bits: int = 2048, e: int = 65537) -> tuple[tuple, tuple]:
    """Returns ((n, e), (n, d)). d comes from our own modinv."""
    while True:
        p = random_prime(bits // 2)
        q = random_prime(bits - bits // 2)
        n = p * q
        phi = (p - 1) * (q - 1)
        if p != q and n.bit_length() == bits and egcd(e, phi)[0] == 1:
            return (n, e), (n, modinv(e, phi))

def _check_range(x: int, n: int) -> None:
    if not 0 <= x < n:
        raise ValueError("value must satisfy 0 <= value < n")

def encrypt(pub, m: int) -> int:
    n, e = pub
    _check_range(m, n)
    return pow(m, e, n)

def decrypt(priv, c: int) -> int:
    n, d = priv
    _check_range(c, n)
    return pow(c, d, n)

def sign(priv, m: int) -> int:
    n, d = priv
    _check_range(m, n)
    return pow(m, d, n)

def verify(pub, m: int, s: int) -> bool:
    n, e = pub
    if not (0 <= m < n and 0 <= s < n):
        return False
    return pow(s, e, n) == m

def forge_product(pub, m1, s1, m2, s2) -> tuple[int, int]:
    """From signatures on m1 and m2, build one on m1*m2 mod n. No private key."""
    n, _ = pub
    return (m1 * m2) % n, (s1 * s2) % n

if __name__ == "__main__":
    RUNS = 10
    for size in (1024, 2048):
        start = time.perf_counter()
        for _ in range(RUNS):
            generate_keypair(size)
        mean = (time.perf_counter() - start) / RUNS
        print(f"{size}-bit key generation: {mean:.3f} s (mean of {RUNS} runs)")
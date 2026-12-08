# Practice 4: RSA, Diffie-Hellman and Kerberos

**Pair:** TODO (names, or "individual")

## 1. How to run
Python 3.11 or later. Parts A and B use only the standard library. Part C needs the `cryptography` package, and the original `p4_kdc.py` copied into the project folder (not included in the submission). From that folder:

    pip install cryptography

    python3 -m unittest discover -s tests -v
    python3 rsa.py     # key-generation timings
    python3 dh.py      # safe-prime timing and one exchange
    python3 mitm.py    # interception and signed fix
    python3 client.py  # Kerberos login, replay with and without cache, cache size

## 2. A1: key generation
Mean of 10 runs (Python 3.13, 2-core Linux cloud machine):

| Modulus | Time |
|---|---|
| 1024 bits | 0.126 s |
| 2048 bits | 0.741 s |

1024-bit RSA gives only about 80 bits of security, which NIST has disallowed for new signatures since 2014, and an 829-bit modulus was already factored publicly in 2020.

## 3. A2: determinism
Textbook RSA always maps the same message to the same ciphertext. If the message is "yes" or "no", an eavesdropper encrypts both with the public key and compares, learning the answer without the private key. Real RSA encryption (OAEP) adds randomness to prevent this.

## 4. A3: forgery
With the toy key, the signatures on 2 and 3 are 1027 and 1857. Their product mod 3233 is 2902, a valid signature on 6.

It works because RSA is multiplicative: (m1^d)(m2^d) = (m1 m2)^d (mod n).

PSS does not sign m itself. It signs a structured, salted, hashed encoding of m. The product of two valid encodings is, with overwhelming probability, not a valid encoding of any message the attacker can name, so verification fails.

## 5. B1: Diffie-Hellman
**Range check.** If a public value of 1 is accepted, the shared secret is 1. If p-1 is accepted, the secret is 1 or p-1. An attacker who injects these values knows the key, or has only two to try, without solving any discrete logarithm.

**Time.** A 256-bit safe prime took 0.443 s on average over 10 runs. The search time varies a lot between runs.

**Why 256 bits is not enough.** Index-calculus methods for discrete logarithms in finite fields are sub-exponential. A 795-bit record was computed in 2019, so 256 bits is easy to break. Use at least 2048 bits.

## 6. B2: man in the middle
Output of `python3 mitm.py`:

```
=== Unsigned exchange, Mallory in the middle ===
Alice   -> Mallory : A  = 3b35b8b9d38da4471bddf9dfee37ca300d3fe246ba207ee64f7c23fe6f90e40f
Mallory -> Bob     : A' = 850b9c2921c1b5f8d17c9a64fb71aa7eed6bec90d1b3e31f7bd65c6e5c44091d
Bob     -> Mallory : B  = 290267576ecf7934a637f0957f2d87e4aff5ba20be2fc872e51c1fb2673d41b
Mallory -> Alice   : B' = 344f018b58d47e991aadebde164f51b6753fc93e966bd60497929849b123f55e
Alice   -> Mallory : cdec0b02cfef787fd1133b87b45ba92f179cae5ac93bea0080f21424
Mallory reads      : b'Meet at the library at 18:00'
Mallory -> Bob     : b96b054128a77faa1e612579024302aa14f5c1626da0e0c42aee1512
Bob reads          : b'Meet at the library at 18:00'

=== Signed, Mallory substitutes B ===
Bob     -> Mallory : B  = 7d6412ac6cfe029c78c0ee51d8621bd059ab884e3298b0d99c00c609b4b683bb
Mallory -> Alice   : B' = 14c78fb7d7ce28cda5849de54dbfc2b979f8aae6aad11d846d1b3453409f1ca0 (with Bob's signature)
Alice REJECTS      : bad signature: public value is not Bob's

=== Signed, nothing changed ===
Bob     -> Mallory : B  = 79046d82fd8a5767513225e31738f99c571c9b0aac2d11401b3c222de1422430
Mallory -> Alice   : B unchanged
Alice accepts
```

Mallory shares one key with Alice and another with Bob, so she decrypts and re-encrypts, and neither notices. With the signature, replacing B makes verification fail: Mallory cannot sign her own value without Bob's private key.

**Knowing the key in advance** means Alice got Bob's public key through a channel Mallory could not alter: in person, preinstalled software, or a certificate signed by an authority Alice already trusts. If the key came over the same channel as B, Mallory would replace both.

Part C gets the same guarantee from secrets shared with the KDC in advance. Only the KDC and the service know the service's long-term key, so a ticket that decrypts correctly under it came from the KDC.

**Limits of this fix.** Only Bob is authenticated, not Alice. The signature covers B alone, with no identities or nonce, so an old signed value can be replayed. The signature is hash-then-sign without PSS, and XOR encryption gives no integrity.

## 7. Part C: Kerberos
**C1: wrong password.** The client derives a key from the password and encrypts a timestamp with it (pre-authentication). The **KDC** detects a wrong password in `as_req`: decrypting with Alice's stored key fails the AES-GCM tag check (`InvalidTag`), so no TGT is issued. The password itself is never sent.

For mutual authentication, `verify_ap_rep` requires the reply to be exactly `{'t': t_sent}`. Checking only the timestamp would be unsafe: a fake service could send Alice's own authenticator back, which decrypts under the same key and contains the same `t`.

**C2: no contact with the KDC.** The ticket is encrypted under the service's long-term key and carries the client name and session key, so it holds everything the service needs. Contacting the KDC would add a round trip to every authentication, put the load of all services on the KDC, and stop every service whenever the KDC was unreachable.

**C3: replay cache.** Without the cache, the same ticket and authenticator are accepted twice. With it, the second is rejected. The cache stores a SHA-256 of each accepted authenticator.

- **Size:** 301 entries after 20 minutes at one authentication per second (client and service clocks equal).
- **Retention:** until t + SKEW, where t is the authenticator's timestamp. It is not SKEW seconds from arrival, because t may be up to 300 s in the future: such an authenticator stays acceptable for up to 600 s (2 x SKEW). Forgetting it after 300 s would allow a replay. If every client ran 300 s ahead, the cache would hold 601 entries at this rate.
- **Load balancer:** with two copies and two caches, an authenticator accepted by one is still unknown to the other, so one replay succeeds there. Fixes: a shared cache with an atomic check-and-insert, or routing that always sends the same authenticator to the same copy.

**Limits.** The cache is in memory, so a restart forgets it; it is not thread-safe; and a clock moved backwards could make a forgotten authenticator acceptable again. The toy KDC's tickets have no expiry time.

## 8. What each design trusts
Part B trusts that Alice's copy of Bob's public key is **authentic**. It need not be secret. An attacker who can replace that copy (or who steals Bob's private key) can impersonate Bob to Alice and sit in the middle. Part C trusts the **KDC** and the secrecy of the long-term keys shared with it. The service has never heard of Alice but believes whatever the KDC sealed in the ticket. An attacker who compromises the KDC can impersonate any user to any service. Stealing only one service's keytab is more limited: the attacker can forge tickets naming any user, but only for that service.

## What does not work
All required parts run and their tests pass. The design limits are listed in sections 6 and 7.

## Use of an LLM assistant
Claude (Anthropic) wrote basics.py, rsa.py, dh.py, mitm.py, client.py, service.py, the tests and the draft of this report.
What I changed: TODO.

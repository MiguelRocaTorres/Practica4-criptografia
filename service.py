import hashlib
import time
from cryptography.exceptions import InvalidTag
from p4_kdc import SKEW, dec, enc, pack, salt_for, string2key, unpack

class Service:
    def __init__(self, name: str, password: str, replay_cache: bool = True):
        """replay_cache=False exists only to demonstrate the replay attack."""
        self.name = name
        self._key = string2key(password, salt_for(name))  
        self._use_cache = replay_cache
        self.cache = {}  

    def accept(self, ticket: bytes, authenticator: bytes,
               now: float | None = None) -> tuple[str, bytes]:
        """Returns (client name, ap_rep), or raises PermissionError."""
        if now is None:
            now = time.time()
        try:
            t_data = unpack(dec(self._key, ticket))
            session_key = bytes.fromhex(t_data["skey"])
            auth = unpack(dec(session_key, authenticator))
            cname, client, t = t_data["cname"], auth["cname"], auth["t"]
            skew = abs(now - t)
        except (InvalidTag, ValueError, KeyError, TypeError) as err:
            raise PermissionError("invalid ticket or authenticator") from err

        if client != cname:
            raise PermissionError("name does not match the ticket")
        if not skew <= SKEW:
            raise PermissionError("timestamp outside the allowed skew")

        if self._use_cache:
            self.cache = {k: exp for k, exp in self.cache.items() if exp >= now}
            digest = hashlib.sha256(authenticator).digest()
            if digest in self.cache:
                raise PermissionError("replayed authenticator")
            self.cache[digest] = t + SKEW

        return cname, enc(session_key, pack({"t": t}))
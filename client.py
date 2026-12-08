import time
from cryptography.exceptions import InvalidTag
from p4_kdc import dec, enc, pack, salt_for, string2key, unpack

def as_exchange(kdc, principal: str, password: str) -> tuple[bytes, bytes]:
    """Pre-authenticate. Returns (tgt, session_key).
    """
    key = string2key(password, salt_for(principal))
    tgt, enc_part = kdc.as_req(principal, enc(key, pack({"t": time.time()})))
    return tgt, bytes.fromhex(unpack(dec(key, enc_part))["skey"])

def make_authenticator(key: bytes, cname: str, t: float | None = None) -> tuple[bytes, float]:
    """enc(key, pack({'cname': cname, 't': t})), and the t it used."""
    if t is None:
        t = time.time()
    return enc(key, pack({"cname": cname, "t": t})), t

def tgs_exchange(kdc, tgt, session_key, cname, service) -> tuple[bytes, bytes]:
    """Returns (service_ticket, service_session_key)."""
    authenticator, _ = make_authenticator(session_key, cname)
    ticket, enc_part = kdc.tgs_req(tgt, authenticator, service)
    return ticket, bytes.fromhex(unpack(dec(session_key, enc_part))["skey"])

def verify_ap_rep(service_session_key: bytes, ap_rep: bytes, t_sent: float) -> bool:
    """Mutual authentication: True only if the service proved it holds the key."""
    try:
        reply = unpack(dec(service_session_key, ap_rep))
    except (InvalidTag, ValueError):
        return False
    return reply == {"t": t_sent}

def _demo():
    from p4_kdc import SERVICE, SERVICE_PASSWORD, build_realm
    from service import Service
    kdc = build_realm()
    tgt, key = as_exchange(kdc, "alice", "Primavera-2026!")
    ticket, skey = tgs_exchange(kdc, tgt, key, "alice", SERVICE)

    try:
        as_exchange(kdc, "alice", "wrong password")
    except InvalidTag:
        print("Wrong password: rejected by the KDC (InvalidTag in as_req)")

    for cache in (False, True):
        service = Service(SERVICE, SERVICE_PASSWORD, replay_cache=cache)
        authenticator, t = make_authenticator(skey, "alice")
        name, ap_rep = service.accept(ticket, authenticator)
        print(f"\nReplay cache {'ON' if cache else 'OFF'}")
        print(f"  first send : accepted as {name}, "
              f"mutual auth {verify_ap_rep(skey, ap_rep, t)}")
        try:
            service.accept(ticket, authenticator)
            print("  second send: ACCEPTED (replay succeeds)")
        except PermissionError as err:
            print(f"  second send: rejected ({err})")

    service = Service(SERVICE, SERVICE_PASSWORD)
    start = int(time.time())
    for now in range(start, start + 20 * 60):
        authenticator, _ = make_authenticator(skey, "alice", now)
        service.accept(ticket, authenticator, now=now)
    print(f"\nCache entries after 20 minutes: {len(service.cache)}")

if __name__ == "__main__":
    _demo()
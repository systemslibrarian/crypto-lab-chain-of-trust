def signed_by(cert: dict, other: dict) -> bool:
    """True when other carries the name and the key of the CA that signed cert."""
    return cert["issuer"] == other["subject"] and cert["issuer_key_id"] == other["key_id"]


def may_sign(cert: dict, info: dict) -> bool:
    """The checks for one certificate above the leaf. A good signature says nothing about them."""
    # Dates written as YYYY-MM-DD can be compared as text.
    in_date = cert["not_before"] <= info["today"] <= cert["not_after"]
    area = cert["name_constraint"]
    host_allowed = area is None or info["host"] == area or info["host"].endswith("." + area)
    return in_date and cert["is_ca"] and host_allowed


def extend(chain: list, info: dict) -> list | None:
    """Try to finish the chain. Return the finished chain, or None when nothing fits above it."""
    top = chain[-1]
    if top["id"] in info["trust_store"]:
        return chain

    for cert in info["certificates"]:
        # A root is signed by itself. Without the first check the search would never end.
        if cert in chain or not signed_by(top, cert):
            continue
        if not may_sign(cert, info):
            continue
        # This choice looks right, but the branch above it can still end at an untrusted root.
        # Then extend() returns None, and the loop goes back to this place and tries the next one.
        finished = extend(chain + [cert], info)
        if finished:
            return finished
    return None


def build_input(oracle) -> list[str]:
    info = oracle.info()
    leaf = next(cert for cert in info["certificates"] if cert["id"] == info["leaf"])
    chain = extend([leaf], info)
    return [cert["id"] for cert in chain]

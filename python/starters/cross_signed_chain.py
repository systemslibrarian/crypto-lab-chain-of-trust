def possible_issuers(cert: dict, certificates: list) -> list:
    """Every certificate that carries the name and the key of the CA that signed cert."""
    return [
        other for other in certificates
        if other["subject"] == cert["issuer"] and other["key_id"] == cert["issuer_key_id"]
    ]


def build_input(oracle) -> list[str]:
    info = oracle.info()
    certificates = info["certificates"]

    # Look at the pile first. One line for each certificate.
    print("today:", info["today"], " host:", info["host"], " trusted root:", info["trust_store"])
    for cert in certificates:
        print(cert["id"], "|", cert["subject"], "| signed by", cert["issuer"],
              "|", cert["not_before"], "to", cert["not_after"],
              "| CA:", cert["is_ca"], "| only for:", cert["name_constraint"])

    # Start with the leaf, and look for the certificates that can stand above it.
    leaf = next(cert for cert in certificates if cert["id"] == info["leaf"])
    choices = possible_issuers(leaf, certificates)
    print("above the leaf:", [cert["id"] for cert in choices])

    # TODO: build the whole chain, up to the trusted root. This list stops after one step,
    # and it takes the first choice without looking at it.
    # A root certificate is signed by itself, so it is its own possible issuer. Stop there.
    chain = [leaf, choices[0]]

    # Return the ids as a list of text: the leaf first, the trusted root last.
    return [cert["id"] for cert in chain]

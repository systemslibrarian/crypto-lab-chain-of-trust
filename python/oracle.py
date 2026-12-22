"""The Chain of Trust game: find the one chain of certificates that a validator accepts.

Every game gives you a shuffled pile of 12 certificates. Several of them carry the same name,
because the CAs are cross-signed. Your job is to return the ids of one chain: the leaf first,
the trusted root last.

This file is a separate Python version of the game on the page. It uses only the Python
standard library, so it makes no real keys and no real signatures. Here, one certificate is
"signed by" another one when the names fit (issuer = subject) and the key ids fit
(issuer_key_id = key_id). The page uses real X.509 certificates and checks real signatures.
"""

import secrets
from collections import namedtuple
from datetime import datetime, timedelta, timezone

EXERCISES = ("cross-signed-chain",)
INFO_LIMIT = 8
PILE_SIZE = 12
MAX_IDS = 32
MAX_ID_LENGTH = 32
DOMAINS = ("campus.test", "clinic.test", "library.test", "museum.test", "harbor.test", "orchard.test")
HOST_LABELS = ("mail", "shop", "files", "portal", "calendar", "tickets")

Pile = namedtuple("Pile", "today host leaf trust_store certificates")
Result = namedtuple("Result", "won title detail")

_random = secrets.SystemRandom()


def draw_pile(today=None):
    """Twelve fresh certificates. With one letter for each name:

    leaf <- I (5 certificates) <- P (3 certificates) <- T (trusted root)
                               <- Q (1 certificate)  <- U (a root that nobody trusts)

    Exactly one chain passes: leaf, the good I, the good P, T.
    """
    today = today or datetime.now(timezone.utc).date()
    domain, other_domain = _random.sample(DOMAINS, 2)
    host = f"{_random.choice(HOST_LABELS)}.{domain}"
    numbers = _random.sample(range(100, 1000), 5)
    kinds = ("Issuing CA", "Regional CA", "Regional CA", "Root CA", "Root CA")
    names = [host] + [f"{kind} {number}" for kind, number in zip(kinds, numbers)]
    keys = [secrets.token_hex(4) for _ in names]
    site, I, P, Q, T, U = zip(names, keys)
    ids = [f"cert-{number:04x}" for number in _random.sample(range(65536), PILE_SIZE)]
    made = []

    def day(offset):
        return (today + timedelta(days=offset)).isoformat()

    def issue(subject, issuer, expired=False, is_ca=True, name_constraint=None):
        if expired:
            end = -_random.randint(1, 60)
            start = end - _random.randint(200, 400)
        else:
            start, end = -_random.randint(30, 400), _random.randint(30, 400)
        made.append({
            "id": ids[len(made)],
            "subject": subject[0],
            "issuer": issuer[0],
            "key_id": subject[1],
            "issuer_key_id": issuer[1],
            "not_before": day(start),
            "not_after": day(end),
            "is_ca": is_ca,
            "name_constraint": name_constraint,
        })

    def harmless():
        """A name constraint that covers the host does no harm, so half of the CAs carry one."""
        return _random.choice((None, domain))

    issue(site, I, is_ca=False)
    # Five certificates for the issuing CA. The first one is good.
    issue(I, P, name_constraint=harmless())
    issue(I, P, name_constraint=harmless(), expired=True)
    issue(I, P, is_ca=False)
    issue(I, P, name_constraint=other_domain)
    issue(I, Q, name_constraint=harmless())
    # Three certificates for the regional CA above it. The first one is good.
    issue(P, T, name_constraint=harmless())
    issue(P, T, name_constraint=harmless(), expired=True)
    issue(P, U, name_constraint=harmless())
    # The side branch looks fine here too. It ends one step later, at the untrusted root.
    issue(Q, U, name_constraint=harmless())
    issue(T, T)
    issue(U, U)

    leaf, good, trusted = made[0], made[1], made[10]
    # As in the lab's bag, a wrong turn comes first. So the naive builder never finds the chain.
    while True:
        pile = _random.sample(made, len(made))
        if next(cert for cert in pile if cert["subject"] == leaf["issuer"]) is not good:
            return Pile(today.isoformat(), host, leaf["id"], [trusted["id"]], pile)


def is_signed_by(cert, issuer):
    return cert["issuer"] == issuer["subject"] and cert["issuer_key_id"] == issuer["key_id"]


def covers(name_constraint, host):
    """True when a CA with this name constraint may be used for the host."""
    return name_constraint is None or host == name_constraint or host.endswith("." + name_constraint)


def judge(ids, pile):
    """Check one answer and name the first thing that went wrong, in the same order as the page."""
    known = {cert["id"]: cert for cert in pile.certificates}
    for wanted in ids:
        if wanted not in known:
            return Result(False, "Unknown certificate id", f'No certificate in the pile has the id "{wanted}".')
    for place, wanted in enumerate(ids):
        if wanted in ids[:place]:
            return Result(False, "The same certificate twice", f"Your list names {wanted} more than once. A certificate may appear only once in a chain.")
    if ids[0] != pile.leaf:
        return Result(False, "Your list does not start with the leaf", f"The first id must be {pile.leaf}, the leaf certificate for {pile.host}.")

    path = [known[wanted] for wanted in ids]
    last = path[-1]
    if last["id"] not in pile.trust_store:
        return Result(False, "Your list does not end at a trusted root", f"The last certificate is {last['id']} ({last['subject']}). It is not in the trust store.")
    for cert, above in zip(path, path[1:]):
        if not is_signed_by(cert, above):
            return Result(False, "Two neighbours do not fit together", f"{cert['id']} was signed by {cert['issuer']}, but the next certificate in your list, {above['id']}, belongs to {above['subject']}.")
    for cert in path:
        if not cert["not_before"] <= pile.today <= cert["not_after"]:
            return Result(False, "A certificate is out of date", f"{cert['id']} is valid from {cert['not_before']} to {cert['not_after']}. Today is {pile.today}.")
    for cert in path[1:]:
        if not cert["is_ca"]:
            return Result(False, "A certificate without the CA flag", f"{cert['id']} has is_ca = False, so it may not sign other certificates. In your list it stands above one.")
    for cert in path[1:]:
        area = cert["name_constraint"]
        if not covers(area, pile.host):
            return Result(False, "The host is outside a name constraint", f"{cert['id']} may only be used for {area} and names that end in .{area}. The host is {pile.host}.")
    return Result(True, "The validator accepts your chain", f"Your {len(path)} certificates lead from the leaf to the trusted root {last['id']}, and every check passes.")


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, pile=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._pile = pile or draw_pile()
        self._calls = 0

    def info(self, *arguments):
        """Today's date, the host, the id of the leaf, the trust store and the pile of certificates."""
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to info().")
        # As on the page, None and an empty list count as nothing.
        if len(arguments) > 1 or (arguments and arguments[0] not in (None, [], ())):
            raise TypeError("Call oracle.info() with nothing between the parentheses.")
        return {
            "today": self._pile.today,
            "host": self._pile.host,
            "leaf": self._pile.leaf,
            "trust_store": list(self._pile.trust_store),
            "certificates": [dict(cert) for cert in self._pile.certificates],
        }

    def finish(self, answer):
        if not isinstance(answer, (list, tuple)) or not all(isinstance(wanted, str) for wanted in answer):
            raise TypeError('build_input(oracle) must return a list of certificate ids, for example ["cert-01ab", "cert-23cd"]. Every id is text.')
        if not 1 <= len(answer) <= MAX_IDS:
            raise ValueError(f"build_input(oracle) must return 1 to {MAX_IDS} ids, but it returned {len(answer)}.")
        for wanted in answer:
            if not 1 <= len(wanted) <= MAX_ID_LENGTH:
                raise ValueError(f"An id has 1 to {MAX_ID_LENGTH} characters, but one of yours has {len(wanted)}.")
        return judge(list(answer), self._pile)


def create_game(exercise):
    return Game(exercise)

"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "cross-signed-chain.json").read_text(encoding="utf-8"))
EXERCISE = "cross-signed-chain"
PILE = oracle.Pile(*(FIXTURE[name] for name in ("today", "host", "leaf", "trust_store", "certificates")))
WINNING_TITLE = "The validator accepts your chain"
TITLES = {
    None: WINNING_TITLE,
    "unknown": "Unknown certificate id",
    "repeat": "The same certificate twice",
    "start": "Your list does not start with the leaf",
    "trust-anchor": "Your list does not end at a trusted root",
    "signature": "Two neighbours do not fit together",
    "validity": "A certificate is out of date",
    "basic-constraints": "A certificate without the CA flag",
    "name-constraints": "The host is outside a name constraint",
}
# The control: take the first certificate that fits, check nothing, never go back.
CONTROL = (("if not may_sign(cert, info):", "if False:"), ("return None", "return chain"))


def answer_for(note):
    return next(entry["answer"] for entry in FIXTURE["answers"] if entry["note"] == note)


def finish(answer, pile=PILE):
    return oracle.Game(EXERCISE, pile).finish(answer)


def above(cert, pile):
    return [other for other in pile.certificates if other is not cert and oracle.is_signed_by(cert, other)]


def every_chain(pile, path=None):
    """Every chain that runs from the leaf to a root by name and key."""
    path = path or [next(cert for cert in pile.certificates if cert["id"] == pile.leaf)]
    choices = above(path[-1], pile)
    if not choices:
        return [[cert["id"] for cert in path]]
    return [chain for cert in choices for chain in every_chain(pile, path + [cert])]


def down_from_the_root(oracle):
    """The other direction: from the trusted root down to the leaf, with the checks, and never back."""
    info = oracle.info()

    def fits(cert):
        area = cert["name_constraint"]
        in_date = cert["not_before"] <= info["today"] <= cert["not_after"]
        return cert["id"] == info["leaf"] or (in_date and cert["is_ca"] and (area is None or info["host"].endswith("." + area)))

    chain = [next(cert for cert in info["certificates"] if cert["id"] in info["trust_store"])]
    while chain[0]["id"] != info["leaf"]:
        chain.insert(0, next(cert for cert in info["certificates"] if cert not in chain and cert["issuer_key_id"] == chain[0]["key_id"] and fits(cert)))
    return [cert["id"] for cert in chain]


def solution_text():
    return (ROOT / "solutions" / "cross_signed_chain.py").read_text(encoding="utf-8")


def play(text, games):
    """Play fresh games with a program that is given as text, and return the results."""
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "program.py"
        path.write_text(text, encoding="utf-8")
        start = run_game.load_program(path)
        return [run_game.play(start(), EXERCISE) for _ in range(games)]


class FixtureTests(unittest.TestCase):
    def test_every_answer_gets_the_verdict_of_openssl_or_of_the_rules(self):
        self.assertEqual(len(FIXTURE["answers"]), 19)
        self.assertEqual({entry["first_problem"] for entry in FIXTURE["answers"]}, set(TITLES))
        for entry in FIXTURE["answers"]:
            result = finish(entry["answer"])
            self.assertEqual((result.won, result.title), (entry["accepted"], TITLES[entry["first_problem"]]), entry["note"])

    def test_the_explanations_name_the_certificate_and_the_reason(self):
        for note, words in (
            ("the one good chain", "Your 4 certificates lead from the leaf to the trusted root {3}, and every check passes."),
            ("an id that is not in the pile", 'No certificate in the pile has the id "{3}".'),
            ("the root twice", "Your list names {3} more than once. A certificate may appear only once in a chain."),
            ("without the leaf", f"The first id must be {PILE.leaf}, the leaf certificate for mail.campus.test."),
            ("side branch, ends at an untrusted root", "The last certificate is {3} (Root CA 118). It is not in the trust store."),
            ("root missing its regional CA", "{1} was signed by Regional CA 207, but the next certificate in your list, {2}, belongs to Root CA 330."),
            ("the regional CA certificate has expired", "{2} is valid from 2025-05-05 to 2026-06-10. Today is 2026-06-15."),
            ("the issuing CA certificate has no CA flag", "{1} has is_ca = False, so it may not sign other certificates. In your list it stands above one."),
            ("the host is outside the name constraint", "{1} may only be used for library.test and names that end in .library.test. The host is mail.campus.test."),
        ):
            answer = answer_for(note)
            self.assertEqual(finish(answer).detail, words.format(*answer), note)


class GameTests(unittest.TestCase):
    def test_exactly_one_of_13_chains_wins_and_a_wrong_turn_comes_first(self):
        places = set()
        for _ in range(200):
            pile = oracle.draw_pile()
            chains = every_chain(pile)
            self.assertEqual({len(chain) for chain in chains}, {4})
            titles = [finish(chain, pile).title for chain in chains]
            self.assertEqual(sorted(titles), sorted(
                [WINNING_TITLE] + ["Your list does not end at a trusted root"] * 5 + ["A certificate is out of date"] * 5
                + ["A certificate without the CA flag"] + ["The host is outside a name constraint"]))
            good = chains[titles.index(WINNING_TITLE)]
            leaf = next(cert for cert in pile.certificates if cert["id"] == pile.leaf)
            places.add([cert["id"] for cert in above(leaf, pile)].index(good[1]))
        self.assertEqual(places, {1, 2, 3, 4})

    def test_every_game_is_fresh(self):
        piles = [oracle.draw_pile() for _ in range(60)]
        for pile in piles:
            self.assertEqual(len({cert["id"] for cert in pile.certificates}), 12)
            self.assertEqual(len({(cert["subject"], cert["key_id"]) for cert in pile.certificates}), 6)
            self.assertEqual(sum(cert["not_after"] < pile.today for cert in pile.certificates), 2)
        self.assertGreater(len({pile.leaf for pile in piles}), 50)
        self.assertGreater(len({pile.host for pile in piles}), 10)
        self.assertEqual(len({cert["key_id"] for pile in piles for cert in pile.certificates}), 360)
        places = {[cert["id"] for cert in pile.certificates].index(pile.leaf) for pile in piles}
        self.assertGreater(len(places), 5)
        areas = {next(cert for cert in pile.certificates if cert["id"] == self.good(pile)[1])["name_constraint"] is None for pile in piles}
        self.assertEqual(areas, {True, False})
        self.assertEqual(oracle.draw_pile(date(2030, 2, 28)).today, "2030-02-28")

    @staticmethod
    def good(pile):
        return next(chain for chain in every_chain(pile) if finish(chain, pile).won)

    def test_when_several_rules_are_broken_the_first_one_is_named(self):
        leaf, issuing, _, root = answer_for("the one good chain")
        for answer, title in (
            ([issuing, issuing, "cert-none"], TITLES["unknown"]),
            ([root, root], TITLES["repeat"]),
            ([issuing, leaf], TITLES["start"]),
        ):
            self.assertEqual(finish(answer).title, title, answer)

    def test_a_name_constraint_covers_the_name_and_everything_below_it(self):
        for area, host, inside in (
            (None, "mail.campus.test", True), ("campus.test", "mail.campus.test", True), ("campus.test", "campus.test", True),
            ("campus.test", "mail.mycampus.test", False), ("campus.test", "campus.test.example", False), ("mail.campus.test", "campus.test", False),
        ):
            self.assertIs(oracle.covers(area, host), inside, (area, host))

    def test_info_gives_the_same_fields_as_the_page(self):
        info = oracle.Game(EXERCISE, PILE).info()
        self.assertEqual(info, {name: FIXTURE[name] for name in ("today", "host", "leaf", "trust_store", "certificates")})
        fresh = oracle.create_game(EXERCISE).info()
        self.assertEqual(list(fresh), list(info))
        for cert in fresh["certificates"]:
            self.assertEqual(list(cert), list(info["certificates"][0]))
        game = oracle.Game(EXERCISE, PILE)
        game.info()["certificates"][0]["is_ca"] = "changed"
        for nothing in ((), (None,), ([],)):
            self.assertEqual(game.info(*nothing), info)

    def test_wrong_answers_and_extra_calls_stop_the_game(self):
        for wrong in (None, "cert-0001", 5, True, b"cert", {"leaf": "cert-0001"}, ["cert-0001", 5], ["cert-0001", None], [["cert-0001"]]):
            with self.assertRaisesRegex(TypeError, "must return a list of certificate ids"):
                oracle.create_game(EXERCISE).finish(wrong)
        for wrong, words in (
            ([], "1 to 32 ids, but it returned 0"),
            (["cert-0001"] * 33, "1 to 32 ids, but it returned 33"),
            (["cert-0001", ""], "1 to 32 characters, but one of yours has 0"),
            (["x" * 33], "1 to 32 characters, but one of yours has 33"),
        ):
            with self.assertRaisesRegex(ValueError, words):
                oracle.create_game(EXERCISE).finish(wrong)
        self.assertTrue(finish(tuple(answer_for("the one good chain"))).won)
        for wrong in (("leaf",), (0,), ("",), (None, None)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                oracle.create_game(EXERCISE).info(*wrong)
        game = oracle.create_game(EXERCISE)
        for _ in range(oracle.INFO_LIMIT):
            game.info()
        with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
            game.info()
        with self.assertRaises(ValueError):
            oracle.create_game("other")


class ProgramTests(unittest.TestCase):
    def test_a_program_gets_only_info_and_a_caught_error_still_ends_the_game(self):
        def build_input(oracle):
            self.assertEqual([name for name in dir(oracle) if not name.startswith("_")], ["info"])
            try:
                oracle.info(5)
            except TypeError:
                pass
            return ["cert-0001"]

        with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
            run_game.play(build_input, EXERCISE)

    def test_the_solution_wins_every_game(self):
        self.assertEqual({result.title for result in play(solution_text(), 200)}, {WINNING_TITLE})

    def test_the_control_without_checks_and_without_going_back_never_wins(self):
        text = solution_text()
        for old, new in CONTROL:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        self.assertFalse(any(result.won for result in play(text, 200)))

    def test_one_half_of_the_idea_is_not_enough(self):
        # Worked out by hand from the order of the pile: checks without going back win 3 games
        # in 16, and going back without checks wins 1 game in 32. The bounds are about
        # 6 standard deviations away from 375 and 62.5 wins in 2,000 games.
        for (old, new), low, high in ((CONTROL[1], 270, 480), (CONTROL[0], 15, 110)):
            wins = sum(result.won for result in play(solution_text().replace(old, new), 2000))
            self.assertTrue(low < wins < high, (new, wins))

    def test_from_the_trusted_root_down_the_checks_alone_are_enough(self):
        # The page and the README tell students this. Below the trusted root, every certificate
        # that passes the checks is part of the one good chain.
        for _ in range(200):
            self.assertTrue(run_game.play(down_from_the_root, EXERCISE).won)

    def test_the_command_line_counts_the_wins(self):
        for folder, line in (("solutions", "cross-signed-chain: 2/2 wins"), ("starters", "cross-signed-chain: 0/2 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "cross_signed_chain.py"), "--trials", "2"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()

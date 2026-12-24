# Chain of Trust Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-chain-of-trust/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/cross_signed_chain.py` and read it. It prints the pile of certificates and finds
   the certificates that can stand above the leaf.
2. Run it. Its list stops after one step, so it wins no games yet.

   ```sh
   python3 run_game.py starters/cross_signed_chain.py --trials 1
   ```

3. Change the program until it wins every game.

On Windows, type `py` instead of `python3`.

## The exercise

| File | Your program receives | It must return |
| --- | --- | --- |
| `cross_signed_chain.py` | `oracle.info()`: today's date, the host (the name of the website), the id of the leaf, the trust store and 12 certificates | a list of ids: the leaf first, the trusted root last |

Each certificate is a dictionary:

| Field | Meaning |
| --- | --- |
| `id` | a short name for this certificate in this game |
| `subject`, `issuer` | who the certificate is for, and who signed it |
| `key_id`, `issuer_key_id` | a short name for the key of the subject, and for the key of the issuer |
| `not_before`, `not_after` | the first and the last day, written as `YYYY-MM-DD` |
| `is_ca` | `True` when this certificate may sign other certificates |
| `name_constraint` | `None`, or a name such as `campus.test`. Then the CA may only be used for that name and for names that end in `.campus.test` |

The certificate of the website is called the leaf. The trust store is the list of trusted roots, and
here it holds one root. A CA (certificate authority) signs certificates. A cross-signed CA has one name
and one key, but several certificates.

In every game, five certificates carry the name of the CA that signed the leaf. The first of them in
the pile is always a wrong turn: no accepted chain goes through it.

You win when all of these are true:

1. Every id in your list belongs to a certificate in the pile, and no id comes twice.
2. The list starts with the leaf and ends at the trusted root.
3. Each certificate is signed by the next one.
4. Today is within the dates of every certificate.
5. Every certificate above the leaf has `is_ca` = `True`.
6. The host is inside every name constraint.

You may call `oracle.info()` up to 8 times per game, and you return one list.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## A hint

Run both builders in "1 · Building a path ≠ validating it" on the page. Compare what they do after
the validator says no.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first. It starts at the leaf. Another good way is to
  start at the trusted root and work down.
- `oracle.py`: makes the pile of certificates and checks your list.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The kit makes no real keys and no real signatures. One certificate is "signed by" another one when
the names and the key ids fit. The page uses real certificates and checks real signatures. Both
cover only a small part of the rules. Real software should use a maintained and reviewed library.

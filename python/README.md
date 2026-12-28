# Ed25519 Forge Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-ed25519-forge/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/small_order.py` and read it.
2. Run it. It returns an R that does not fit S, so it wins no games yet.

   ```sh
   python3 run_game.py starters/small_order.py
   ```

3. Change the program until it wins.

On Windows, type `py` instead of `python3`.

## The exercise

Your program receives a message and a public key A of small order. It returns 64 bytes that ZIP215
mode accepts as a signature on that message. A point of small order becomes the zero point when it is
multiplied by 8. Nobody who generates a key in the normal way gets such a public key.

| Call | What it gives you |
| --- | --- |
| `oracle.info()["message"]` | the message, as text |
| `oracle.info()["public_key"]` | the public key A, 32 bytes |
| `oracle.info()["small_order_points"]` | the encodings of all eight small-order points |
| `oracle.multiply_base(S)` | the point S·B as 32 bytes. Give S as 32 bytes, lowest byte first |

You may make each of the two calls up to 8 times per game. Return R (32 bytes) followed by S (32 bytes).

You win a game when three things are true:

1. ZIP215 mode accepts your 64 bytes for this message and this key.
2. S is not 0. With S = 0, even 64 zero bytes are accepted, so that does not count.
3. Strict mode rejects the same 64 bytes. It rejects every public key of small order.

When ZIP215 mode accepts your 64 bytes, the game also tries them under a normal public key and prints
what ZIP215 mode decides there.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the oracle.
The secret values stay in the other process. Your program may use 4 seconds for each game. An error, a
broken rule or more time than that ends the whole run, and the stopped game is not a win and not a loss.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: one worked answer. Try it yourself first.
- `oracle.py`: the two verification modes and the rules of the game.
- `run_game.py`: plays the games and counts the wins.
- `labkit/separate_process.py`: runs your program in its own process.
- `labkit/`: the curve arithmetic and small helper functions. You do not need to read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

The code here is made for reading. It is slow and does not protect secrets. Real programs should use a
maintained signature library, and check public keys that come from other people.

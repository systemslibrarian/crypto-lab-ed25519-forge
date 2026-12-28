"""Checks for the take-home kit. Run from this folder's parent: python3 -m unittest discover -s tests"""

import json
import secrets
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.dont_write_bytecode = True

import oracle  # noqa: E402
import run_game  # noqa: E402
from labkit import edwards  # noqa: E402

FIXTURE = json.loads((ROOT / "fixtures" / "small-order.json").read_text(encoding="utf-8"))
ANSWERS = {row["name"]: bytes.fromhex(row["signature"]) for row in FIXTURE["answers"]}
TARGET = oracle.Target(FIXTURE["message"], bytes.fromhex(FIXTURE["public_key"]))
NORMAL = oracle.Target(FIXTURE["normal_key"]["message"], bytes.fromhex(FIXTURE["normal_key"]["public_key"]))
GENUINE = bytes.fromhex(FIXTURE["normal_key"]["signature"])


def number(value):
    return value.to_bytes(32, "little")


def new_game(target=TARGET):
    return oracle.Game("small-order", target)


class CurveTests(unittest.TestCase):
    def test_published_public_keys_are_multiples_of_the_base_point(self):
        for row in FIXTURE["multiples"]:
            self.assertEqual(new_game().multiply_base(bytes.fromhex(row["s"])).hex(), row["point"])

    def test_the_small_order_points_are_the_computed_ones(self):
        self.assertEqual(sorted(point.hex() for point in oracle.SMALL_ORDER_POINTS), sorted(row["encoding"] for row in FIXTURE["small_order_points"]))
        for row in FIXTURE["small_order_points"]:
            point = edwards.decode(bytes.fromhex(row["encoding"]), strict=True)
            orders = [n for n in (1, 2, 4, 8) if edwards.multiply(n, point) == edwards.ZERO]
            self.assertEqual(orders[0], row["order"])
        self.assertEqual(edwards.decode(oracle.SMALL_ORDER_POINTS[0], strict=True), edwards.ZERO)

    def test_only_strict_decoding_rejects_a_second_way_to_write_a_point(self):
        for data in (number(edwards.P + 1), number(1 + 2**255)):  # y is not below P, and x = 0 with the sign bit
            self.assertEqual(edwards.decode(data, strict=False), edwards.ZERO)
            self.assertIsNone(edwards.decode(data, strict=True))

    def test_both_modes_decide_the_twelve_published_vectors_as_required(self):
        self.assertEqual(len(FIXTURE["speccheck"]), 12)
        for index, row in enumerate(FIXTURE["speccheck"]):
            values = [bytes.fromhex(row[name]) for name in ("signature", "message", "public_key")]
            self.assertEqual(oracle.zip215_mode(*values), row["zip215"], index)
            self.assertEqual(oracle.strict_mode(*values), row["strict"], index)


class GameTests(unittest.TestCase):
    def test_every_computed_answer_gets_the_required_decision(self):
        titles = {
            "R fits S": "ZIP215 mode accepted, strict mode rejected",
            "R fits S, plus a small-order point": "ZIP215 mode accepted, strict mode rejected",
            "64 zero bytes": "Accepted, but S is 0",
            "the zero point and S = 0": "Accepted, but S is 0",
        }
        for row in FIXTURE["answers"]:
            signature = ANSWERS[row["name"]]
            message = TARGET.message.encode()
            self.assertEqual(oracle.zip215_mode(signature, message, TARGET.public_key), row["zip215"], row["name"])
            self.assertEqual(oracle.strict_mode(signature, message, TARGET.public_key), row["strict"], row["name"])
            result = new_game().finish(signature)
            self.assertEqual(result.won, row["zip215"] and not row["strict"] and not row["s_is_zero"], row["name"])
            self.assertEqual(result.title, titles.get(row["name"], "ZIP215 mode rejected this signature"), row["name"])

    def test_each_win_condition_matters_on_its_own(self):
        self.assertTrue(oracle.judge(ANSWERS["R fits S"], TARGET).won)
        for signature, target, title in (
            (ANSWERS["R does not fit S"], TARGET, "ZIP215 mode rejected this signature"),
            (ANSWERS["64 zero bytes"], TARGET, "Accepted, but S is 0"),
            (GENUINE, NORMAL, "Both modes accepted this signature"),
        ):
            result = oracle.judge(signature, target)
            self.assertEqual((result.won, result.title), (False, title))

    def test_a_rejection_names_its_reason(self):
        for name, words in (
            ("S with L added", "S, is too large"),
            ("64 bytes 0xff", "S, is too large"),
            ("R is not a point", "R, is not a point"),
            ("R does not fit S", "R does not fit S"),
        ):
            self.assertIn(words, oracle.judge(ANSWERS[name], TARGET).detail)
        # S = L is the first number that is too large.
        self.assertIn("S, is too large", oracle.judge(bytes(32) + number(edwards.L), TARGET).detail)
        # P + 1 is another way to write y = 1, the zero point. ZIP215 mode reads it, so R is a point.
        self.assertIn("R does not fit S", oracle.judge(number(edwards.P + 1) + number(1), TARGET).detail)

    def test_one_signature_serves_every_message_and_small_order_key_but_no_normal_key(self):
        for key in oracle.SMALL_ORDER_POINTS:
            self.assertTrue(oracle.judge(ANSWERS["R fits S"], oracle.Target(oracle.fresh_target().message, key)).won)
        self.assertFalse(oracle.judge(ANSWERS["R fits S"], NORMAL).won)
        words = "under a normal public key, ZIP215 mode rejected the same 64 bytes"
        for name in ("R fits S", "64 zero bytes"):
            self.assertIn(words, new_game().finish(ANSWERS[name]).detail)
        self.assertNotIn("normal public key", new_game().finish(ANSWERS["R does not fit S"]).detail)

    def test_answers_without_the_idea_never_win(self):
        target = oracle.fresh_target()
        tries = [bytes(64), bytes([255]) * 64, number(1) * 2, target.public_key * 2, secrets.token_bytes(64)]
        for point in oracle.SMALL_ORDER_POINTS:
            tries += [point + bytes(32), point + number(1), number(1) + point]
        for signature in tries:
            self.assertFalse(oracle.judge(signature, target).won, signature.hex())

    def test_every_game_has_a_new_message_and_all_seven_keys_are_used(self):
        targets = [oracle.fresh_target() for _ in range(300)]
        self.assertEqual(len({target.message for target in targets}), 300)
        words = [target.message.split() for target in targets]
        self.assertGreater(len({row[1] for row in words}), 200)  # the amount
        self.assertGreater(len({row[-1] for row in words}), 200)  # the user
        # A key would be missing with a chance below 7 * (6/7)**300, about 10**-19.
        self.assertEqual({target.public_key for target in targets}, set(oracle.SMALL_ORDER_POINTS[1:]))
        self.assertRegex(targets[0].message, r"^Pay [1-9]\d{0,4} coins to user-[0-9a-f]{8}$")

    def test_info_gives_the_three_public_values(self):
        for arguments in ((), ([],), ((),)):
            facts = new_game().info(*arguments)
            self.assertEqual(list(facts), ["message", "public_key", "small_order_points"])
            self.assertEqual((facts["message"], facts["public_key"]), TARGET)
            self.assertEqual(facts["small_order_points"], list(oracle.SMALL_ORDER_POINTS))

    def test_wrong_answers_arguments_and_extra_calls_stop_the_game(self):
        good = ANSWERS["R fits S"]
        for wrong in (None, 7, "", good.hex(), list(good), (good[:32], good[32:])):
            with self.assertRaisesRegex(TypeError, "one bytes value of 64 bytes"):
                new_game().finish(wrong)
        for length in (0, 32, 63, 65):
            with self.assertRaisesRegex(ValueError, f"returned {length}$"):
                new_game().finish(bytes(length))
        for wrong in (("message",), (None,), ([1],), (1, 2)):
            with self.assertRaisesRegex(TypeError, "nothing between the parentheses"):
                new_game().info(*wrong)
        for wrong in ((), (5,), ("5",), (bytes(31),), (bytes(33),), ([1] * 32,), (number(1), 1)):
            with self.assertRaisesRegex(TypeError, "exactly 32 bytes"):
                new_game().multiply_base(*wrong)
        for too_large in (edwards.L, 2**256 - 1):
            with self.assertRaisesRegex(ValueError, "S is too large"):
                new_game().multiply_base(number(too_large))
        for limit, call in ((oracle.INFO_LIMIT, lambda game: game.info()), (oracle.MULTIPLY_LIMIT, lambda game: game.multiply_base(number(1)))):
            self.assertEqual(limit, 8)
            game = new_game()
            for _ in range(limit):
                call(game)
            with self.assertRaisesRegex(RuntimeError, "at most 8 calls"):
                call(game)


class ProgramTests(unittest.TestCase):
    def test_the_solution_wins_and_the_control_and_the_starter_lose(self):
        solution = ROOT / "solutions" / "small_order.py"
        source = solution.read_text(encoding="utf-8")
        control = source.replace("R = oracle.multiply_base(S)", 'R = info["public_key"]')
        self.assertNotEqual(control, source)
        start = run_game.load_program(solution)
        namespace = {}
        exec(control, namespace)
        for _ in range(7):
            self.assertTrue(run_game.play(start(), "small-order").won)
            self.assertEqual(run_game.play(namespace["forge"], "small-order").title, "ZIP215 mode rejected this signature")

    def test_the_command_line_picks_the_exercise_and_counts(self):
        for folder, line in (("solutions", "small-order: 3/3 wins"), ("starters", "small-order: 0/3 wins")):
            command = [sys.executable, "-B", str(ROOT / "run_game.py"), str(ROOT / folder / "small_order.py"), "--trials", "3"]
            done = subprocess.run(command, capture_output=True, text=True, check=True)
            self.assertIn(line, done.stdout)


if __name__ == "__main__":
    unittest.main()

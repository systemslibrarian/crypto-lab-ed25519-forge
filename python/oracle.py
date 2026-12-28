"""The Ed25519 Forge game: a signature for a public key of small order.

Every game writes a new message and picks one of the seven small-order public keys. Your job
is to return 64 bytes, R + S, that ZIP215 mode accepts as a signature on that message. Strict
mode must reject the same bytes, and S must not be 0.

This file is a separate Python version of the two verification modes on the page. It uses
only the Python standard library.
"""

import hashlib
import secrets
from collections import namedtuple

from labkit import edwards

EXERCISES = ("small-order",)
INFO_LIMIT = 8
MULTIPLY_LIMIT = 8

# The eight points that become the zero point when they are multiplied by 8. The first one is
# the zero point itself. Nobody who generates a key in the normal way gets one of the others.
SMALL_ORDER_POINTS = tuple(
    bytes.fromhex(text)
    for text in (
        "0100000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    )
)

Target = namedtuple("Target", "message public_key")
Result = namedtuple("Result", "won title detail")


def accepts(signature, message, public_key, strict):
    """The check of both modes: is 8 * (R + k*A - S*B) the zero point?"""
    A = edwards.decode(public_key, strict)
    R = edwards.decode(signature[:32], strict)
    S = int.from_bytes(signature[32:], "little")
    if A is None or R is None or S >= edwards.L:
        return False
    if strict and edwards.multiply(8, A) == edwards.ZERO:  # strict mode only: no key of small order
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % edwards.L
    total = edwards.add(R, edwards.multiply(k, A))
    total = edwards.add(total, edwards.negative(edwards.multiply(S, edwards.BASE)))
    return edwards.multiply(8, total) == edwards.ZERO


def zip215_mode(signature, message, public_key):
    return accepts(signature, message, public_key, strict=False)


def strict_mode(signature, message, public_key):
    return accepts(signature, message, public_key, strict=True)


def rejection_reason(signature):
    """Say why ZIP215 mode rejected."""
    if int.from_bytes(signature[32:], "little") >= edwards.L:
        return "the second half, S, is too large: use a number from 1 to 2**252, lowest byte first"
    if edwards.decode(signature[:32], strict=False) is None:
        return "the first half, R, is not a point on the curve"
    return "R does not fit S: 8 * (R + k*A - S*B) is not the zero point"


def judge(signature, target):
    """Check one answer with both modes and name the first thing that went wrong."""
    message = target.message.encode("utf-8")
    if not zip215_mode(signature, message, target.public_key):
        return Result(False, "ZIP215 mode rejected this signature", rejection_reason(signature))
    if signature[32:] == bytes(32):
        return Result(False, "Accepted, but S is 0", "with S = 0 even 64 zero bytes are accepted, so it does not count")
    if strict_mode(signature, message, target.public_key):
        return Result(False, "Both modes accepted this signature", "strict mode has to reject the same 64 bytes")
    return Result(True, "ZIP215 mode accepted, strict mode rejected", f'a signature on "{target.message}"')


def fresh_target():
    """A new message, and one of the seven small-order keys that are not the zero point."""
    message = f"Pay {2 + secrets.randbelow(65536)} coins to user-{secrets.token_hex(4)}"
    return Target(message, secrets.choice(SMALL_ORDER_POINTS[1:]))


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, target=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._target = target or fresh_target()
        # A normal public key is a secret number times the base point. The secret number is not kept.
        self._normal_key = edwards.encode(edwards.multiply(1 + secrets.randbelow(edwards.L - 1), edwards.BASE))
        self._info_calls = 0
        self._multiply_calls = 0

    def info(self, *arguments):
        """The message to sign, the public key, and the list of the small-order points."""
        self._info_calls += 1
        if self._info_calls > INFO_LIMIT:
            raise RuntimeError(f"this game allows at most {INFO_LIMIT} calls to info()")
        if arguments not in ((), ([],), ((),)):  # an empty list counts as nothing, as on the page
            raise TypeError("call oracle.info() with nothing between the parentheses")
        return {
            "message": self._target.message,
            "public_key": self._target.public_key,
            "small_order_points": list(SMALL_ORDER_POINTS),
        }

    def multiply_base(self, *arguments):
        """The point S*B as 32 bytes. Give S as 32 bytes, lowest byte first."""
        self._multiply_calls += 1
        if self._multiply_calls > MULTIPLY_LIMIT:
            raise RuntimeError(f"this game allows at most {MULTIPLY_LIMIT} calls to multiply_base()")
        if len(arguments) != 1 or not isinstance(arguments[0], bytes) or len(arguments[0]) != 32:
            raise TypeError(
                "oracle.multiply_base(s) needs S as one bytes value of exactly 32 bytes, "
                'for example (5).to_bytes(32, "little")'
            )
        S = int.from_bytes(arguments[0], "little")
        if S >= edwards.L:
            raise ValueError('oracle.multiply_base(s): S is too large. Use a number up to 2**252, with the lowest byte first ("little")')
        return edwards.encode(edwards.multiply(S, edwards.BASE))

    def finish(self, answer):
        if not isinstance(answer, bytes):
            raise TypeError("forge(oracle) must return the signature as one bytes value of 64 bytes: R + S")
        if len(answer) != 64:
            raise ValueError(f"forge(oracle) must return exactly 64 bytes, 32 for R and 32 for S, but it returned {len(answer)}")
        result = judge(answer, self._target)
        message = self._target.message.encode("utf-8")
        if zip215_mode(answer, message, self._target.public_key):
            decision = "accepted" if zip215_mode(answer, message, self._normal_key) else "rejected"
            result = result._replace(detail=f"{result.detail}; under a normal public key, ZIP215 mode {decision} the same 64 bytes")
        return result


def create_game(exercise):
    return Game(exercise)

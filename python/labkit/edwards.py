"""Arithmetic on the curve of Ed25519, written to be read. For this classroom game only.

It is slow, it does not protect secrets, and it is not a signing library. The tests compare it
with the published values of RFC 8032 and with the twelve vectors of ed25519-speccheck.
"""

P = 2**255 - 19  # all coordinates are numbers modulo P
L = 2**252 + 27742317777372353535851937790883648493  # L times the base point is the zero point
D = -121665 * pow(121666, -1, P) % P
ROOT_OF_MINUS_ONE = pow(2, (P - 1) // 4, P)
ZERO = (0, 1)  # the zero point: adding it changes nothing


def add(one, two):
    """Add two points. This is the formula in the tab "The Math" on the page."""
    (x1, y1), (x2, y2) = one, two
    t = D * x1 * x2 * y1 * y2 % P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, -1, P) % P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, -1, P) % P
    return x3, y3


def negative(point):
    x, y = point
    return -x % P, y


def multiply(number, point):
    """Add a point to itself `number` times, by doubling and adding."""
    total = ZERO
    while number:
        if number & 1:
            total = add(total, point)
        point = add(point, point)
        number >>= 1
    return total


def encode(point):
    """32 bytes: y with the lowest byte first, and the last bit of x in the highest bit."""
    x, y = point
    return (y | (x & 1) << 255).to_bytes(32, "little")


def decode(data, strict):
    """Read 32 bytes as a point, or return None. Strict decoding allows one spelling per point."""
    number = int.from_bytes(data, "little")
    sign, y = number >> 255, number % 2**255
    if strict and y >= P:
        return None
    y %= P
    square = (y * y - 1) * pow(D * y * y + 1, -1, P) % P
    x = pow(square, (P + 3) // 8, P)
    if x * x % P != square:
        x = x * ROOT_OF_MINUS_ONE % P
    if x * x % P != square:
        return None
    if strict and x == 0 and sign:
        return None
    return (x if x & 1 == sign else -x % P), y


BASE = decode(bytes.fromhex("58" + 31 * "66"), strict=True)  # the base point B

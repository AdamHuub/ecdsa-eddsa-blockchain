"""Ed25519 finite field and twisted Edwards curve constants (Layer 1)."""

from typing import Tuple

Point = Tuple[int, int]

# Field prime p = 2^255 - 19
P: int = 2**255 - 19

# Prime-order subgroup size L
L: int = 2**252 + 27742317777372353535851937790883648493

# Curve equation: -x^2 + y^2 = 1 + d * x^2 * y^2 (mod P), where a = -1
D: int = (-121665 * pow(121666, -1, P)) % P

# Neutral element (identity point)
IDENTITY: Point = (0, 1)

# sqrt(-1) mod P, used during point decompression
SQRT_M1: int = pow(2, (P - 1) // 4, P)

# Official RFC 8032 base point B = (Bx, By)
Bx: int = 15112221349535400772501151409588531511454012693041857206046113283949847762202
By: int = (4 * pow(5, -1, P)) % P
B: Point = (Bx, By)


def mod_inv(x: int) -> int:
    """Return the modular multiplicative inverse of x modulo P."""
    if x % P == 0:
        raise ZeroDivisionError("Cannot compute modular inverse of 0 mod P")
    return pow(x, -1, P)


def is_on_curve(point: Point) -> bool:
    """Return True if point (x, y) satisfies -x^2 + y^2 = 1 + d*x^2*y^2 (mod P)."""
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0

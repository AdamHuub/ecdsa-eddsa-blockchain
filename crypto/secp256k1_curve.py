"""Elliptic curve arithmetic for secp256k1 (ECDSA Layers 1 and 2)."""

from typing import Optional, Tuple

Point = Tuple[int, int]

# paramètres officiels de secp256k1 y^2 = x^3 + 7 , G d'order N.
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
A = 0
B = 7
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G: Point = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
IDENTITY: Point = (None, None)  # Élément neutre du groupe (point à l'infini )

#calcule l'inverse multiplicatif de value modulo P
def mod_inv(value: int) -> int:
    value %= P
    if value == 0:
        raise ZeroDivisionError("Cannot compute modular inverse of 0")
    return pow(value, -1, P)

# Vérifie si un point (x, y) appartient à secp256k1 (y^2 = x^3 + 7 mod P) ou est IDENTITY.
def is_on_curve(point: Point) -> bool:
    if point is IDENTITY:
        return True
    x, y = point
    if not isinstance(x, int) or not isinstance(y, int):
        return False
    x %= P
    y %= P
    return (y * y - x * x * x - A * x - B) % P == 0

# Calcule 2*p =p+p sur secp256k1 via la pente de la tangente
def point_double(point: Point) -> Point:
    if point is IDENTITY:
        return IDENTITY
    x1, y1 = point
    if y1 % P == 0:
        return IDENTITY
    slope = (3 * x1 * x1 + A) * mod_inv(2 * y1) % P
    x3 = (slope * slope - 2 * x1) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return x3, y3

# Additionne deux points p1 et p2 selon la loi de groupe de secp256k1
def point_add(p1: Point, p2: Point) -> Point:
    if p1 is IDENTITY:
        return p2
    if p2 is IDENTITY:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return IDENTITY
    if p1 == p2:
        return point_double(p1)
    slope = (y2 - y1) * mod_inv(x2 - x1) % P
    x3 = (slope * slope - x1 - x2) % P
    y3 = (slope * (x1 - x3) - y1) % P
    return x3, y3

# Calcule k*P en O(log k) par l'algorithme double-and-add après réduction modulo N.
def scalar_mult(k: int, point: Point) -> Point:
    if not isinstance(k, int):
        raise TypeError("scalar must be an integer")
    if k < 0:
        k = -k
        point = (point[0] % P, (-point[1]) % P) if point is not IDENTITY else IDENTITY
    k %= N
    result = IDENTITY
    addend = point
    # Double-and-add computes the scalar multiple using the binary digits of k.
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result

# Encode un point en format compressé (33 octets : 0x02/0x03 || x) ou 65 octets non compressé (0x04 || x || y).
def encode_point(point: Point, compressed: bool = True) -> bytes:
    if point is IDENTITY:
        raise ValueError("Cannot encode the identity point")
    x, y = point
    if not is_on_curve(point):
        raise ValueError("Point is not on secp256k1")
    if compressed:
        prefix = 0x02 | (y & 1)
        return bytes([prefix]) + (x % P).to_bytes(32, "big")
    return b"\x04" + (x % P).to_bytes(32, "big") + (y % P).to_bytes(32, "big")

# Décode 33 ou 65 octets en point de la courbe ; retrouve y via (P + 1)//4 car P ≡ 3 (mod 4).
def decode_point(data: bytes) -> Optional[Point]:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        return None
    raw = bytes(data)
    if len(raw) == 33 and raw[0] in (0x02, 0x03):
        x = int.from_bytes(raw[1:], "big")
        if x >= P:
            return None
        y_squared = (pow(x, 3, P) + B) % P
        # Since P % 4 == 3, this exponent computes a square root modulo P.
        y = pow(y_squared, (P + 1) // 4, P)
        if pow(y, 2, P) != y_squared:
            return None
        if (y & 1) != (raw[0] & 1):
            y = P - y
        return (x, y) if is_on_curve((x, y)) else None
    if len(raw) == 65 and raw[0] == 0x04:
        x = int.from_bytes(raw[1:33], "big")
        y = int.from_bytes(raw[33:], "big")
        point = (x, y)
        return point if is_on_curve(point) else None
    return None


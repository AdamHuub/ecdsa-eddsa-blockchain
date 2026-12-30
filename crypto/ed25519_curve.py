# Ed25519 finite field and twisted Edwards curve math (Layers 1 & 2)

from typing import List, Optional, Tuple

Point = Tuple[int, int]
ExtendedPoint = Tuple[int, int, int, int]

# ---------------------------------------------------------------------------
# Layer 1: Finite Field & Twisted Edwards Curve Constants (RFC 8032)
# ---------------------------------------------------------------------------

# Field prime p = 2^255 - 19
P: int = 2**255 - 19

# Prime-order subgroup size L
L: int = 2**252 + 27742317777372353535851937790883648493

# Curve equation: -x^2 + y^2 = 1 + d * x^2 * y^2 (mod P), where a = -1
D: int = (-121665 * pow(121666, -1, P)) % P
K_2D: int = (2 * D) % P

# Neutral element (identity point)
IDENTITY: Point = (0, 1)
EXT_IDENTITY: ExtendedPoint = (0, 1, 1, 0)

# sqrt(-1) mod P, used during point decompression
SQRT_M1: int = pow(2, (P - 1) // 4, P)

# Official RFC 8032 base point B = (Bx, By)
Bx: int = 15112221349535400772501151409588531511454012693041857206046113283949847762202
By: int = (4 * pow(5, -1, P)) % P
B: Point = (Bx, By)


# Modular inverse mod P, raises error if x is 0
def mod_inv(x: int) -> int:
    if x % P == 0:
        raise ZeroDivisionError("Cannot compute modular inverse of 0 mod P")
    return pow(x, -1, P)


# Check if (x, y) sits on -x^2 + y^2 = 1 + d*x^2*y^2 (mod P)
def is_on_curve(point: Point) -> bool:
    x, y = point
    return (-x * x + y * y - 1 - D * x * x * y * y) % P == 0


# ---------------------------------------------------------------------------
# Layer 2: Extended Projective Coordinates (X, Y, Z, T) & Group Operations
# ---------------------------------------------------------------------------


# Convert affine (x, y) to extended coords (X, Y, Z, T) with Z = 1
def to_extended(point: Point) -> ExtendedPoint:
    x = point[0] % P
    y = point[1] % P
    return (x, y, 1, (x * y) % P)


# Convert extended coords back to affine (x, y) using only 1 mod_inv
def to_affine(ep: ExtendedPoint) -> Point:
    X, Y, Z, _ = ep
    inv_z = mod_inv(Z)
    return ((X * inv_z) % P, (Y * inv_z) % P)


# Compare two extended points by cross-multiplying, avoids mod_inv
def ext_point_equal(p1: ExtendedPoint, p2: ExtendedPoint) -> bool:
    X1, Y1, Z1, _ = p1
    X2, Y2, Z2, _ = p2
    return (X1 * Z2 - X2 * Z1) % P == 0 and (Y1 * Z2 - Y2 * Z1) % P == 0


# Unified extended point addition (RFC 8032 5.1.4), works for all cases with no if/else
def ext_point_add(p1: ExtendedPoint, p2: ExtendedPoint) -> ExtendedPoint:
    X1, Y1, Z1, T1 = p1
    X2, Y2, Z2, T2 = p2

    # Inversion-free Edwards addition steps (A..H)
    A = ((Y1 - X1) * (Y2 - X2)) % P
    B_ = ((Y1 + X1) * (Y2 + X2)) % P
    C = (T1 * K_2D * T2) % P
    D_ = (2 * Z1 * Z2) % P
    E = (B_ - A) % P
    F = (D_ - C) % P
    G = (D_ + C) % P
    H = (B_ + A) % P
    return ((E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P)


# Fast point doubling in extended coords
def ext_point_double(p: ExtendedPoint) -> ExtendedPoint:
    X1, Y1, Z1, _ = p

    A = (X1 * X1) % P
    B_ = (Y1 * Y1) % P
    C = (2 * Z1 * Z1) % P
    H = (A + B_) % P
    E = (H - (X1 + Y1) * (X1 + Y1)) % P
    G = (A - B_) % P
    F = (C + G) % P
    return ((E * F) % P, (G * H) % P, (F * G) % P, (E * H) % P)


EXT_B: ExtendedPoint = to_extended(B)


# Precompute 64x16 4-bit window table for base point B so each nibble is 1 lookup
def _build_base_table() -> List[List[ExtendedPoint]]:
    table: List[List[ExtendedPoint]] = []
    base = EXT_B
    for _ in range(64):
        row: List[ExtendedPoint] = [EXT_IDENTITY]
        acc = EXT_IDENTITY
        # accumulate 1..15 * base, then jump to 16 * base for the next nibble
        for _ in range(15):
            acc = ext_point_add(acc, base)
            row.append(acc)
        table.append(row)
        base = ext_point_add(acc, base)  # 16 * base
    return table


_BASE_TABLE: List[List[ExtendedPoint]] = _build_base_table()


# Multiply k * B using the precomputed table (at most 64 adds, zero doublings)
def scalar_mult_base_ext(k: int) -> ExtendedPoint:
    # reduce mod L since B has order L
    k %= L
    result = EXT_IDENTITY
    window_idx = 0
    while k > 0:
        # grab 4 bits at a time
        nibble = k & 0xF
        if nibble:
            result = ext_point_add(result, _BASE_TABLE[window_idx][nibble])
        k >>= 4
        window_idx += 1
    return result


# Same as above but returns affine (x, y)
def scalar_mult_base(k: int) -> Point:
    return to_affine(scalar_mult_base_ext(k))


# Shamir's trick: compute u*P + v*Q in one loop instead of two separate multiplications
def shamir_double_scalar_mult(
    u: int, p_ext: ExtendedPoint, v: int, q_ext: ExtendedPoint
) -> ExtendedPoint:
    # handle negative scalars by negating X and T
    if u < 0:
        p_ext = (-p_ext[0] % P, p_ext[1], p_ext[2], -p_ext[3] % P)
        u = -u
    if v < 0:
        q_ext = (-q_ext[0] % P, q_ext[1], q_ext[2], -q_ext[3] % P)
        v = -v

    # precompute P + Q once
    pq_ext = ext_point_add(p_ext, q_ext)
    result = EXT_IDENTITY
    bits = max(u.bit_length(), v.bit_length())

    # walk bits MSB to LSB, double once and add P, Q, or P+Q
    for i in range(bits - 1, -1, -1):
        result = ext_point_double(result)
        bu = (u >> i) & 1
        bv = (v >> i) & 1
        if bu and bv:
            result = ext_point_add(result, pq_ext)
        elif bu:
            result = ext_point_add(result, p_ext)
        elif bv:
            result = ext_point_add(result, q_ext)

    return result


# Add two affine points using extended coords underneath
def point_add(p1: Point, p2: Point) -> Point:
    # Old affine formula (2 mod_inv calls per addition):
    # x1, y1 = p1; x2, y2 = p2
    # x1x2 = (x1 * x2) % P; y1y2 = (y1 * y2) % P; dxxyy = (D * x1x2 * y1y2) % P
    # return (((x1*y2 + y1*x2) * mod_inv(1 + dxxyy)) % P, ((y1y2 + x1x2) * mod_inv(1 - dxxyy)) % P)
    return to_affine(ext_point_add(to_extended(p1), to_extended(p2)))


# Compute k * point (uses fast base table if point is B, else double-and-add)
def scalar_mult(k: int, point: Point) -> Point:
    if point == B:
        return scalar_mult_base(k)

    # for negative k, flip x (-x mod P, y)
    if k < 0:
        point = (-point[0] % P, point[1] % P)
        k = -k

    result = EXT_IDENTITY
    addend = to_extended(point)

    # binary double-and-add in extended coords
    while k > 0:
        if k & 1:
            result = ext_point_add(result, addend)
        addend = ext_point_double(addend)
        k >>= 1

    return to_affine(result)


# Pack y (255 bits) + x parity in bit 255 into 32 little-endian bytes
def encode_point(point: Point) -> bytes:
    x = point[0] % P
    y = point[1] % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


# Unpack 32 bytes back into (x, y), returns None if invalid
def decode_point(data: bytes) -> Optional[Point]:
    if not isinstance(data, (bytes, bytearray)) or len(data) != 32:
        return None

    # split sign bit (bit 255) and y (lower 255 bits)
    y_raw = int.from_bytes(data, "little")
    sign_bit = (y_raw >> 255) & 1
    y = y_raw & ((1 << 255) - 1)

    # reject non-canonical y >= P
    if y >= P:
        return None

    # solve x^2 = (y^2 - 1) / (d*y^2 + 1) mod P and take root
    x2 = ((y * y - 1) * mod_inv(D * y * y + 1)) % P
    x = pow(x2, (P + 3) // 8, P)

    # if first root misses, multiply by sqrt(-1) and check again
    if (x * x - x2) % P != 0:
        x = (x * SQRT_M1) % P
        if (x * x - x2) % P != 0:
            return None

    # reject negative zero (x == 0 with sign bit 1)
    if x == 0 and sign_bit == 1:
        return None

    # flip x if its parity doesnt match the sign bit
    if (x & 1) != sign_bit:
        x = P - x

    return (x, y)


if __name__ == "__main__":
    # Quick sanity checks for layers 1 and 2
    assert is_on_curve(IDENTITY)
    assert is_on_curve(B)

    assert point_add(B, IDENTITY) == B
    assert point_add(B, B) == scalar_mult(2, B)
    assert to_affine(ext_point_double(EXT_B)) == point_add(B, B)
    assert scalar_mult(L, B) == IDENTITY
    assert scalar_mult_base(L) == IDENTITY
    assert to_affine(shamir_double_scalar_mult(7, EXT_B, 11, EXT_B)) == scalar_mult(18, B)

    encoded_b = encode_point(B)
    assert encoded_b.hex() == "5866666666666666666666666666666666666666666666666666666666666666"
    assert decode_point(encoded_b) == B

    assert decode_point(b"") is None
    assert decode_point(P.to_bytes(32, "little")) is None
    assert decode_point((1 | (1 << 255)).to_bytes(32, "little")) is None

    non_curve_y = next(
        cand for cand in range(2, 20) if decode_point(cand.to_bytes(32, "little")) is None
    )
    assert decode_point(non_curve_y.to_bytes(32, "little")) is None

    print("All Ed25519 Layer 1 & 2 (Extended Projective + Base Table + Shamir) checks passed!")

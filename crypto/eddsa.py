"""Ed25519 key expansion, clamping, and RFC 8032 signing/verification (Layers 3 & 4)."""

import hashlib
import secrets
from typing import Tuple

from .base import SignatureScheme
from .ed25519_curve import (
    B,
    EXT_B,
    L,
    P,
    decode_point,
    encode_point,
    ext_point_equal,
    point_add,
    scalar_mult,
    scalar_mult_base,
    shamir_double_scalar_mult,
    to_extended,
)


# ---------------------------------------------------------------------------
# Layer 3: Key Expansion & Clamping (RFC 8032 Section 5.1.5)
# ---------------------------------------------------------------------------


def expand_private_key(seed: bytes) -> Tuple[int, bytes]:
    """Expand a 32-byte Ed25519 seed into (clamped_scalar_a, nonce_prefix)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 private key seed must be exactly 32 bytes")

    h = bytearray(hashlib.sha512(seed).digest())

    h[0] &= 248
    h[31] &= 127
    h[31] |= 64

    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    return a, prefix


# ---------------------------------------------------------------------------
# Layer 4: RFC 8032 Signing & Verification
# ---------------------------------------------------------------------------


class EdDSAScheme(SignatureScheme):
    """EdDSA (Ed25519) signature scheme following RFC 8032."""

    name: str = "EdDSA"

    def derive_public_key(self, private_key: bytes) -> bytes:
        """Derive the 32-byte compressed public key from a 32-byte seed."""
        a, _ = expand_private_key(private_key)
        return encode_point(scalar_mult_base(a))

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Generate a random (seed, public_key) pair."""
        seed = secrets.token_bytes(32)
        pubkey = self.derive_public_key(seed)
        return seed, pubkey

    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Sign message bytes deterministically using RFC 8032 Ed25519."""
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError("message must be bytes or bytearray")
        msg = bytes(message)

        a, prefix = expand_private_key(private_key)
        a_bytes = encode_point(scalar_mult_base(a))

        r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
        r_bytes = encode_point(scalar_mult_base(r))

        k = int.from_bytes(hashlib.sha512(r_bytes + a_bytes + msg).digest(), "little") % L
        s = (r + k * a) % L

        return r_bytes + s.to_bytes(32, "little")

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify an RFC 8032 Ed25519 signature."""
        if (
            not isinstance(public_key, (bytes, bytearray))
            or len(public_key) != 32
            or not isinstance(signature, (bytes, bytearray))
            or len(signature) != 64
            or not isinstance(message, (bytes, bytearray))
        ):
            return False

        pub = bytes(public_key)
        msg = bytes(message)
        r_bytes = bytes(signature[:32])
        s_bytes = bytes(signature[32:])

        s = int.from_bytes(s_bytes, "little")
        if s >= L:
            return False

        a_point = decode_point(pub)
        r_point = decode_point(r_bytes)
        if a_point is None or r_point is None:
            return False

        k = int.from_bytes(hashlib.sha512(r_bytes + pub + msg).digest(), "little") % L

        # Old verification (two separate scalar multiplications):
        # return scalar_mult(s, B) == point_add(r_point, scalar_mult(k, a_point))

        # New verification using Shamir's trick (single pass for S*B + k*(-A) == R):
        neg_a = (-a_point[0] % P, a_point[1])
        lhs_ext = shamir_double_scalar_mult(s, EXT_B, k, to_extended(neg_a))
        return ext_point_equal(lhs_ext, to_extended(r_point))

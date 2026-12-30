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

# Ed25519 key expansion, clamping, and RFC 8032 signing/verification (Layers 3 & 4)


# ---------------------------------------------------------------------------
# Layer 3: Key Expansion & Clamping (RFC 8032 Section 5.1.5)
# ---------------------------------------------------------------------------

# Expand a 32-byte Ed25519 seed into (clamped_scalar_a, nonce_prefix)
def expand_private_key(seed: bytes) -> Tuple[int, bytes]:
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 private key seed must be exactly 32 bytes")

    # Hash the 32-byte seed with SHA-512
    h = bytearray(hashlib.sha512(seed).digest())

    # Clamping (RFC 8032): clear bottom 3 bits (multiple of 8), clear bit 255, set bit 254
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64

    # First 32 bytes = clamped scalar a, last 32 bytes = nonce prefix
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    return a, prefix


# ---------------------------------------------------------------------------
# Layer 4: RFC 8032 Signing & Verification
# ---------------------------------------------------------------------------


class EdDSAScheme(SignatureScheme):
    # EdDSA (Ed25519) signature scheme following RFC 8032.

    name: str = "EdDSA"

    # Derive the 32-byte compressed public key from a 32-byte seed.
    def derive_public_key(self, private_key: bytes) -> bytes:
        a, _ = expand_private_key(private_key)
        return encode_point(scalar_mult_base(a))

    # Generate a random (seed, public_key) pair.
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        seed = secrets.token_bytes(32)
        pubkey = self.derive_public_key(seed)
        return seed, pubkey

    ## Layer 4 Signing

    #Sign message bytes deterministically using RFC 8032 Ed25519.
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError("message must be bytes or bytearray")
        msg = bytes(message)

        # Generating the private key and the private prefix from the seed
        seed = private_key
        a, prefix = expand_private_key(seed)

        # Derive the public key from the private key
        A = encode_point(scalar_mult_base(a))

        #The nonce r using the prefix 
        r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L

        # Deriving the comitement R
        R = encode_point(scalar_mult_base(r))

        # Last part Calculate the S and the challenge k
        k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % L
        S = (r + k * a) % L

        return R + S.to_bytes(32, "little")

    ## Layer 4 Verification

    #Verify an RFC 8032 Ed25519 signature.
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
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
        R = bytes(signature[:32])
        S = bytes(signature[32:])

        # Check that the signature is valid
        s = int.from_bytes(S, "little")
        if s >= L:
            return False

        # Decompressing to points
        A_point = decode_point(pub)
        R_point = decode_point(R)

        # If either point is invalid, the signature is invalid
        if A_point is None or R_point is None:
            return False
        # Compute the challenge k and verify the signature equation
        k = int.from_bytes(hashlib.sha512(R + pub + msg).digest(), "little") % L

        # Rewrite s*B = R + k*A as s*B + k*(-A) = R and check with Shamir + projective equal (no mod_inv)
        # return scalar_mult(s, B) == point_add(R_point, scalar_mult(k, A_point))
        neg_a = (-A_point[0] % P, A_point[1])
        lhs_ext = shamir_double_scalar_mult(s, EXT_B, k, to_extended(neg_a))
        return ext_point_equal(lhs_ext, to_extended(R_point))

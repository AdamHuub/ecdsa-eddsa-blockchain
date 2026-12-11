"""Ed25519 key expansion and clamping (Layer 3, RFC 8032)."""

import hashlib
from typing import Tuple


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

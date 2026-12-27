"""Compatibility and integration adapters for Phase D security demos.

Why this file exists:
    It intentionally lives inside ``attacks/`` so Yasser's branch never edits
    teammate-owned files (``crypto/*`` or ``blockchain/*``), avoiding merge
    conflicts while keeping everything runnable RIGHT NOW:

    1. Uses Akram's ``crypto.secp256k1_curve`` and ``crypto.ecdsa.ECDSAScheme``
       automatically once merged into ``main``, and falls back to an exact
       pure-Python ``secp256k1`` + RFC 6979 implementation beforehand.
    2. Uses Adlane's real ``EdDSAScheme`` from ``crypto.eddsa`` and ``L`` from
       ``crypto.ed25519_curve``.
    3. Wraps Adem's real ``Transaction``, ``MerkleTree``, ``Block``, and
       ``Blockchain`` in ``DualSchemeBlockchain`` to add dual-scheme signature
       verification, optional ``low-s`` enforcement, per-sender ``account_nonce``
       anti-replay tracking, and account balance tracking.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import secrets
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Add the repository root to sys.path so imports like `from crypto.base import ...`
# work even when a script inside `attacks/` is executed directly.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from crypto.base import SignatureScheme
from crypto.ed25519_curve import L as ED25519_L  # Ed25519 prime subgroup order L
from crypto.eddsa import EdDSAScheme  # Adlane's real RFC 8032 EdDSA implementation

# ---------------------------------------------------------------------------
# secp256k1 / ECDSA loader
# Try Akram's modules first; if not merged yet, use the pure-Python fallback.
# ---------------------------------------------------------------------------

Point = Tuple[int, int]

try:
    from crypto import secp256k1_curve as _secp
    from crypto.ecdsa import ECDSAScheme as _RealECDSAScheme
    from crypto.ecdsa import rfc6979_nonce as _real_rfc6979_nonce

    # Re-export Akram's secp256k1 constants and curve arithmetic.
    P: int = _secp.P
    A: int = _secp.A
    B: int = _secp.B
    N: int = _secp.N
    G: Point = _secp.G
    IDENTITY: Point = _secp.IDENTITY
    mod_inv = _secp.mod_inv
    is_on_curve = _secp.is_on_curve
    point_double = _secp.point_double
    point_add = _secp.point_add
    scalar_mult = _secp.scalar_mult
    encode_point = _secp.encode_point
    decode_point = _secp.decode_point
    rfc6979_nonce = _real_rfc6979_nonce
    ECDSAScheme = _RealECDSAScheme
    IS_FALLBACK_ECDSA = False

    def bits2int(data: bytes, qlen: int) -> int:
        """Convert big-endian hash bytes to an integer truncated to qlen bits (RFC 6979)."""
        value = int.from_bytes(data, "big")
        excess = len(data) * 8 - qlen
        if excess > 0:
            # Keep only the leftmost qlen bits if the hash is longer than N.
            value >>= excess
        return value

except ImportError:
    # Akram's branch is not merged yet, so activate the exact local fallback.
    IS_FALLBACK_ECDSA = True

    # Two-moduli rule in secp256k1 (NEVER mix P and N):
    #   - P is the FIELD PRIME used for curve point coordinates (x, y).
    #   - N is the SUBGROUP ORDER (cycle length of G) used for private keys,
    #     signing nonces (k), and signature scalars (r, s).
    # Curve equation (short Weierstrass form): y^2 = x^3 + A*x + B (mod P).
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    A = 0
    B = 7
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

    # G is the fixed public generator (base point) shared by all secp256k1 users.
    G = (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    )
    # IDENTITY represents the abstract "point at infinity" O (neutral element: P + O = P).
    IDENTITY = (None, None)  # type: ignore[assignment]

    def mod_inv(value: int, modulus: int = P) -> int:
        """Compute modular division: value^(-1) mod modulus (so value * inv == 1)."""
        value %= modulus
        if value == 0:
            # Zero has no multiplicative inverse in modular arithmetic.
            raise ZeroDivisionError("Cannot compute modular inverse of 0")
        return pow(value, -1, modulus)

    def is_on_curve(point: Point) -> bool:
        """Check whether (x, y) satisfies y^2 == x^3 + A*x + B (mod P)."""
        if point is IDENTITY:
            return True
        x, y = point
        if not isinstance(x, int) or not isinstance(y, int):
            return False
        x %= P
        y %= P
        return (y * y - (x * x * x + A * x + B)) % P == 0

    def point_double(point: Point) -> Point:
        """Compute P + P using the Weierstrass tangent line formula."""
        if point is IDENTITY:
            return IDENTITY
        x1, y1 = point
        if y1 % P == 0:
            # Vertical tangent line intersects the curve at infinity (O).
            return IDENTITY
        # Tangent slope: lambda = (3*x1^2 + A) / (2*y1) mod P
        slope = (3 * x1 * x1 + A) * mod_inv(2 * y1, P) % P
        # Reflect the third intersection point across the x-axis.
        x3 = (slope * slope - 2 * x1) % P
        y3 = (slope * (x1 - x3) - y1) % P
        return x3, y3

    def point_add(p1: Point, p2: Point) -> Point:
        """Add two points on secp256k1.

        Unlike Twisted Edwards (Ed25519), Weierstrass addition is NOT unified
        or complete, so it requires explicit if/else branches for:
          1. Identity element O (p1 or p2 is infinity)
          2. Inverse points (p1 = -p2, same x and opposite y -> O)
          3. Doubling (p1 == p2 -> must use the tangent formula)
        """
        if p1 is IDENTITY:
            return p2
        if p2 is IDENTITY:
            return p1
        x1, y1 = p1
        x2, y2 = p2
        if x1 == x2:
            if (y1 + y2) % P == 0:
                return IDENTITY
            return point_double(p1)
        # Chord slope: lambda = (y2 - y1) / (x2 - x1) mod P
        slope = (y2 - y1) * mod_inv(x2 - x1, P) % P
        x3 = (slope * slope - x1 - x2) % P
        y3 = (slope * (x1 - x3) - y1) % P
        return x3, y3

    def scalar_mult(k: int, point: Point) -> Point:
        """Compute k * point using binary double-and-add (O(log k) steps)."""
        if not isinstance(k, int):
            raise TypeError("scalar must be an integer")
        if k < 0:
            k = -k
            # Correct Weierstrass negation: -(x, y) = (x, -y mod P)
            # (both points mirror across the x-axis and share the same x!).
            point = (point[0] % P, (-point[1]) % P) if point is not IDENTITY else IDENTITY
        # Because N * G = O, scalars wrap around modulo N.
        k %= N
        result = IDENTITY
        addend = point
        while k:
            if k & 1:
                # Current lowest bit of k is 1, so include this power-of-2 multiple.
                result = point_add(result, addend)
            # Move to the next bit: 1P -> 2P -> 4P -> 8P -> ...
            addend = point_double(addend)
            k >>= 1
        return result

    def encode_point(point: Point, compressed: bool = True) -> bytes:
        """Serialize a curve point to SEC1 bytes (33B compressed or 65B uncompressed)."""
        if point is IDENTITY:
            raise ValueError("Cannot encode the point at infinity")
        x, y = point
        if not is_on_curve(point):
            raise ValueError("Point is not on secp256k1")
        if compressed:
            # 0x02 means y is even, 0x03 means y is odd; only x is stored (1 + 32 = 33 bytes).
            prefix = 0x02 | (y & 1)
            return bytes([prefix]) + (x % P).to_bytes(32, "big")
        # Uncompressed format: 0x04 || x || y (1 + 32 + 32 = 65 bytes).
        return b"\x04" + (x % P).to_bytes(32, "big") + (y % P).to_bytes(32, "big")

    def decode_point(data: bytes) -> Optional[Point]:
        """Parse SEC1 bytes back into a curve point, returning None if invalid."""
        if not isinstance(data, (bytes, bytearray, memoryview)):
            return None
        raw = bytes(data)
        if len(raw) == 33 and raw[0] in (0x02, 0x03):
            x = int.from_bytes(raw[1:], "big")
            if x >= P:
                return None
            # Recompute y from y^2 = x^3 + 7 (mod P). Since P % 4 == 3,
            # the modular square root is simply (y^2)^((P + 1) / 4) mod P.
            y_sq = (pow(x, 3, P) + B) % P
            y = pow(y_sq, (P + 1) // 4, P)
            if pow(y, 2, P) != y_sq:
                # No square root exists -> x is not on the curve.
                return None
            # Flip y to P - y if its parity does not match the 0x02/0x03 prefix.
            if (y & 1) != (raw[0] & 1):
                y = P - y
            return (x, y) if is_on_curve((x, y)) else None
        if len(raw) == 65 and raw[0] == 0x04:
            x = int.from_bytes(raw[1:33], "big")
            y = int.from_bytes(raw[33:], "big")
            pt = (x, y)
            return pt if is_on_curve(pt) else None
        return None

    def bits2int(data: bytes, qlen: int) -> int:
        """Convert big-endian hash bytes to an integer truncated to qlen bits (RFC 6979)."""
        value = int.from_bytes(data, "big")
        excess = len(data) * 8 - qlen
        if excess > 0:
            value >>= excess
        return value

    def _int2octets(value: int) -> bytes:
        """Encode an integer as 32 big-endian bytes."""
        return value.to_bytes(32, "big")

    def _bits2octets(data: bytes) -> bytes:
        """Convert hash bytes into a 32-byte big-endian integer reduced mod N."""
        return _int2octets(bits2int(data, 256) % N)

    def rfc6979_nonce(private_key: bytes, message_hash: bytes) -> int:
        """Derive a deterministic ECDSA nonce k in [1, N-1] via HMAC-SHA256 (RFC 6979).

        This eliminates the need for a runtime random number generator during
        signing: the same (private_key, message_hash) always gives the same k,
        while any two distinct messages yield independent, unpredictable nonces.
        """
        if len(private_key) != 32:
            raise ValueError("ECDSA private key must be exactly 32 bytes")
        d = int.from_bytes(private_key, "big")
        if not 1 <= d < N:
            raise ValueError("Private key is outside the valid secp256k1 range")

        x = _int2octets(d)
        h1 = _bits2octets(message_hash)

        # Initialize internal HMAC state (V = 0x01*32, K = 0x00*32) per RFC 6979 Section 3.2.
        v = b"\x01" * 32
        k = b"\x00" * 32
        k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
        k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()

        # Keep generating 256-bit candidates until one falls strictly inside [1, N-1].
        while True:
            v = hmac.new(k, v, hashlib.sha256).digest()
            candidate = int.from_bytes(v, "big")
            if 1 <= candidate < N:
                return candidate
            k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
            v = hmac.new(k, v, hashlib.sha256).digest()

    class FallbackECDSAScheme(SignatureScheme):
        """Temporary pure-Python secp256k1 ECDSA fallback until origin/akram merges."""

        name: str = "ECDSA"

        def derive_public_key(self, private_key: bytes) -> bytes:
            """Compute compressed public key Q = d * G (33 bytes)."""
            raw = bytes(private_key)
            if len(raw) != 32:
                raise ValueError("ECDSA private key must be exactly 32 bytes")
            d = int.from_bytes(raw, "big")
            if not 1 <= d < N:
                raise ValueError("Private key is outside the valid secp256k1 range")
            return encode_point(scalar_mult(d, G), compressed=True)

        def generate_keypair(self) -> Tuple[bytes, bytes]:
            """Generate a random private key d in [1, N-1] and its public key Q = d*G."""
            while True:
                private_key = secrets.token_bytes(32)
                d = int.from_bytes(private_key, "big")
                if 1 <= d < N:
                    return private_key, self.derive_public_key(private_key)

        def sign(
            self,
            private_key: bytes,
            message: bytes,
            k: Optional[int] = None,
            enforce_low_s: bool = False,
        ) -> bytes:
            """Delegate to the unified ecdsa_sign helper."""
            return ecdsa_sign(self, private_key, message, k=k, enforce_low_s=enforce_low_s)

        def verify(
            self,
            public_key: bytes,
            message: bytes,
            signature: bytes,
            enforce_low_s: bool = False,
        ) -> bool:
            """Delegate to the unified ecdsa_verify helper."""
            return ecdsa_verify(
                self,
                public_key,
                message,
                signature,
                enforce_low_s=enforce_low_s,
            )

    ECDSAScheme = FallbackECDSAScheme  # type: ignore[misc,assignment]


# ---------------------------------------------------------------------------
# Unified ECDSA sign/verify helpers
# These work with BOTH the fallback and Akram's real ECDSAScheme, even if
# Akram hasn't added optional `k=` or `enforce_low_s=` kwargs yet.
# ---------------------------------------------------------------------------


def ecdsa_sign(
    scheme: SignatureScheme,
    private_key: bytes,
    message: bytes,
    k: Optional[int] = None,
    enforce_low_s: bool = False,
) -> bytes:
    """Sign message with ECDSA, optionally forcing a custom nonce k or low-s output.

    Standard ECDSA signing formula (all scalar math mod N):
        z = bits2int(SHA-256(message), 256)
        R = k * G = (x_R, y_R)
        r = x_R mod N
        s = k^(-1) * (z + r * d) mod N
        signature = r (32B) || s (32B)
    """
    raw_priv = bytes(private_key)
    raw_msg = bytes(message)
    if len(raw_priv) != 32:
        raise ValueError("ECDSA private key must be exactly 32 bytes")

    d = int.from_bytes(raw_priv, "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")

    # If Akram's real ECDSAScheme is loaded (not our fallback), call it directly
    # whenever it supports the requested options. (Skipping this when using the
    # fallback prevents FallbackECDSAScheme.sign <-> ecdsa_sign infinite recursion.)
    sig_params = inspect.signature(scheme.sign).parameters
    if not IS_FALLBACK_ECDSA:
        if k is None and not enforce_low_s:
            return scheme.sign(raw_priv, raw_msg)
        if "k" in sig_params and "enforce_low_s" in sig_params:
            return scheme.sign(raw_priv, raw_msg, k=k, enforce_low_s=enforce_low_s)

    # Hash the message and select the ephemeral signing nonce k:
    #   - k is None  -> safe deterministic RFC 6979 nonce
    #   - k is given -> intentionally supplied nonce (for Attack 1 demos only!)
    msg_hash = hashlib.sha256(raw_msg).digest()
    nonce = rfc6979_nonce(raw_priv, msg_hash) if k is None else k
    if not isinstance(nonce, int) or not (1 <= nonce < N):
        raise ValueError("ECDSA nonce k must be an integer in [1, N-1]")

    # Compute commitment point R = k*G and take its x-coordinate mod N as r.
    r_point = scalar_mult(nonce, G)
    if r_point is IDENTITY:
        raise ValueError("Invalid nonce produced point at infinity")
    r = r_point[0] % N

    # Convert message hash to integer z and compute response scalar s.
    z = bits2int(msg_hash, N.bit_length())
    s = (pow(nonce, -1, N) * (z + r * d)) % N
    if r == 0 or s == 0:
        raise ValueError("Invalid (r, s) produced during ECDSA signing")

    # BIP 62 / BIP 146 low-s normalization: since (r, s) and (r, N - s) are both
    # valid, always emit the smaller half so signatures stay canonical.
    if enforce_low_s and s > N // 2:
        s = N - s

    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(
    scheme: SignatureScheme,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    enforce_low_s: bool = False,
) -> bool:
    """Verify an ECDSA signature, with optional strict low-s enforcement (s <= N // 2).

    Standard ECDSA verification formula:
        w  = s^(-1) mod N
        u1 = z * w mod N
        u2 = r * w mod N
        P  = u1 * G + u2 * Q
        valid iff P != O and (P.x mod N) == r
    """
    if (
        not isinstance(public_key, (bytes, bytearray, memoryview))
        or not isinstance(message, (bytes, bytearray, memoryview))
        or not isinstance(signature, (bytes, bytearray, memoryview))
        or len(signature) != 64
    ):
        return False

    raw_pub = bytes(public_key)
    raw_msg = bytes(message)
    raw_sig = bytes(signature)

    # Split 64-byte raw signature into two 32-byte big-endian integers (r, s).
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False

    # Anti-malleability gate (Attack 2 fix): reject high-s signatures (> N // 2).
    if enforce_low_s and s > N // 2:
        return False

    # Delegate to Akram's verify() when loaded.
    ver_params = inspect.signature(scheme.verify).parameters
    if "enforce_low_s" in ver_params and not IS_FALLBACK_ECDSA:
        return bool(scheme.verify(raw_pub, raw_msg, raw_sig, enforce_low_s=enforce_low_s))

    if not IS_FALLBACK_ECDSA:
        return bool(scheme.verify(raw_pub, raw_msg, raw_sig))

    # Fallback verification: decode compressed/uncompressed public key Q.
    pub = decode_point(raw_pub)
    if pub is None:
        return False

    # Recompute the curve point u1*G + u2*Q; for honest signatures this equals R = k*G.
    msg_hash = hashlib.sha256(raw_msg).digest()
    z = bits2int(msg_hash, N.bit_length())
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    pt = point_add(scalar_mult(u1, G), scalar_mult(u2, pub))
    # ECDSA only compares the x-coordinate mod N (which is why -R also passes!).
    return pt is not IDENTITY and pt[0] % N == r


def derive_ecdsa_public_key(private_key: bytes) -> bytes:
    """Derive 33-byte compressed secp256k1 public key from 32-byte private key."""
    d = int.from_bytes(bytes(private_key), "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")
    return encode_point(scalar_mult(d, G), compressed=True)


# ---------------------------------------------------------------------------
# Blockchain loader
# Adem's block.py / chain.py currently use bare imports (`from merkle import ...`).
# Adding `blockchain/` to sys.path on ModuleNotFoundError lets us import them
# cleanly from the repo root WITHOUT modifying Adem's files.
# ---------------------------------------------------------------------------

from blockchain.transaction import Transaction

try:
    from blockchain.block import Block
    from blockchain.chain import Blockchain
    from blockchain.merkle import MerkleTree
except ModuleNotFoundError:
    _blockchain_dir = str(ROOT_DIR / "blockchain")
    if _blockchain_dir not in sys.path:
        sys.path.insert(0, _blockchain_dir)
    from blockchain.block import Block
    from blockchain.chain import Blockchain
    from blockchain.merkle import MerkleTree


class DualSchemeBlockchain(Blockchain):
    """Blockchain wrapper adding dual-scheme signature verification and anti-replay nonces.

    Reuses Adem's real ``Blockchain``, ``Block``, ``MerkleTree``, and
    ``Transaction`` classes while layering on the security controls needed
    for Phase D demos and tests until Adem merges them into ``blockchain/chain.py``:
      - Dual-scheme signature routing ("ECDSA" vs "EdDSA")
      - Optional strict ECDSA ``low-s`` enforcement
      - Toggleable per-sender ``account_nonce`` anti-replay tracking
      - Simple in-memory balance ledger (to visualize Attack 3 draining funds)
    """

    def __init__(
        self,
        difficulty: int = 2,
        schemes: Optional[Dict[str, SignatureScheme]] = None,
        enforce_nonces: bool = True,
        enforce_low_s: bool = False,
        initial_balances: Optional[Dict[str, float]] = None,
    ):
        # Map each tx.scheme_type string to its SignatureScheme implementation.
        self.schemes: Dict[str, SignatureScheme] = (
            schemes
            if schemes is not None
            else {"ECDSA": ECDSAScheme(), "EdDSA": EdDSAScheme()}
        )
        self.enforce_nonces = enforce_nonces
        self.enforce_low_s = enforce_low_s
        # Tracks the next valid account_nonce for each sender public key (hex string).
        self.expected_nonces: Dict[str, int] = {}
        self.balances: Dict[str, float] = (
            dict(initial_balances) if initial_balances is not None else {}
        )
        super().__init__(difficulty=difficulty)

    def _verify_tx_signature(self, tx: Transaction) -> bool:
        """Route a transaction's signature to the right scheme (ECDSA or EdDSA)."""
        if not tx.is_valid() or tx.signature is None:
            return False
        scheme = self.schemes.get(tx.scheme_type)
        if scheme is None:
            return False
        if tx.scheme_type == "ECDSA":
            # Use ecdsa_verify so we can toggle strict low-s checking.
            return ecdsa_verify(
                scheme,
                tx.sender,
                tx.to_bytes(),
                tx.signature,
                enforce_low_s=self.enforce_low_s,
            )
        # EdDSA verifies strictly via Adlane's RFC 8032 implementation (always checks S < L).
        return tx.verify(scheme)

    def add_block(self, transactions: List[Transaction]) -> Block:
        """Validate all signatures and nonces atomically before mining and appending a block."""
        if not transactions:
            raise ValueError("A regular block needs transactions")

        # Stage nonce & balance updates on temporary copies so a rejected block
        # never leaves the blockchain's state half-updated.
        pending_nonces = dict(self.expected_nonces)
        pending_balances = dict(self.balances)

        for tx in transactions:
            if not tx.is_valid():
                raise ValueError("Invalid transaction structure")
            if tx.signature is None:
                raise ValueError("Transaction must be signed")
            if not self._verify_tx_signature(tx):
                raise ValueError(f"Invalid {tx.scheme_type} transaction signature")

            sender_key = tx.sender.hex()
            if self.enforce_nonces:
                # Anti-replay check (Attack 3 fix): tx.account_nonce must match the
                # sender's next unused sequence number exactly.
                expected = pending_nonces.get(sender_key, 0)
                if tx.account_nonce != expected:
                    raise ValueError(
                        f"Replay / invalid account_nonce for {sender_key[:12]}...: "
                        f"expected {expected}, got {tx.account_nonce}"
                    )
                pending_nonces[sender_key] = expected + 1

            # Update staged balances (sender loses amount, recipient gains amount).
            pending_balances[sender_key] = pending_balances.get(sender_key, 0.0) - tx.amount
            pending_balances[tx.recipient] = pending_balances.get(tx.recipient, 0.0) + tx.amount

        # Only after every tx passes do we mine the block via Adem's Blockchain.add_block().
        new_block = super().add_block(transactions)
        # Commit the staged nonce and balance updates now that the block is mined.
        self.expected_nonces = pending_nonces
        self.balances = pending_balances
        return new_block

    def validate_chain(self) -> bool:
        """Check PoW/Merkle/links (Adem) PLUS signatures and account_nonce sequence."""
        # First check genesis, indices, block hashes, PoW difficulty, and Merkle roots.
        if not super().validate_chain():
            return False

        # Replay expected nonces from scratch starting after the genesis block (index 0).
        replayed_nonces: Dict[str, int] = {}
        for block in self.chain[1:]:
            for tx in block.transactions:
                if not self._verify_tx_signature(tx):
                    return False
                if self.enforce_nonces:
                    sender_key = tx.sender.hex()
                    expected = replayed_nonces.get(sender_key, 0)
                    if tx.account_nonce != expected:
                        return False
                    replayed_nonces[sender_key] = expected + 1
        return True

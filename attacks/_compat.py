"""Compatibility and integration adapters for Phase D security demos.

This module intentionally lives inside ``attacks/`` so Yasser's branch never
edits teammate-owned files (``crypto/*`` or ``blockchain/*``):

1. Uses Akram's ``crypto.secp256k1_curve`` and ``crypto.ecdsa.ECDSAScheme``
   automatically once merged into ``main``, and falls back to an exact
   pure-Python ``secp256k1`` + RFC 6979 implementation beforehand.
2. Uses Adlane's real ``EdDSAScheme`` from ``crypto.eddsa`` and ``L`` from
   ``crypto.ed25519_curve``.
3. Wraps Adem's real ``Transaction``, ``MerkleTree``, ``Block``, and
   ``Blockchain`` in ``DualSchemeBlockchain`` to provide dual-scheme
   signature verification, optional ``low-s`` enforcement, per-sender
   ``account_nonce`` anti-replay tracking, and account balance tracking.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import secrets
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from crypto.base import SignatureScheme
from crypto.ed25519_curve import L as ED25519_L
from crypto.eddsa import EdDSAScheme

# ---------------------------------------------------------------------------
# secp256k1 / ECDSA loader (uses Akram's module when merged, fallback until then)
# ---------------------------------------------------------------------------

Point = Tuple[int, int]

try:
    from crypto import secp256k1_curve as _secp
    from crypto.ecdsa import ECDSAScheme as _RealECDSAScheme
    from crypto.ecdsa import rfc6979_nonce as _real_rfc6979_nonce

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
        value = int.from_bytes(data, "big")
        excess = len(data) * 8 - qlen
        if excess > 0:
            value >>= excess
        return value

except ImportError:
    IS_FALLBACK_ECDSA = True

    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    A = 0
    B = 7
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    G = (
        0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
        0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    )
    IDENTITY = (None, None)  # type: ignore[assignment]

    def mod_inv(value: int, modulus: int = P) -> int:
        value %= modulus
        if value == 0:
            raise ZeroDivisionError("Cannot compute modular inverse of 0")
        return pow(value, -1, modulus)

    def is_on_curve(point: Point) -> bool:
        if point is IDENTITY:
            return True
        x, y = point
        if not isinstance(x, int) or not isinstance(y, int):
            return False
        x %= P
        y %= P
        return (y * y - (x * x * x + A * x + B)) % P == 0

    def point_double(point: Point) -> Point:
        if point is IDENTITY:
            return IDENTITY
        x1, y1 = point
        if y1 % P == 0:
            return IDENTITY
        slope = (3 * x1 * x1 + A) * mod_inv(2 * y1, P) % P
        x3 = (slope * slope - 2 * x1) % P
        y3 = (slope * (x1 - x3) - y1) % P
        return x3, y3

    def point_add(p1: Point, p2: Point) -> Point:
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
        slope = (y2 - y1) * mod_inv(x2 - x1, P) % P
        x3 = (slope * slope - x1 - x2) % P
        y3 = (slope * (x1 - x3) - y1) % P
        return x3, y3

    def scalar_mult(k: int, point: Point) -> Point:
        if not isinstance(k, int):
            raise TypeError("scalar must be an integer")
        if k < 0:
            k = -k
            # Correct Weierstrass negation: -(x, y) = (x, -y mod P)
            point = (point[0] % P, (-point[1]) % P) if point is not IDENTITY else IDENTITY
        k %= N
        result = IDENTITY
        addend = point
        while k:
            if k & 1:
                result = point_add(result, addend)
            addend = point_double(addend)
            k >>= 1
        return result

    def encode_point(point: Point, compressed: bool = True) -> bytes:
        if point is IDENTITY:
            raise ValueError("Cannot encode the point at infinity")
        x, y = point
        if not is_on_curve(point):
            raise ValueError("Point is not on secp256k1")
        if compressed:
            prefix = 0x02 | (y & 1)
            return bytes([prefix]) + (x % P).to_bytes(32, "big")
        return b"\x04" + (x % P).to_bytes(32, "big") + (y % P).to_bytes(32, "big")

    def decode_point(data: bytes) -> Optional[Point]:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            return None
        raw = bytes(data)
        if len(raw) == 33 and raw[0] in (0x02, 0x03):
            x = int.from_bytes(raw[1:], "big")
            if x >= P:
                return None
            y_sq = (pow(x, 3, P) + B) % P
            y = pow(y_sq, (P + 1) // 4, P)
            if pow(y, 2, P) != y_sq:
                return None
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
        value = int.from_bytes(data, "big")
        excess = len(data) * 8 - qlen
        if excess > 0:
            value >>= excess
        return value

    def _int2octets(value: int) -> bytes:
        return value.to_bytes(32, "big")

    def _bits2octets(data: bytes) -> bytes:
        return _int2octets(bits2int(data, 256) % N)

    def rfc6979_nonce(private_key: bytes, message_hash: bytes) -> int:
        if len(private_key) != 32:
            raise ValueError("ECDSA private key must be exactly 32 bytes")
        d = int.from_bytes(private_key, "big")
        if not 1 <= d < N:
            raise ValueError("Private key is outside the valid secp256k1 range")

        x = _int2octets(d)
        h1 = _bits2octets(message_hash)
        v = b"\x01" * 32
        k = b"\x00" * 32
        k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()
        k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()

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
            raw = bytes(private_key)
            if len(raw) != 32:
                raise ValueError("ECDSA private key must be exactly 32 bytes")
            d = int.from_bytes(raw, "big")
            if not 1 <= d < N:
                raise ValueError("Private key is outside the valid secp256k1 range")
            return encode_point(scalar_mult(d, G), compressed=True)

        def generate_keypair(self) -> Tuple[bytes, bytes]:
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
            return ecdsa_sign(self, private_key, message, k=k, enforce_low_s=enforce_low_s)

        def verify(
            self,
            public_key: bytes,
            message: bytes,
            signature: bytes,
            enforce_low_s: bool = False,
        ) -> bool:
            return ecdsa_verify(
                self,
                public_key,
                message,
                signature,
                enforce_low_s=enforce_low_s,
            )

    ECDSAScheme = FallbackECDSAScheme  # type: ignore[misc,assignment]


# ---------------------------------------------------------------------------
# Unified ECDSA sign/verify helpers (work with or without custom kwargs)
# ---------------------------------------------------------------------------


def ecdsa_sign(
    scheme: SignatureScheme,
    private_key: bytes,
    message: bytes,
    k: Optional[int] = None,
    enforce_low_s: bool = False,
) -> bytes:
    """Sign message with ECDSA, optionally supplying custom nonce k or low-s normalization."""
    raw_priv = bytes(private_key)
    raw_msg = bytes(message)
    if len(raw_priv) != 32:
        raise ValueError("ECDSA private key must be exactly 32 bytes")

    d = int.from_bytes(raw_priv, "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")

    sig_params = inspect.signature(scheme.sign).parameters
    if not IS_FALLBACK_ECDSA:
        if k is None and not enforce_low_s:
            return scheme.sign(raw_priv, raw_msg)
        if "k" in sig_params and "enforce_low_s" in sig_params:
            return scheme.sign(raw_priv, raw_msg, k=k, enforce_low_s=enforce_low_s)

    msg_hash = hashlib.sha256(raw_msg).digest()
    nonce = rfc6979_nonce(raw_priv, msg_hash) if k is None else k
    if not isinstance(nonce, int) or not (1 <= nonce < N):
        raise ValueError("ECDSA nonce k must be an integer in [1, N-1]")

    r_point = scalar_mult(nonce, G)
    if r_point is IDENTITY:
        raise ValueError("Invalid nonce produced point at infinity")
    r = r_point[0] % N
    z = bits2int(msg_hash, N.bit_length())
    s = (pow(nonce, -1, N) * (z + r * d)) % N
    if r == 0 or s == 0:
        raise ValueError("Invalid (r, s) produced during ECDSA signing")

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
    """Verify an ECDSA signature, with optional strict low-s enforcement (s <= N // 2)."""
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

    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        return False
    if enforce_low_s and s > N // 2:
        return False

    ver_params = inspect.signature(scheme.verify).parameters
    if "enforce_low_s" in ver_params and not IS_FALLBACK_ECDSA:
        return bool(scheme.verify(raw_pub, raw_msg, raw_sig, enforce_low_s=enforce_low_s))

    if not IS_FALLBACK_ECDSA:
        return bool(scheme.verify(raw_pub, raw_msg, raw_sig))

    pub = decode_point(raw_pub)
    if pub is None:
        return False

    msg_hash = hashlib.sha256(raw_msg).digest()
    z = bits2int(msg_hash, N.bit_length())
    w = pow(s, -1, N)
    u1 = (z * w) % N
    u2 = (r * w) % N
    pt = point_add(scalar_mult(u1, G), scalar_mult(u2, pub))
    return pt is not IDENTITY and pt[0] % N == r


def derive_ecdsa_public_key(private_key: bytes) -> bytes:
    """Derive 33-byte compressed secp256k1 public key from 32-byte private key."""
    d = int.from_bytes(bytes(private_key), "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")
    return encode_point(scalar_mult(d, G), compressed=True)


# ---------------------------------------------------------------------------
# Blockchain loader (handles Adem's current bare imports without editing them)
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
    for Phase D demos and tests until Adem merges them into ``blockchain/chain.py``.
    """

    def __init__(
        self,
        difficulty: int = 2,
        schemes: Optional[Dict[str, SignatureScheme]] = None,
        enforce_nonces: bool = True,
        enforce_low_s: bool = False,
        initial_balances: Optional[Dict[str, float]] = None,
    ):
        self.schemes: Dict[str, SignatureScheme] = (
            schemes
            if schemes is not None
            else {"ECDSA": ECDSAScheme(), "EdDSA": EdDSAScheme()}
        )
        self.enforce_nonces = enforce_nonces
        self.enforce_low_s = enforce_low_s
        self.expected_nonces: Dict[str, int] = {}
        self.balances: Dict[str, float] = (
            dict(initial_balances) if initial_balances is not None else {}
        )
        super().__init__(difficulty=difficulty)

    def _verify_tx_signature(self, tx: Transaction) -> bool:
        if not tx.is_valid() or tx.signature is None:
            return False
        scheme = self.schemes.get(tx.scheme_type)
        if scheme is None:
            return False
        if tx.scheme_type == "ECDSA":
            return ecdsa_verify(
                scheme,
                tx.sender,
                tx.to_bytes(),
                tx.signature,
                enforce_low_s=self.enforce_low_s,
            )
        return tx.verify(scheme)

    def add_block(self, transactions: List[Transaction]) -> Block:
        if not transactions:
            raise ValueError("A regular block needs transactions")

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
                expected = pending_nonces.get(sender_key, 0)
                if tx.account_nonce != expected:
                    raise ValueError(
                        f"Replay / invalid account_nonce for {sender_key[:12]}...: "
                        f"expected {expected}, got {tx.account_nonce}"
                    )
                pending_nonces[sender_key] = expected + 1

            pending_balances[sender_key] = pending_balances.get(sender_key, 0.0) - tx.amount
            pending_balances[tx.recipient] = pending_balances.get(tx.recipient, 0.0) + tx.amount

        new_block = super().add_block(transactions)
        self.expected_nonces = pending_nonces
        self.balances = pending_balances
        return new_block

    def validate_chain(self) -> bool:
        if not super().validate_chain():
            return False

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

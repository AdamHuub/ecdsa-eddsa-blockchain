"""Slim Phase D attack helpers built directly on teammates' modules.

Why this file still exists (with ZERO duplicated crypto math):
    1. Akram's ``crypto.ecdsa.ECDSAScheme`` is now merged into ``yasser`` and
       handles all secp256k1 curve arithmetic, keygen, standard RFC 6979
       signing, and verification. However, its ``sign()`` / ``verify()`` do not
       yet accept optional ``k=`` or ``enforce_low_s=`` keyword arguments.
       ``ecdsa_sign_custom`` and ``ecdsa_verify_low_s`` add those two toggles
       using Akram's own primitives without modifying ``crypto/ecdsa.py``.
    2. Adem's ``blockchain/block.py`` and ``blockchain/chain.py`` still use bare
       imports (``from merkle import ...``) and do not yet route signatures or
       enforce ``account_nonce``. ``DualSchemeBlockchain`` wraps Adem's real
       classes without modifying ``blockchain/*``.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Dict, List, Optional

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from crypto.base import SignatureScheme
from crypto.ecdsa import ECDSAScheme, bits2int, rfc6979_nonce
from crypto.eddsa import EdDSAScheme
from crypto.secp256k1_curve import G, IDENTITY, N, scalar_mult

# ---------------------------------------------------------------------------
# Blockchain loader (handles Adem's bare imports without editing his files)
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


# ---------------------------------------------------------------------------
# Thin ECDSA toggles on top of Akram's real crypto.ecdsa & secp256k1_curve
# ---------------------------------------------------------------------------


def ecdsa_sign_custom(
    private_key: bytes,
    message: bytes,
    k: Optional[int] = None,
    enforce_low_s: bool = False,
) -> bytes:
    """Sign with Akram's ECDSAScheme, optionally forcing custom nonce k or low-s.

    - Default (k=None, enforce_low_s=False): delegates straight to
      ``ECDSAScheme().sign(private_key, message)``.
    - Custom k (Attack 1) or low-s (Attack 2): reuses Akram's ``rfc6979_nonce``,
      ``bits2int``, ``G``, ``N``, and ``scalar_mult`` directly.
    """
    raw_priv = bytes(private_key)
    raw_msg = bytes(message)
    if k is None and not enforce_low_s:
        return ECDSAScheme().sign(raw_priv, raw_msg)

    if len(raw_priv) != 32:
        raise ValueError("ECDSA private key must be exactly 32 bytes")
    d = int.from_bytes(raw_priv, "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")

    msg_hash = hashlib.sha256(raw_msg).digest()
    nonce = rfc6979_nonce(raw_priv, msg_hash) if k is None else k
    if not isinstance(nonce, int) or not (1 <= nonce < N):
        raise ValueError("ECDSA nonce k must be an integer in [1, N-1]")

    # Compute commitment point R = k*G and take r = x_R mod N.
    r_point = scalar_mult(nonce, G)
    if r_point is IDENTITY:
        raise ValueError("Invalid nonce produced point at infinity")
    r = r_point[0] % N

    # Compute response scalar s = k^(-1) * (z + r * d) mod N.
    z = bits2int(msg_hash, N.bit_length())
    s = (pow(nonce, -1, N) * (z + r * d)) % N
    if r == 0 or s == 0:
        raise ValueError("Invalid (r, s) produced during ECDSA signing")

    # BIP 62 / BIP 146 canonical low-s normalization: keep the smaller half <= N // 2.
    if enforce_low_s and s > N // 2:
        s = N - s

    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify_low_s(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    enforce_low_s: bool = False,
) -> bool:
    """Verify with Akram's ECDSAScheme, with optional strict low-s gate (s <= N // 2)."""
    if (
        not isinstance(signature, (bytes, bytearray, memoryview))
        or len(signature) != 64
    ):
        return False

    if enforce_low_s:
        s = int.from_bytes(bytes(signature)[32:], "big")
        if not (1 <= s <= N // 2):
            return False

    return ECDSAScheme().verify(public_key, message, signature)


# ---------------------------------------------------------------------------
# Dual-scheme blockchain wrapper on top of Adem's real blockchain/*
# ---------------------------------------------------------------------------


class DualSchemeBlockchain(Blockchain):
    """Wraps Adem's Blockchain to add dual-scheme verification & anti-replay nonces.

    Adds three controls needed by Phase D demos/tests without editing
    ``blockchain/chain.py``:
      - Routes each tx signature to Akram's ``ECDSAScheme`` or Adlane's ``EdDSAScheme``.
      - Optional strict ECDSA ``low-s`` enforcement.
      - Toggleable per-sender ``account_nonce`` tracking + balance ledger (Attack 3).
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
        # Maps sender public key hex -> next expected sequence number (0, 1, 2, ...).
        self.expected_nonces: Dict[str, int] = {}
        self.balances: Dict[str, float] = (
            dict(initial_balances) if initial_balances is not None else {}
        )
        super().__init__(difficulty=difficulty)

    def _verify_tx_signature(self, tx: Transaction) -> bool:
        """Route signature verification based on tx.scheme_type."""
        if not tx.is_valid() or tx.signature is None:
            return False
        scheme = self.schemes.get(tx.scheme_type)
        if scheme is None:
            return False
        if tx.scheme_type == "ECDSA":
            if self.enforce_low_s:
                return ecdsa_verify_low_s(
                    tx.sender, tx.to_bytes(), tx.signature, enforce_low_s=True
                )
            return tx.verify(scheme)
        return tx.verify(scheme)

    def add_block(self, transactions: List[Transaction]) -> Block:
        """Validate all signatures and nonces atomically before mining and appending."""
        if not transactions:
            raise ValueError("A regular block needs transactions")

        # Stage updates on copies so a rejected block never mutates live state.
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
        """Validate PoW/Merkle/links (Adem) PLUS signatures and nonce sequence."""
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

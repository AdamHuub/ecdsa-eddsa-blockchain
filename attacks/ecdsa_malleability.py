"""Attack 2 — ECDSA (r, s) Signature Malleability + low-s Fix (+ EdDSA Contrast).

Why ECDSA is malleable:
    On secp256k1 (y^2 = x^3 + 7 mod P), every point R = (x, y) has a mirror
    twin -R = (x, -y mod P) with the EXACT same x-coordinate. Because ECDSA
    verification only checks the x-coordinate, any third party holding a valid
    signature (r, s) can replace it with (r, N - s) WITHOUT knowing the private
    key, and verification still returns True!

Why it breaks blockchains:
    txid = SHA-256(tx.to_full_bytes()), and to_full_bytes() includes the
    signature. Mutating (r, s) -> (r, N - s) changes both the txid and the
    block's Merkle root while keeping the payment valid (the classic Mt. Gox /
    pre-SegWit Bitcoin malleability bug).

Countermeasure (BIP 62 / BIP 146 "low-s"):
    Require 1 <= s <= N // 2 so only the canonical smaller half is accepted.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path
from typing import Any, Dict

# Ensure repository root is importable when running this script directly.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from attacks.helpers import MerkleTree, ecdsa_sign_custom, ecdsa_verify_low_s
from blockchain.transaction import Transaction
from crypto.ecdsa import ECDSAScheme
from crypto.ed25519_curve import L as ED25519_L
from crypto.eddsa import EdDSAScheme
from crypto.secp256k1_curve import N


def is_low_s(signature: bytes) -> bool:
    """Return True if 1 <= s <= N // 2 (canonical low-s form).

    Because the curve order N is odd, for every valid pair {s, N - s},
    EXACTLY ONE value is in [1, N // 2] ("low-s") and its twin is in
    [N // 2 + 1, N - 1] ("high-s").
    """
    if len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "big")
    return 1 <= s <= N // 2


def malleate_ecdsa_signature(signature: bytes) -> bytes:
    """Compute the malleable twin signature (r, N - s) without the private key.

    Replacing s with -s mod N negates w = s^(-1), which negates u1 and u2,
    producing -R = (x_R, -y_R mod P) during verification. Its x-coordinate
    is still x_R, so x(-R) mod N == r still passes unless low-s is enforced!
    """
    if len(signature) != 64:
        raise ValueError("ECDSA signature must be 64-byte raw (r || s)")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not (1 <= r < N and 1 <= s < N):
        raise ValueError("Signature scalars out of range")
    s_mut = N - s
    return r.to_bytes(32, "big") + s_mut.to_bytes(32, "big")


def run_malleability_attack(verbose: bool = True) -> Dict[str, Any]:
    """Demonstrate ECDSA malleability, low-s countermeasure, and EdDSA resistance."""
    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()
    ts = time.time()

    # -----------------------------------------------------------------------
    # Part A: ECDSA (r, s) -> (r, N - s) malleability & low-s fix
    # -----------------------------------------------------------------------
    alice_priv, alice_pub = ecdsa.generate_keypair()
    tx_orig = Transaction(alice_pub, "Bob", 42.0, 0, ts, "ECDSA")
    # Sign with enforce_low_s=True so tx_orig is guaranteed to start in low-s form.
    tx_orig.signature = ecdsa_sign_custom(alice_priv, tx_orig.to_bytes(), enforce_low_s=True)

    # Third-party attacker copies the transaction and flips s -> N - s
    # (notice alice_priv is NEVER used here!).
    tx_mutated = Transaction(alice_pub, "Bob", 42.0, 0, ts, "ECDSA")
    tx_mutated.signature = malleate_ecdsa_signature(tx_orig.signature)

    # Confirm original is low-s and mutated twin is high-s.
    orig_is_low = is_low_s(tx_orig.signature)
    mut_is_low = is_low_s(tx_mutated.signature)

    # Without low-s enforcement, BOTH signatures verify as True (the exploit!).
    orig_valid_no_fix = ecdsa_verify_low_s(
        alice_pub, tx_orig.to_bytes(), tx_orig.signature, enforce_low_s=False
    )
    mut_valid_no_fix = ecdsa_verify_low_s(
        alice_pub, tx_mutated.to_bytes(), tx_mutated.signature, enforce_low_s=False
    )

    # With low-s enforcement enabled, original passes and mutated twin is rejected!
    orig_valid_with_fix = ecdsa_verify_low_s(
        alice_pub, tx_orig.to_bytes(), tx_orig.signature, enforce_low_s=True
    )
    mut_valid_with_fix = ecdsa_verify_low_s(
        alice_pub, tx_mutated.to_bytes(), tx_mutated.signature, enforce_low_s=True
    )

    # Show the real blockchain impact: to_full_bytes() hashes the signature too,
    # so mutating (r, s) changes BOTH the txid and the block's Merkle root.
    txid_orig = hashlib.sha256(tx_orig.to_full_bytes()).hexdigest()
    txid_mutated = hashlib.sha256(tx_mutated.to_full_bytes()).hexdigest()
    merkle_orig = MerkleTree([tx_orig]).get_root().hex()
    merkle_mutated = MerkleTree([tx_mutated]).get_root().hex()

    # -----------------------------------------------------------------------
    # Part B: Contrast with EdDSA (Ed25519 / RFC 8032)
    # -----------------------------------------------------------------------
    ed_priv, ed_pub = eddsa.generate_keypair()
    ed_msg = b"ARMO M1 SSI EdDSA malleability check"
    ed_sig = eddsa.sign(ed_priv, ed_msg)
    ed_r_bytes = ed_sig[:32]
    ed_s = int.from_bytes(ed_sig[32:], "little")

    # Attempt 1: S' = L - S (negation trick).
    # Fails because EdDSA checks FULL point equality S*B == R + k*A, not just x-coord.
    ed_sig_neg = ed_r_bytes + ((ED25519_L - ed_s) % ED25519_L).to_bytes(32, "little")
    ed_neg_accepted = eddsa.verify(ed_pub, ed_msg, ed_sig_neg)

    # Attempt 2: S' = S + L (wrap-around trick).
    # Algebraically (S + L)*B == S*B, so RFC 8032 explicitly rejects S >= L.
    ed_plus_l_accepted = False
    ed_plus_l_tested = False
    if ed_s + ED25519_L < (1 << 256):
        ed_plus_l_tested = True
        ed_sig_plus_l = ed_r_bytes + (ed_s + ED25519_L).to_bytes(32, "little")
        ed_plus_l_accepted = eddsa.verify(ed_pub, ed_msg, ed_sig_plus_l)

    if verbose:
        print("=" * 72)
        print("ATTACK 2 — ECDSA (r, s) MALLEABILITY + low-s FIX (crypto.ecdsa)")
        print("=" * 72)
        print(f"Original s is low-s?          : {orig_is_low}")
        print(f"Mutated (N - s) is low-s?     : {mut_is_low}")
        print(f"Verify WITHOUT low-s (orig)   : {orig_valid_no_fix}")
        print(f"Verify WITHOUT low-s (mutated): {mut_valid_no_fix}  <-- MALLEABILITY EXPLOIT")
        print(f"Original txid                 : {txid_orig[:32]}...")
        print(f"Mutated  txid                 : {txid_mutated[:32]}...")
        print(f"txid changed?                 : {txid_orig != txid_mutated}")
        print(f"Merkle root changed?          : {merkle_orig != merkle_mutated}")
        print("-" * 72)
        print(f"FIX — Verify WITH low-s=True (orig)   : {orig_valid_with_fix}")
        print(f"FIX — Verify WITH low-s=True (mutated): {mut_valid_with_fix}  <-- REJECTED")
        print("-" * 72)
        print(f"EdDSA contrast — (R, L - S) accepted? : {ed_neg_accepted}")
        if ed_plus_l_tested:
            print(f"EdDSA contrast — (R, S + L) accepted? : {ed_plus_l_accepted}  (rejected by S < L)")
        else:
            print("EdDSA contrast — (R, S + L) exceeded 256 bits (cannot encode)")

    return {
        "orig_is_low_s": orig_is_low,
        "mutated_is_low_s": mut_is_low,
        "orig_valid_no_fix": orig_valid_no_fix,
        "mutated_valid_no_fix": mut_valid_no_fix,
        "orig_valid_with_fix": orig_valid_with_fix,
        "mutated_valid_with_fix": mut_valid_with_fix,
        "txid_changed": txid_orig != txid_mutated,
        "merkle_changed": merkle_orig != merkle_mutated,
        "txid_orig": txid_orig,
        "txid_mutated": txid_mutated,
        "eddsa_neg_accepted": ed_neg_accepted,
        "eddsa_plus_l_accepted": ed_plus_l_accepted,
        "eddsa_plus_l_tested": ed_plus_l_tested,
    }


def run_demo(verbose: bool = True) -> Dict[str, Any]:
    return run_malleability_attack(verbose=verbose)


if __name__ == "__main__":
    run_demo(verbose=True)

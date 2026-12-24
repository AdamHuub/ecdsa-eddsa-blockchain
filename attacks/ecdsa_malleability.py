"""Attack 2 — ECDSA (r, s) Signature Malleability + low-s Fix (+ EdDSA Contrast).

Because secp256k1 is symmetric across the x-axis (y and -y share the same x),
any third party holding a valid ECDSA signature (r, s) can compute (r, N - s)
WITHOUT knowing the private key. Both verify as True unless low-s enforcement
(BIP 62 / BIP 146: require 1 <= s <= N // 2) is enabled.

Changing the signature bytes alters SHA-256(tx.to_full_bytes()), mutating both
the transaction ID and the block's Merkle root.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from attacks._compat import (
    ED25519_L,
    ECDSAScheme,
    EdDSAScheme,
    IS_FALLBACK_ECDSA,
    MerkleTree,
    N,
    Transaction,
    ecdsa_sign,
    ecdsa_verify,
)


def is_low_s(signature: bytes) -> bool:
    """Return True if 1 <= s <= N // 2 (canonical low-s form)."""
    if len(signature) != 64:
        return False
    s = int.from_bytes(signature[32:], "big")
    return 1 <= s <= N // 2


def malleate_ecdsa_signature(signature: bytes) -> bytes:
    """Compute the malleable twin signature (r, N - s) without the private key."""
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

    # --- Part A: ECDSA (r, s) -> (r, N - s) ---
    alice_priv, alice_pub = ecdsa.generate_keypair()
    tx_orig = Transaction(alice_pub, "Bob", 42.0, 0, ts, "ECDSA")
    # Sign with low-s enforcement so tx_orig is guaranteed canonical low-s
    tx_orig.signature = ecdsa_sign(ecdsa, alice_priv, tx_orig.to_bytes(), enforce_low_s=True)

    # Third party mutates (r, s) -> (r, N - s) without alice_priv
    tx_mutated = Transaction(alice_pub, "Bob", 42.0, 0, ts, "ECDSA")
    tx_mutated.signature = malleate_ecdsa_signature(tx_orig.signature)

    orig_is_low = is_low_s(tx_orig.signature)
    mut_is_low = is_low_s(tx_mutated.signature)

    orig_valid_no_fix = ecdsa_verify(
        ecdsa, alice_pub, tx_orig.to_bytes(), tx_orig.signature, enforce_low_s=False
    )
    mut_valid_no_fix = ecdsa_verify(
        ecdsa, alice_pub, tx_mutated.to_bytes(), tx_mutated.signature, enforce_low_s=False
    )

    orig_valid_with_fix = ecdsa_verify(
        ecdsa, alice_pub, tx_orig.to_bytes(), tx_orig.signature, enforce_low_s=True
    )
    mut_valid_with_fix = ecdsa_verify(
        ecdsa, alice_pub, tx_mutated.to_bytes(), tx_mutated.signature, enforce_low_s=True
    )

    txid_orig = hashlib.sha256(tx_orig.to_full_bytes()).hexdigest()
    txid_mutated = hashlib.sha256(tx_mutated.to_full_bytes()).hexdigest()
    merkle_orig = MerkleTree([tx_orig]).get_root().hex()
    merkle_mutated = MerkleTree([tx_mutated]).get_root().hex()

    # --- Part B: EdDSA (Ed25519) malleability resistance ---
    ed_priv, ed_pub = eddsa.generate_keypair()
    ed_msg = b"ARMO M1 SSI EdDSA malleability check"
    ed_sig = eddsa.sign(ed_priv, ed_msg)
    ed_r_bytes = ed_sig[:32]
    ed_s = int.from_bytes(ed_sig[32:], "little")

    # Attempt 1: S' = L - S (negation trick)
    ed_sig_neg = ed_r_bytes + ((ED25519_L - ed_s) % ED25519_L).to_bytes(32, "little")
    ed_neg_accepted = eddsa.verify(ed_pub, ed_msg, ed_sig_neg)

    # Attempt 2: S' = S + L (non-canonical overflow >= L)
    ed_plus_l_accepted = False
    ed_plus_l_tested = False
    if ed_s + ED25519_L < (1 << 256):
        ed_plus_l_tested = True
        ed_sig_plus_l = ed_r_bytes + (ed_s + ED25519_L).to_bytes(32, "little")
        ed_plus_l_accepted = eddsa.verify(ed_pub, ed_msg, ed_sig_plus_l)

    if verbose:
        backend = "fallback secp256k1" if IS_FALLBACK_ECDSA else "crypto.ecdsa"
        print("=" * 72)
        print(f"ATTACK 2 — ECDSA (r, s) MALLEABILITY + low-s FIX ({backend})")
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

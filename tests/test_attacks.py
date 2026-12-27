"""Automated unit tests for Phase D security attacks & dual-scheme validation.

Run directly from the repository root with:
    python tests/test_attacks.py
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

# Insert repository root into sys.path BEFORE importing project packages so
# running `python tests/test_attacks.py` directly can resolve `attacks.*`.
ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from attacks.helpers import DualSchemeBlockchain
from blockchain.transaction import Transaction
from crypto.ecdsa import ECDSAScheme
from crypto.eddsa import EdDSAScheme
from attacks.ecdsa_malleability import run_malleability_attack
from attacks.ecdsa_nonce_reuse import (
    run_biased_nonce_attack,
    run_nonce_reuse_attack,
)
from attacks.replay_attack import run_replay_attack


def test_attack1_nonce_reuse() -> None:
    """Verify reused k leaks exact (k, d), enables forgery, and RFC 6979/8032 fix it."""
    res = run_nonce_reuse_attack(verbose=False)
    assert res["same_r"] is True
    assert res["nonce_match"] is True
    assert res["key_recovered"] is True
    assert res["recovered_priv_hex"] == res["victim_priv_hex"]
    assert res["forged_valid"] is True
    assert res["rfc6979_distinct_r"] is True
    assert res["eddsa_distinct_r"] is True
    print("[PASS] Attack 1A: ECDSA nonce reuse key recovery, forgery & deterministic fixes")


def test_attack1_biased_and_weak_prng_nonce() -> None:
    """Verify single-signature recovery for both biased MSBs and a predictable LCG."""
    res = run_biased_nonce_attack(verbose=False)
    assert res["biased_key_recovered"] is True
    assert res["weak_prng_key_recovered"] is True
    print("[PASS] Attack 1B: Biased & weak-PRNG single-signature ECDSA key recovery")


def test_attack2_ecdsa_malleability_and_low_s() -> None:
    """Verify (r, N-s) validates without low-s, alters txid/Merkle, and fails with low-s."""
    res = run_malleability_attack(verbose=False)
    assert res["orig_is_low_s"] is True
    assert res["mutated_is_low_s"] is False
    assert res["orig_valid_no_fix"] is True
    assert res["mutated_valid_no_fix"] is True
    assert res["txid_changed"] is True
    assert res["merkle_changed"] is True
    assert res["orig_valid_with_fix"] is True
    assert res["mutated_valid_with_fix"] is False
    print("[PASS] Attack 2A: ECDSA (r, N-s) malleability, txid/Merkle change & low-s rejection")


def test_attack2_eddsa_malleability_resistance() -> None:
    """Verify Adlane's EdDSAScheme rejects both (R, L-S) and non-canonical (R, S+L)."""
    res = run_malleability_attack(verbose=False)
    assert res["eddsa_neg_accepted"] is False
    if res["eddsa_plus_l_tested"]:
        assert res["eddsa_plus_l_accepted"] is False
    print("[PASS] Attack 2B: EdDSA rejects mutated (R, L-S) and non-canonical (R, S+L)")


def test_attack3_replay_attack_eddsa_and_ecdsa() -> None:
    """Verify replay works on both schemes unprotected and is blocked by account_nonce."""
    for scheme_name in ("EdDSA", "ECDSA"):
        res = run_replay_attack(scheme_name=scheme_name, verbose=False)
        # Unprotected chain accepted all 3 copies -> Alice lost 90 (100 -> 10).
        assert res["vuln_chain_valid"] is True
        assert res["vuln_alice_balance"] == 10.0
        assert res["vuln_bob_balance"] == 90.0
        # Protected chain blocked stale replay & tampered nonce; accepted fresh nonce=1.
        assert res["replay_blocked"] is True
        assert res["tampered_nonce_blocked"] is True
        assert res["safe_chain_valid"] is True
        assert res["safe_alice_balance"] == 40.0
        assert res["safe_bob_balance"] == 60.0
    print("[PASS] Attack 3: Replay exploit drains 3x unprotected; account_nonce blocks it (EdDSA & ECDSA)")


def test_dual_scheme_blockchain_validation_and_tamper_detection() -> None:
    """Verify a block mixing ECDSA + EdDSA validates and detects post-mining tampering."""
    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()
    ec_priv, ec_pub = ecdsa.generate_keypair()
    ed_priv, ed_pub = eddsa.generate_keypair()
    ts = time.time()

    tx_ec = Transaction(ec_pub, ed_pub.hex(), 12.5, 0, ts, "ECDSA")
    tx_ec.sign(ec_priv, ecdsa)
    tx_ed = Transaction(ed_pub, ec_pub.hex(), 5.0, 0, ts + 0.1, "EdDSA")
    tx_ed.sign(ed_priv, eddsa)

    chain = DualSchemeBlockchain(difficulty=2, enforce_nonces=True, enforce_low_s=False)
    chain.add_block([tx_ec, tx_ed])
    assert chain.validate_chain() is True

    # Tampering a mined transaction invalidates both the Merkle root and signature.
    chain.chain[1].transactions[0].amount = 999999.0
    assert chain.validate_chain() is False
    print("[PASS] DualSchemeBlockchain: mixed ECDSA+EdDSA block valid; tampering detected")


if __name__ == "__main__":
    test_attack1_nonce_reuse()
    test_attack1_biased_and_weak_prng_nonce()
    test_attack2_ecdsa_malleability_and_low_s()
    test_attack2_eddsa_malleability_resistance()
    test_attack3_replay_attack_eddsa_and_ecdsa()
    test_dual_scheme_blockchain_validation_and_tamper_detection()
    print("\nAll Phase D security attack tests passed!")

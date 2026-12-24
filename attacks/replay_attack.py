"""Attack 3 — Transaction Replay Attack + Incrementing account_nonce Fix.

Unlike Attacks 1 and 2, a replay attack does NOT break the cryptography at all.
It works equally against BOTH ECDSA and EdDSA because a digital signature only
proves authenticity of message bytes—it carries no memory of past blocks.

Rebroadcasting Alice's valid signed transaction drains her balance repeatedly
unless the blockchain enforces a strictly incrementing per-sender
``account_nonce`` (which is covered by the signature via ``tx.to_bytes()``).
"""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Dict

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from attacks._compat import (
    DualSchemeBlockchain,
    ECDSAScheme,
    EdDSAScheme,
    Transaction,
)


def _get_scheme(scheme_name: str):
    if scheme_name == "EdDSA":
        return EdDSAScheme()
    if scheme_name == "ECDSA":
        return ECDSAScheme()
    raise ValueError(f"Unsupported scheme_name: {scheme_name}")


def run_replay_attack(scheme_name: str = "EdDSA", verbose: bool = True) -> Dict[str, Any]:
    """Demonstrate replay draining balances (off) and account_nonce blocking it (on)."""
    scheme = _get_scheme(scheme_name)
    alice_priv, alice_pub = scheme.generate_keypair()
    _, bob_pub = scheme.generate_keypair()
    alice_id = alice_pub.hex()
    bob_id = bob_pub.hex()
    initial_alice = 100.0
    transfer_amount = 30.0
    ts = time.time()

    # Alice signs ONE legitimate transaction (account_nonce = 0)
    tx_legit = Transaction(alice_pub, bob_id, transfer_amount, 0, ts, scheme_name)
    tx_legit.sign(alice_priv, scheme)

    # --- Scenario A: Vulnerable chain (enforce_nonces=False) ---
    vuln_chain = DualSchemeBlockchain(
        difficulty=2,
        enforce_nonces=False,
        initial_balances={alice_id: initial_alice, bob_id: 0.0},
    )
    vuln_chain.add_block([tx_legit])
    vuln_chain.add_block([tx_legit])  # Replay #1
    vuln_chain.add_block([tx_legit])  # Replay #2
    vuln_valid = vuln_chain.validate_chain()
    vuln_alice_bal = vuln_chain.balances[alice_id]
    vuln_bob_bal = vuln_chain.balances[bob_id]

    # --- Scenario B: Protected chain (enforce_nonces=True) ---
    safe_chain = DualSchemeBlockchain(
        difficulty=2,
        enforce_nonces=True,
        initial_balances={alice_id: initial_alice, bob_id: 0.0},
    )
    safe_chain.add_block([tx_legit])  # Accepted (nonce 0 -> expected becomes 1)

    replay_blocked = False
    replay_error = ""
    try:
        safe_chain.add_block([tx_legit])  # Replay with stale nonce=0
    except ValueError as exc:
        replay_blocked = True
        replay_error = str(exc)

    # Attacker tries bumping account_nonce=1 while reusing Alice's old signature
    tx_tampered_nonce = Transaction(alice_pub, bob_id, transfer_amount, 1, ts, scheme_name)
    tx_tampered_nonce.signature = tx_legit.signature
    tampered_blocked = False
    tampered_error = ""
    try:
        safe_chain.add_block([tx_tampered_nonce])
    except ValueError as exc:
        tampered_blocked = True
        tampered_error = str(exc)

    # Alice signs a brand-new legitimate transaction with account_nonce=1
    tx_fresh = Transaction(alice_pub, bob_id, transfer_amount, 1, ts + 1.0, scheme_name)
    tx_fresh.sign(alice_priv, scheme)
    safe_chain.add_block([tx_fresh])

    safe_valid = safe_chain.validate_chain()
    safe_alice_bal = safe_chain.balances[alice_id]
    safe_bob_bal = safe_chain.balances[bob_id]

    if verbose:
        print("=" * 72)
        print(f"ATTACK 3 — TRANSACTION REPLAY ATTACK ({scheme_name})")
        print("=" * 72)
        print(f"Initial balances      : Alice={initial_alice:.1f}, Bob=0.0")
        print(f"One signed tx created : Alice -> Bob, {transfer_amount:.1f}, account_nonce=0")
        print("-" * 72)
        print(f"[VULNERABLE — enforce_nonces=False] Replayed 2 extra times (3 blocks):")
        print(f"  Chain valid?        : {vuln_valid}")
        print(f"  Final balances      : Alice={vuln_alice_bal:.1f}, Bob={vuln_bob_bal:.1f}  <-- DRAINED 3x!")
        print("-" * 72)
        print(f"[PROTECTED  — enforce_nonces=True]")
        print(f"  Tx (nonce=0) mined  : Accepted (expected_nonce[Alice] -> 1)")
        print(f"  Replay (nonce=0)    : Blocked={replay_blocked} ({replay_error})")
        print(f"  Tampered (nonce=1)  : Blocked={tampered_blocked} ({tampered_error})")
        print(f"  Fresh tx (nonce=1)  : Accepted (signed by Alice with new nonce)")
        print(f"  Chain valid?        : {safe_valid}")
        print(f"  Final balances      : Alice={safe_alice_bal:.1f}, Bob={safe_bob_bal:.1f}")

    return {
        "scheme_name": scheme_name,
        "vuln_chain_valid": vuln_valid,
        "vuln_alice_balance": vuln_alice_bal,
        "vuln_bob_balance": vuln_bob_bal,
        "replay_blocked": replay_blocked,
        "tampered_nonce_blocked": tampered_blocked,
        "safe_chain_valid": safe_valid,
        "safe_alice_balance": safe_alice_bal,
        "safe_bob_balance": safe_bob_bal,
    }


def run_demo(verbose: bool = True) -> Dict[str, Any]:
    """Run Attack 3 for both EdDSA and ECDSA to prove it is scheme-agnostic."""
    ed_res = run_replay_attack("EdDSA", verbose=verbose)
    if verbose:
        print()
    ec_res = run_replay_attack("ECDSA", verbose=verbose)
    return {"EdDSA": ed_res, "ECDSA": ec_res}


if __name__ == "__main__":
    run_demo(verbose=True)

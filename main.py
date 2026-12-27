"""ARMO M1 SSI — Dual-Scheme Blockchain (ECDSA + EdDSA) Interactive CLI Demo.

Built for the 15-20 minute live oral defense. Ties together wallet creation,
dual-scheme block mining, all 3 Phase D security attacks, and Phase E
benchmarking in one menu-driven script.

Usage:
    python main.py              # Interactive menu for the 15-20 min oral defense
    python main.py --demo-all   # Non-interactive full end-to-end walkthrough
"""

from __future__ import annotations

import sys
import time
from typing import Any, Dict

from attacks._compat import (
    DualSchemeBlockchain,
    ECDSAScheme,
    EdDSAScheme,
    IS_FALLBACK_ECDSA,
    Transaction,
)
from attacks.ecdsa_malleability import run_malleability_attack
from attacks.ecdsa_nonce_reuse import (
    run_biased_nonce_attack,
    run_nonce_reuse_attack,
)
from attacks.replay_attack import run_demo as run_replay_demo


def _banner(title: str) -> None:
    """Print a clean ASCII section header (safe on Windows PowerShell cp1252)."""
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


# ---------------------------------------------------------------------------
# Step 1: Wallet Creation
# ---------------------------------------------------------------------------


def demo_create_wallets(state: Dict[str, Any]) -> None:
    """Generate one ECDSA wallet (Alice) and one EdDSA wallet (Bob) and store in state."""
    _banner("1. WALLET CREATION — ECDSA (secp256k1) & EdDSA (Ed25519)")
    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()

    ec_priv, ec_pub = ecdsa.generate_keypair()  # 32B privkey, 33B compressed pubkey
    ed_priv, ed_pub = eddsa.generate_keypair()  # 32B seed,    32B compressed pubkey

    # Share generated wallets via `state` so Option 2 reuses the exact same keys.
    state["wallets"] = {
        "alice_ecdsa": (ec_priv, ec_pub),
        "bob_eddsa": (ed_priv, ed_pub),
    }

    ec_label = "fallback secp256k1" if IS_FALLBACK_ECDSA else "crypto.ecdsa"
    print(f"ECDSA backend       : {ec_label}")
    print(f"Alice (ECDSA) priv  : {len(ec_priv)} bytes | {ec_priv.hex()[:32]}...")
    print(f"Alice (ECDSA) pub   : {len(ec_pub)} bytes | {ec_pub.hex()[:32]}... (compressed)")
    print(f"Bob   (EdDSA) seed  : {len(ed_priv)} bytes | {ed_priv.hex()[:32]}...")
    print(f"Bob   (EdDSA) pub   : {len(ed_pub)} bytes | {ed_pub.hex()[:32]}... (compressed)")


# ---------------------------------------------------------------------------
# Step 2: Dual-Scheme Block Mining & Validation
# ---------------------------------------------------------------------------


def demo_dual_scheme_block(state: Dict[str, Any]) -> None:
    """Mine and validate a single block containing both an ECDSA and an EdDSA tx."""
    _banner("2. DUAL-SCHEME BLOCK MINING & FULL CHAIN VALIDATION")
    # Automatically create wallets if Option 2 is run before Option 1.
    if "wallets" not in state:
        demo_create_wallets(state)

    ecdsa = ECDSAScheme()
    eddsa = EdDSAScheme()
    alice_priv, alice_pub = state["wallets"]["alice_ecdsa"]
    bob_priv, bob_pub = state["wallets"]["bob_eddsa"]
    ts = time.time()

    # Transaction 1: Alice signs with ECDSA (secp256k1).
    tx_ec = Transaction(alice_pub, bob_pub.hex(), 20.0, 0, ts, "ECDSA")
    tx_ec.sign(alice_priv, ecdsa)

    # Transaction 2: Bob signs with EdDSA (Ed25519).
    tx_ed = Transaction(bob_pub, alice_pub.hex(), 7.5, 0, ts + 0.1, "EdDSA")
    tx_ed.sign(bob_priv, eddsa)

    # DualSchemeBlockchain routes each tx to its matching verifier and tracks nonces.
    chain = DualSchemeBlockchain(
        difficulty=2,  # Low difficulty keeps live demo mining instantaneous.
        enforce_nonces=True,
        enforce_low_s=False,
        initial_balances={alice_pub.hex(): 100.0, bob_pub.hex(): 50.0},
    )
    block = chain.add_block([tx_ec, tx_ed])
    is_valid = chain.validate_chain()

    print(f"Block index         : {block.index}")
    print(f"Transactions        : {len(block.transactions)} (1 ECDSA + 1 EdDSA)")
    print(f"ECDSA sig size      : {len(tx_ec.signature)} bytes")
    print(f"EdDSA sig size      : {len(tx_ed.signature)} bytes")
    print(f"Merkle root         : {block.merkle_root[:32]}...")
    print(f"Prev hash           : {block.prev_hash[:32]}...")
    print(f"PoW nonce           : {block.pow_nonce} (difficulty={chain.difficulty})")
    print(f"Block hash          : {block.block_hash}")
    print(f"Full chain valid?   : {is_valid}")
    print(
        f"Updated balances    : Alice={chain.balances[alice_pub.hex()]:.1f}, "
        f"Bob={chain.balances[bob_pub.hex()]:.1f}"
    )


# ---------------------------------------------------------------------------
# Steps 3-5: Phase D Security Attacks
# ---------------------------------------------------------------------------


def demo_attack_1() -> None:
    """Run Attack 1A (nonce reuse key recovery) and 1B (biased/weak-PRNG nonce)."""
    run_nonce_reuse_attack(verbose=True)
    run_biased_nonce_attack(verbose=True)


def demo_attack_2() -> None:
    """Run Attack 2 (ECDSA (r, N-s) malleability, low-s fix, and EdDSA contrast)."""
    run_malleability_attack(verbose=True)


def demo_attack_3() -> None:
    """Run Attack 3 (transaction replay & account_nonce fix for EdDSA and ECDSA)."""
    run_replay_demo(verbose=True)


# ---------------------------------------------------------------------------
# Step 6: Phase E Performance Benchmarks
# ---------------------------------------------------------------------------


def _measure_ms(fn, iterations: int) -> float:
    """Return average execution time of fn() in milliseconds over `iterations` runs."""
    t0 = time.perf_counter()
    for _ in range(iterations):
        fn()
    return ((time.perf_counter() - t0) / iterations) * 1000.0


def demo_benchmarks() -> None:
    """Call Adem's benchmarks/run_benchmarks.py if present, else run a quick preview."""
    _banner("6. PERFORMANCE BENCHMARKS (ECDSA vs. EdDSA)")
    # Auto-hook into Adem's full Phase E suite once merged (no edit to main.py needed).
    try:
        import benchmarks.run_benchmarks as bench_mod  # type: ignore[import-not-found]

        for entry in ("run_benchmarks", "run_all", "main"):
            fn = getattr(bench_mod, entry, None)
            if callable(fn):
                fn()
                return
    except ImportError:
        pass

    print("Note: benchmarks/run_benchmarks.py (Adem, Phase E) is not merged yet.")
    print("Running quick built-in ECDSA vs. EdDSA preview (pure Python, 20 iters):\n")

    msg = b"ARMO M1 SSI quick benchmark transaction payload"
    iters = 20

    ecdsa = ECDSAScheme()
    ec_priv, ec_pub = ecdsa.generate_keypair()
    ec_sig = ecdsa.sign(ec_priv, msg)

    eddsa = EdDSAScheme()
    ed_priv, ed_pub = eddsa.generate_keypair()
    ed_sig = eddsa.sign(ed_priv, msg)

    ec_kg = _measure_ms(ecdsa.generate_keypair, iters)
    ec_sign = _measure_ms(lambda: ecdsa.sign(ec_priv, msg), iters)
    ec_ver = _measure_ms(lambda: ecdsa.verify(ec_pub, msg, ec_sig), iters)

    ed_kg = _measure_ms(eddsa.generate_keypair, iters)
    ed_sign = _measure_ms(lambda: eddsa.sign(ed_priv, msg), iters)
    ed_ver = _measure_ms(lambda: eddsa.verify(ed_pub, msg, ed_sig), iters)

    print(
        f"{'Scheme':<18} | {'Keygen (ms)':>11} | {'Sign (ms)':>9} | "
        f"{'Verify (ms)':>11} | {'Pub (B)':>7} | {'Sig (B)':>7}"
    )
    print("-" * 76)
    print(
        f"{'ECDSA secp256k1':<18} | {ec_kg:>11.3f} | {ec_sign:>9.3f} | "
        f"{ec_ver:>11.3f} | {len(ec_pub):>7} | {len(ec_sig):>7}"
    )
    print(
        f"{'EdDSA Ed25519':<18} | {ed_kg:>11.3f} | {ed_sign:>9.3f} | "
        f"{ed_ver:>11.3f} | {len(ed_pub):>7} | {len(ed_sig):>7}"
    )
    print(
        "\nCaveat: Ed25519 uses extended projective coords + 4-bit base table + "
        "Shamir's trick,\n        while secp256k1 currently uses affine coordinates."
    )


# ---------------------------------------------------------------------------
# Entrypoints (interactive menu & non-interactive --demo-all mode)
# ---------------------------------------------------------------------------


def run_all_demos() -> None:
    """Execute Steps 1 -> 6 sequentially without prompting (ideal for testing/logs)."""
    state: Dict[str, Any] = {}
    demo_create_wallets(state)
    demo_dual_scheme_block(state)
    demo_attack_1()
    demo_attack_2()
    demo_attack_3()
    demo_benchmarks()
    _banner("END-TO-END DEMO COMPLETE")


def interactive_menu() -> None:
    """Display the interactive CLI menu used during the live oral defense."""
    state: Dict[str, Any] = {}
    actions = {
        "1": ("Create ECDSA & EdDSA Wallets", lambda: demo_create_wallets(state)),
        "2": ("Mine & Validate Dual-Scheme Block", lambda: demo_dual_scheme_block(state)),
        "3": ("Attack 1 — ECDSA Nonce Reuse & Biased Nonce", demo_attack_1),
        "4": ("Attack 2 — ECDSA (r, s) Malleability + low-s Fix", demo_attack_2),
        "5": ("Attack 3 — Transaction Replay + account_nonce Fix", demo_attack_3),
        "6": ("Run Performance Benchmarks (Phase E)", demo_benchmarks),
        "7": ("Run Full End-to-End Defense Walkthrough (1 -> 6)", run_all_demos),
    }

    while True:
        _banner("ARMO M1 SSI — Dual-Scheme Blockchain (ECDSA + EdDSA) CLI")
        for key, (label, _) in actions.items():
            print(f"  [{key}] {label}")
        print("  [0] Exit")

        choice = input("\nSelect an option: ").strip()
        if choice == "0":
            print("Goodbye.")
            break
        if choice in actions:
            actions[choice][1]()
        else:
            print(f"Invalid option: {choice!r}")


def main() -> None:
    """Route `--demo-all` to automatic mode; otherwise open the interactive menu."""
    if "--demo-all" in sys.argv[1:]:
        run_all_demos()
    else:
        interactive_menu()


if __name__ == "__main__":
    main()

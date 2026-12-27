"""Phase D security attacks package (ECDSA & EdDSA blockchain analysis).

Re-exports the four main attack runners so callers (tests, CLI, report scripts)
can import them cleanly from ``attacks``.
"""

from attacks.ecdsa_malleability import run_malleability_attack
from attacks.ecdsa_nonce_reuse import run_biased_nonce_attack, run_nonce_reuse_attack
from attacks.replay_attack import run_replay_attack

__all__ = [
    "run_nonce_reuse_attack",
    "run_biased_nonce_attack",
    "run_malleability_attack",
    "run_replay_attack",
]

# Djini Adem — Minimal Blockchain + Benchmarks (Phases C & E)

**Branch:** `adem`

## Checklist
- [ ] `transaction.py`: `sender` (public key), `recipient`, `amount`, `account_nonce`, `timestamp`, `scheme_type` (`"ECDSA"` or `"EdDSA"`), `signature`, `payload_bytes()`
- [ ] `merkle.py`: Binary SHA-256 Merkle tree & `merkle_root`
- [ ] `block.py`: Block structure + simple Proof of Work (leading-zero difficulty)
- [ ] `chain.py`: Full chain validator + `validate_transaction(tx, check_nonce=True)` hook for Yasser's replay attack
- [ ] `benchmarks.py`: Keygen/Sign/Verify times, key & signature sizes, block validation throughput + plots
- [ ] Report section: Blockchain architecture, Merkle/PoW, experimental benchmark results & graphs

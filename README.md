# ecdsa-eddsa-blockchain

A minimal blockchain implemented in Python featuring **ECDSA (`secp256k1`)** and **EdDSA (`Ed25519`)** digital signatures. Includes elliptic curve cryptography from scratch, signed transactions, block validation, proof of work, security analysis, and performance comparisons between both signature schemes.

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Professor:** Dr. Djamila Dahmani

---

## Project Structure

```text
ecdsa-eddsa-blockchain/
├── crypto/
│   ├── __init__.py
│   ├── base.py                         # Shared SignatureScheme interface
│   ├── ed25519_curve.py                # Adlane — Ed25519 field, curve, projective ops & compression
│   ├── eddsa.py                        # Adlane — RFC 8032 clamping & EdDSAScheme
│   ├── secp256k1_curve.py              # Akram  — secp256k1 field & curve arithmetic
│   └── ecdsa.py                        # Akram  — RFC 6979 & ECDSAScheme
├── blockchain/
│   ├── __init__.py
│   ├── transaction.py                  # Adem   — Dual-scheme Transaction & serialization
│   ├── merkle.py                       # Adem   — SHA-256 MerkleTree
│   ├── block.py                        # Adem   — Block header & Proof of Work
│   └── chain.py                        # Adem   — Blockchain validator
├── attacks/
│   ├── __init__.py
│   ├── helpers.py                      # Yasser — Slim ECDSA toggles & DualSchemeBlockchain adapter
│   ├── ecdsa_nonce_reuse.py            # Yasser — Attack 1: nonce reuse, biased & weak-PRNG recovery
│   ├── ecdsa_malleability.py           # Yasser — Attack 2: (r, N-s) malleability + low-s + EdDSA contrast
│   ├── replay_attack.py                # Yasser — Attack 3: transaction replay + account_nonce fix
│   ├── ecdsa_eddsa_study_guide.md      # Yasser — Top-to-bottom ECDSA, EdDSA & vulnerability study guide
│   └── yasser.md                       # Yasser — Phase D integration checklist & roadmap
├── benchmarks/
│   └── run_benchmarks.py               # Adem   — Phase E performance benchmarks (pending merge)
├── report/
│   ├── adlane_ed25519_report.md        # Adlane — Ed25519 theory, proof & ECDLP report
│   ├── adlane_ed25519_diagrams.md      # Adlane — Supporting diagrams
│   └── yasser_security_report.md       # Yasser — Phase D security analysis & ECDSA vs. EdDSA comparison
├── tests/
│   ├── test_rfc8032.py                 # Adlane — RFC 8032 vectors + PyNaCl/cryptography cross-checks
│   ├── test_rfc6979.py                 # Akram  — secp256k1 + RFC 6979 vector + reference cross-checks
│   ├── test_blockchain.py              # Adem   — Blockchain unit tests (pending merge)
│   └── test_attacks.py                 # Yasser — Phase D automated exploit & countermeasure tests
├── main.py                             # Yasser — Linux-style interactive CLI console & demo runner
├── requirements.txt                    # Optional reference crypto libraries (PyNaCl, ecdsa, cryptography)
├── .gitignore
└── README.md
```

---

## Quick Start & CLI Usage

The core project runs on **Python 3.10+ using only the standard library** (no external packages required for the from-scratch implementations, attacks, or CLI).

```bash
# Launch the interactive Linux-style terminal console (pre-loaded with 8 wallets, 5 mined blocks / 15 txs, and 6 mempool txs)
python main.py

# Start the interactive console empty (0 wallets, 0 mempool, Genesis block only)
python main.py --empty

# Show all CLI flags, interactive shell commands, and examples
python main.py -h

# Run the full 6-step oral defense walkthrough non-interactively
python main.py --demo-all

# Run a specific Phase D security attack directly (1a, 1b, 1, 2, 3, or all)
python main.py --attack 1a
python main.py --attack 2
python main.py --attack all

# Run all available verification test suites with a pass/fail summary
python main.py --tests

# Run ECDSA vs. EdDSA performance benchmarks
python main.py --bench

# Disable ANSI terminal colors (useful for plain logs or pipes)
python main.py --no-color
```

Inside the interactive `armo@blockchain:~$` console, you can use menu numbers (`1`–`7`, `0`) or shell commands (`status`, `clear`/`cls`, `help`/`?`, `back`/`..`, `exit`/`quit`/`q`).

---

## Running Tests

```bash
python tests/test_rfc6979.py    # Akram  — secp256k1 & RFC 6979 tests
python tests/test_rfc8032.py    # Adlane — Ed25519 & RFC 8032 §7.1 official test vectors
python tests/test_attacks.py    # Yasser — Attacks 1A, 1B, 2, 3 & DualSchemeBlockchain tests
```

> **Optional reference cross-checks:** `test_rfc6979.py` and `test_rfc8032.py` also cross-verify against `ecdsa`, `PyNaCl`, and `cryptography` if installed (`pip install -r requirements.txt`); otherwise those optional checks are skipped cleanly.

---

## Team & Branches

| Member | Branch | Focus |
| :--- | :--- | :--- |
| **Benzaid Akram** | `akram` | `secp256k1` + ECDSA + RFC 6979 tests |
| **Hadjmoussa Adlane** | `adlane` | `Ed25519` + EdDSA + RFC 8032 tests |
| **Djini Adem** | `adem` | Minimal Blockchain + Benchmarks |
| **Mokdad Abdellah Yasser** | `yasser` | Security Attacks + CLI Integration |

---

## Git Workflow

1. Clone the repo and create/switch to your personal branch:
   ```bash
   git checkout -b <your-branch>   # akram | adlane | adem | yasser
   ```
2. Implement your modules following the shared interface in [`crypto/base.py`](./crypto/base.py).
3. Open a Pull Request into `main` when a milestone is ready.
4. **Cross-Review Rule:**
   - **Akram ↔ Adlane** review each other's PRs.
   - **Adem ↔ Yasser** review each other's PRs.

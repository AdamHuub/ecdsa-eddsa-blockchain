# ecdsa-eddsa-blockchain

A minimal blockchain implemented in Python featuring **ECDSA (`secp256k1`)** and **EdDSA (`Ed25519`)** digital signatures. Includes elliptic curve cryptography from scratch, signed transactions, block validation, proof of work, security analysis, and performance comparisons between both signature schemes.

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Professor:** Dr. Djamila Dahmani

---

## Project Structure

```text
ARMO PROJECT/
├── crypto/
│   ├── __init__.py
│   ├── base.py                 # Shared SignatureScheme interface
│   ├── ed25519_curve.py        # Adlane — field, curve, add, scalar_mult, compress
│   ├── eddsa.py                # Adlane — clamping + EdDSAScheme
│   ├── secp256k1_curve.py      # Akram  — secp256k1 math
│   └── ecdsa.py                # Akram  — ECDSAScheme
├── blockchain/
│   ├── __init__.py
│   ├── transaction.py          # Adem
│   ├── merkle.py               # Adem
│   ├── block.py                # Adem
│   └── chain.py                # Adem
├── attacks/
│   ├── __init__.py
│   ├── ecdsa_nonce_reuse.py    # Yasser
│   ├── ecdsa_malleability.py   # Yasser
│   └── replay_attack.py        # Yasser
├── benchmarks/
│   └── run_benchmarks.py       # Adem / Adlane / Akram
├── tests/
│   ├── test_rfc8032.py         # Adlane (RFC 8032 vectors + PyNaCl cross-check)
│   ├── test_rfc6979.py         # Akram
│   ├── test_blockchain.py      # Adem
│   └── test_attacks.py         # Yasser
├── main.py                     # Yasser (CLI demo runner)
├── .gitignore
└── README.md
```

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

# ecdsa-eddsa-blockchain

A minimal blockchain implemented in Python featuring **ECDSA (`secp256k1`)** and **EdDSA (`Ed25519`)** digital signatures. Includes elliptic curve cryptography from scratch, signed transactions, block validation, proof of work, security analysis, and performance comparisons between both signature schemes.

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Professor:** Dr. Djamila Dahmani

---

## Team & Folders

| Member | Branch | Folder | Role |
| :--- | :--- | :--- | :--- |
| **Benzaid Akram** | `akram` | [`akram-ecdsa/`](./akram-ecdsa/) | Finite Fields + ECDSA (`secp256k1`) |
| **Hadjmoussa Adlane** | `adlane` | [`adlane-eddsa/`](./adlane-eddsa/) | Twisted Edwards + EdDSA (`Ed25519`) |
| **Djini Adem** | `adem` | [`adem-blockchain/`](./adem-blockchain/) | Minimal Blockchain + Benchmarks |
| **Mokdad Abdellah Yasser** | `yasser` | [`yasser-security/`](./yasser-security/) | Security Attacks + CLI Integration |

---

## Git Workflow

1. Clone the repo and create/switch to your personal branch:
   ```bash
   git checkout -b <your-branch>   # akram | adlane | adem | yasser
   ```
2. Work inside your own folder and implement the shared interface in [`crypto/base.py`](./crypto/base.py).
3. Open a Pull Request into `main` when a milestone is ready.
4. **Cross-Review Rule:**
   - **Akram ↔ Adlane** review each other's PRs.
   - **Adem ↔ Yasser** review each other's PRs.

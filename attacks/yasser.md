# Mokdad Abdellah Yasser — Security Attacks, Integration & Roadmap (Phase D)

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Professor:** Dr. Djamila Dahmani  
**Target Branch:** `yasser` (per [`README.md`](../README.md))  
**Reference Spec:** [`Description du Projet M1SSI.pdf`](../Description%20du%20Projet%20M1SSI.pdf)  
**Cross-Review Partner:** Djini Adem (Adem ↔ Yasser PR review rule)

---

## Owned Deliverables

- `attacks/ecdsa_nonce_reuse.py` — Attack 1: ECDSA nonce reuse & biased/predictable nonce private-key recovery + forged transaction
- `attacks/ecdsa_malleability.py` — Attack 2: ECDSA $(r, s) \to (r, n - s)$ malleability + tx hash mutation + `low-s` countermeasure (contrasted with EdDSA)
- `attacks/replay_attack.py` — Attack 3: Transaction replay exploit + incrementing `account_nonce` countermeasure
- `tests/test_attacks.py` — Automated unit tests verifying all 3 attacks succeed unprotected and fail with countermeasures enabled
- `main.py` — Interactive CLI demo runner for the **15–20 minute** oral defense (replacing the current 6-line stub)
- `report/yasser_security_report.md` — ~6–7 page security analysis, EdDSA resistance discussion, ECDSA vs. EdDSA comparison table & conclusion (part of the team's **20–30 page** combined report)

---

## 1. Project Status vs. `Description du Projet M1SSI.pdf`

| PDF Stage / Deliverable | Official Requirement | Current Status (Verified) | What Remains |
| :--- | :--- | :--- | :--- |
| **a. Étude théorique** | $\mathbb{F}_p$, secp256k1 & Ed25519, group law, ECDLP (Pollard's $\rho$, BSGS), hashes/Merkle, cofactor, malleability, correctness proofs | **~30–40%** — Adlane's [`report/adlane_ed25519_report.md`](../report/adlane_ed25519_report.md) (239 lines) + [`report/adlane_ed25519_diagrams.md`](../report/adlane_ed25519_diagrams.md) cover Ed25519, proof, cofactor, and ECDLP | Akram's $\mathbb{F}_p$/secp256k1/ECDSA proof, Adem's blockchain/Merkle/PoW theory & methodology, Yasser's security analysis & comparison, and merging all sections into one **20–30 page** report |
| **b. Couche cryptographique** | Modular math, curve ops, from-scratch ECDSA & EdDSA, comparison vs. reference library | **EdDSA: Done on `main`**<br>**ECDSA: Partial on `origin/akram`** (not merged) | **Adlane:** Done (`crypto/ed25519_curve.py`, `crypto/eddsa.py`, `tests/test_rfc8032.py`).<br>**Akram:** Merge `origin/akram`, fix `scalar_mult` negation bug, add custom `k` & `enforce_low_s`, add official RFC 6979 vectors + reference library cross-check |
| **c. Implémentation de la blockchain** | Transaction (`sender` = pubkey, `recipient`, `amount`, `account_nonce`, `timestamp`, `scheme_type`, `signature`), blocks, hashing, chaining, Merkle root, simple PoW, full chain validation, dual-scheme routing | **Core data structures on `main`** (`blockchain/transaction.py`, `merkle.py`, `block.py`, `chain.py`); `adem`/`list` branches are outdated | Fix bare imports in `block.py`/`chain.py`, wire real dual-scheme `tx.verify()` routing into `add_block()` & `validate_chain()`, add per-sender `account_nonce` tracking (and optional balances), add `tests/test_blockchain.py` |
| **d. Analyse de sécurité (Yasser)** | ECDSA nonce reuse/bias key recovery, $(r, s)$ malleability + `low-s`, replay attack + account nonce, EdDSA resistance (nonces + side-channels) | **Done on branch `yasser`** (uses `attacks/_compat.py` adapter until Akram/Adem merge) | Swap out temporary `attacks/_compat.py` shims once Akram & Adem merge |
| **e. Évaluation expérimentale** | Keygen/sign/verify timings, key & signature sizes, block validation throughput | **~20%** — Adlane's Ed25519 timing in `tests/test_rfc8032.py` + quick preview in `main.py` | Create `benchmarks/run_benchmarks.py` (`benchmarks/` only has `.gitkeep`): ECDSA vs. EdDSA, from-scratch vs. reference, sizes, throughput for 50 / 100 / 500 tx blocks, tables + charts + report section |
| **5. Livrables — Code & Tests** | Commented source code, GitHub repo, RFC 6979 & RFC 8032 unit tests | **RFC 8032 & Phase D tests done; RFC 6979 incomplete** | Complete `tests/test_rfc6979.py`, add `tests/test_blockchain.py`, ensure clean `main` after merges |
| **5. Livrables — Rapport** | 20–30 page report (theory, design, results, critical analysis) | **2 of 4 member drafts ready** (Adlane & Yasser) | Complete Akram and Adem sections (~6–7 pages each), assemble final 20–30 page document |
| **5. Livrables — Démo orale** | 15–20 minute live oral demonstration | **CLI ready on branch `yasser`** (`python main.py` / `--demo-all`) | Rehearse end-to-end flow once Akram & Adem merge |

---

## 2. What You Need From Each Teammate (Exact Handoff Checklists)

> **Why sequencing matters:** Because Phase D integrates and attacks both signature schemes and the blockchain, final end-to-end integration waits on **Akram** and **Adem** completing these exact hooks. **You do not need anything else from Adlane.**

### Adlane — Ed25519 / EdDSA (`adlane` → already merged into `main`) — Ready / No Blockers

- [x] `crypto/ed25519_curve.py` — Field constants, extended projective coordinates, 4-bit base table, Shamir's trick, unified/complete addition, 32-byte compression/decompression.
- [x] `crypto/eddsa.py` — `expand_private_key()` clamping and `EdDSAScheme(SignatureScheme)` following RFC 8032 (including strict `if s >= L: return False` malleability rejection).
- [x] `tests/test_rfc8032.py` — Official RFC 8032 §7.1 test vectors (TEST 1, 2, 3), negative/malleability tests, and `PyNaCl` / `cryptography` cross-checks.
- [x] `report/adlane_ed25519_report.md` and `report/adlane_ed25519_diagrams.md` — Theoretical draft complete (even though the Layer 5 checkboxes in `crypto/adlane.md` were never ticked off).
- [ ] *(Optional cleanup)* Remove scratch checklist `crypto/adlane.md` (or tick off its Layer 5 checkboxes) before final submission.

### Akram — secp256k1 / ECDSA (`origin/akram` at `c87b5b4` — NOT merged into `main`)

> **Blocks final integration of:** Attack 1 (`ecdsa_nonce_reuse.py`) and Attack 2 (`ecdsa_malleability.py`).

- [ ] **Merge `origin/akram` into `main`** (`crypto/secp256k1_curve.py`, `crypto/ecdsa.py`, `tests/test_rfc6979.py`).
- [ ] **Fix negative-scalar bug in `crypto/secp256k1_curve.py` (`scalar_mult`)**: For Weierstrass curves ($y^2 = x^3 + 7$), the inverse of $(x, y)$ is $(x, -y \bmod p)$. Currently `scalar_mult` wrongly negates `x`:
  ```python
  # Current (wrong):
  point = (-point[0] % P, point[1] % P) if point is not IDENTITY else IDENTITY
  # Fix:
  point = (point[0] % P, -point[1] % P) if point is not IDENTITY else IDENTITY
  ```
- [ ] **Add optional custom nonce parameter to `ECDSAScheme.sign()`** (or expose a `sign_with_nonce` helper) so Attack 1 can force nonce reuse and biased/weak-PRNG nonces:
  ```python
  def sign(self, private_key: bytes, message: bytes, k: int | None = None) -> bytes:
  ```
  *(Default `k=None` keeps RFC 6979 deterministic signing; providing `k` uses it directly after validating `1 <= k < N`.)*
- [ ] **Add `enforce_low_s: bool = False` option to `ECDSAScheme.verify()`** (and optionally `sign()`), rejecting `s > N // 2` when `True`, so Attack 2 can toggle the BIP 62/146 `low-s` countermeasure live.
- [ ] **Complete `tests/test_rfc6979.py`**:
  - Move `sys.path.insert(0, ROOT_DIR)` **above** `import crypto.*` (currently runs after the imports, so running `python tests/test_rfc6979.py` directly can fail with `ModuleNotFoundError`).
  - Add **official RFC 6979 test vectors** (currently only checks determinism against itself).
  - Add **reference library cross-checks** (e.g., `ecdsa` / `cryptography`) as required by PDF Section 4.b and Section 5.
- [ ] *(Optional per team plan)* Extract shared `crypto/math_utils.py` (`mod_inv`, `mod_sqrt`, Legendre symbol) if the team still wants it separate from the curve modules.
- [ ] **Write Akram's report section (~6–7 pages):** $\mathbb{F}_p$ fundamentals, secp256k1 parameters & group law (including $P + (-P) = \mathcal{O}$ and $P = Q$), ECDSA algorithm + correctness proof, RFC 6979 & reference validation.

### Adem — Minimal Blockchain + Benchmarks (latest code is on `main`; `adem`/`list` branches at `06725c6` are outdated)

> **Blocks final integration of:** Attack 3 (`replay_attack.py`), `main.py` CLI demo, and Benchmark menu item.

- [ ] **Fix bare imports for package compatibility:**
  - `blockchain/block.py`: change `from merkle import MerkleTree` → `from .merkle import MerkleTree`
  - `blockchain/chain.py`: change `from block import Block` and `from merkle import MerkleTree` → `from .block import Block` and `from .merkle import MerkleTree`
  - Goal: `from blockchain.chain import Blockchain` works cleanly from the repository root.
- [ ] **Wire real dual-scheme signature verification into `Blockchain.add_block()` and `Blockchain.validate_chain()`:** Currently both only check `tx.is_valid()` and `tx.signature is not None`; they never call `tx.verify(scheme)` or route `"ECDSA"` vs. `"EdDSA"` based on `tx.scheme_type`.
- [ ] **Implement per-sender `account_nonce` tracking in `Blockchain`** with a configurable toggle (e.g., `enforce_nonces: bool = True`) and optional account balances, so Attack 3 can show:
  - With `enforce_nonces=False`: rebroadcasting Alice's valid signed tx succeeds and drains her balance twice.
  - With `enforce_nonces=True`: the replayed tx is rejected; only a newly signed tx with `account_nonce = expected_nonce` passes.
- [ ] **Replace `blockchain/testBlockChain.py`** (currently a 9-line genesis smoke script) with proper unit tests in `tests/test_blockchain.py` (dual-scheme tx validation, tampered Merkle root detection, broken `prev_hash`, invalid PoW, nonce replay rejection).
- [ ] **Implement Phase E benchmark suite in `benchmarks/run_benchmarks.py`:** Keygen/sign/verify timings (from-scratch vs. reference, ECDSA vs. EdDSA), public key & signature sizes (bytes), block validation throughput (tx/sec for 50 / 100 / 500 transactions), tables + plots.
- [ ] **Write Adem's report section (~6–7 pages):** Blockchain architecture & data structures, experimental methodology & hardware/software setup, benchmark tables/charts & Python vs. C performance analysis.

---

## 3. What You Can Do RIGHT NOW (No Waiting Required)

Even before Akram and Adem finish their updates, you can build ~85–90% of Phase D immediately and plug in their final hooks with minimal edits later.

### Step 0 — Branch Setup
- [x] Create and switch to your branch per [`README.md`](../README.md):
  ```bash
  git checkout -b yasser
  ```
- [x] *(Do NOT touch `crypto/*` or `blockchain/*` on your branch — leave those for Akram and Adem, or coordinate PR merges cleanly.)*

### Step 1 — Attack 1: ECDSA Nonce Reuse & Biased Nonce (`attacks/ecdsa_nonce_reuse.py`)
- [x] Implement **nonce reuse private-key recovery** (recovers `k` and `d`, asserts exact match, forges a fraudulent `Transaction` and verifies it passes ECDSA verification).
- [x] Implement **biased / predictable nonce weakness demo** (12-bit unknown suffix O(1) point-stepping recovery + predictable LCG PRNG recovery).
- [x] Automatically uses Akram's `crypto.ecdsa.ECDSAScheme` once merged via `attacks/_compat.py`.

### Step 2 — Attack 2: ECDSA $(r, s)$ Malleability + `low-s` Fix (`attacks/ecdsa_malleability.py`)
- [x] Take a valid canonical low-`s` ECDSA-signed `Transaction` and compute $(r, n - s)$ without knowing the private key.
- [x] Verify both pass when `enforce_low_s=False` and prove `txid` / Merkle root change.
- [x] Verify `enforce_low_s=True` rejects the mutated high-$s$ signature while accepting the original low-$s$ signature.
- [x] Side-by-side contrast with `EdDSAScheme` rejecting $(R, L - S)$ and $(R, S + L)$.

### Step 3 — Attack 3: Transaction Replay Attack + Account Nonce Fix (`attacks/replay_attack.py`)
- [x] Sign one legitimate transaction (`account_nonce=0`) for both `EdDSA` and `ECDSA`.
- [x] Demonstrate vulnerable mode (`enforce_nonces=False`) draining Alice's balance 3x (`100.0 -> 10.0`).
- [x] Demonstrate protected mode (`enforce_nonces=True`) blocking the replayed `nonce=0` tx and tampered `nonce=1` tx, and accepting a freshly signed `nonce=1` tx.

### Step 4 — Attack Unit Tests (`tests/test_attacks.py`)
- [x] Automated assertions for Attacks 1A, 1B, 2A, 2B, 3 (EdDSA & ECDSA), and `DualSchemeBlockchain` validation/tamper detection.

### Step 5 — CLI Demo Runner (`main.py`)
- [x] Interactive terminal menu + `--demo-all` flag covering wallets, dual-scheme block mining, Attacks 1–3, Phase E benchmark hook (with built-in quick preview), and full walkthrough.

### Step 6 — Security Analysis & Comparison Report (`report/yasser_security_report.md`, ~6–7 pages)
- [x] Drafted with mathematical derivations, toy numerical example, real-world context, **verified live terminal logs**, EdDSA resistance analysis (including honest pure-Python vs. C caveat), comprehensive ECDSA vs. EdDSA comparison table, conclusion, and oral defense Q&A cheat sheet.

---

## 4. Integration, Cross-Review & Defense Readiness (After Teammates Merge)

- [ ] Ensure `origin/akram` (with fixes) and Adem's updated `blockchain/` + `benchmarks/` are merged into `main`.
- [ ] Remove any temporary local helper shims in `attacks/` and point directly at Akram's `ECDSAScheme` and Adem's `Blockchain`.
- [ ] Open PR from `yasser` → `main` and complete **Adem ↔ Yasser cross-review** per [`README.md`](../README.md).
- [ ] Run every test suite cleanly from the repo root:
  - `python tests/test_rfc6979.py`
  - `python tests/test_rfc8032.py`
  - `python tests/test_blockchain.py`
  - `python tests/test_attacks.py`
- [ ] Capture real terminal outputs / screenshots of Attacks 1–3 and drop them into `report/yasser_security_report.md`.
- [ ] Assemble all 4 members' report sections into the final **20–30 page** deliverable (PDF/report) and check formatting, numbering, citations, and figures.
- [ ] Run a timed rehearsal of the **15–20 minute oral demo** using `python main.py`.

# Security Attacks, Countermeasures & Comparative Analysis — ECDSA vs. EdDSA

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Author:** Mokdad Abdellah Yasser  
**Professor:** Dr. Djamila Dahmani  
**Phase:** D — Security Analysis & Integration Lead  
**Repository Branch:** `yasser`

---

## 1. Threat Model & Attack Surface

A dual-scheme blockchain relies on security across **two distinct layers**. Breaking either layer compromises user funds even when the other layer is sound:

| Layer | Security Guarantee | Primary Attacks Analyzed | Responsible Mechanism |
| :--- | :--- | :--- | :--- |
| **Cryptographic Layer** (`crypto/`) | Unforgeability, unique canonical signatures, resistance to implementation leakage | **Attack 1:** ECDSA nonce reuse & biased/predictable nonces<br>**Attack 2:** ECDSA $(r, s)$ signature malleability<br>**Side-Channels:** Timing & branch leakage | RFC 6979 / RFC 8032 deterministic nonces; canonical `low-s` / `S < L` enforcement; unified complete formulas & fixed-length clamping |
| **Protocol / Ledger Layer** (`blockchain/`) | Transaction uniqueness, ordering, and history awareness | **Attack 3:** Transaction replay attack | Per-sender strictly incrementing `account_nonce` bound inside the signed message (`tx.to_bytes()`) |

### Disambiguating the Three "Nonces"
Throughout this report, three unrelated values share the word *nonce*:
1. **Ephemeral signing nonce** ($k$ in ECDSA, $r$ in EdDSA): **secret**, per-signature mathematical mask inside `sign()`. Exposing or reusing it leaks the private key.
2. **Account nonce** (`tx.account_nonce`): **public** per-sender sequence counter (`0, 1, 2, ...`) included in `tx.to_bytes()` to block replay attacks.
3. **Proof-of-Work nonce** (`block.pow_nonce`): **public** throwaway counter incremented by miners until the block header's SHA-256 hash satisfies the difficulty target.

> [!NOTE]
> All demonstrations now run directly against the team's merged modules on branch `yasser`: Akram's [`crypto/ecdsa.py`](../crypto/ecdsa.py) and [`crypto/secp256k1_curve.py`](../crypto/secp256k1_curve.py) (with the `scalar_mult` negative-scalar negation bug patched on `yasser` in commit `93c3dff` for clean testing), Adlane's [`crypto/eddsa.py`](../crypto/eddsa.py), and Adem's [`blockchain/`](../blockchain/) classes. The slim [`attacks/helpers.py`](../attacks/helpers.py) wrapper adds only the optional `k=` / `enforce_low_s=` toggles and `DualSchemeBlockchain` nonce/routing layer without duplicating any cryptography.

---

## 2. Attack 1 — ECDSA Nonce Reuse & Biased / Predictable Nonces

**Implementation:** [`attacks/ecdsa_nonce_reuse.py`](../attacks/ecdsa_nonce_reuse.py)

### 2.1 Nonce Reuse: Complete Private-Key Recovery

On `secp256k1` (prime subgroup order $n$, generator $G$), given private key $d \in [1, n-1]$, message hash $z = \text{bits2int}(\text{SHA-256}(M), 256)$, and ephemeral signing nonce $k \in [1, n-1]$, ECDSA computes:

$$R = k \cdot G = (x_R, y_R), \qquad r = x_R \bmod n, \qquad s = k^{-1}(z + r \cdot d) \bmod n$$

Suppose a faulty wallet signs two **distinct** messages $M_1 \neq M_2$ ($z_1 \neq z_2$) with the **same nonce** $k$. Because $R = k \cdot G$ is unchanged, both published signatures share the **exact same $r$**—allowing any passive observer on a public blockchain to detect the reuse immediately.

Multiplying both signing equations by $k$ yields a linear system in two unknowns $(k, d)$ modulo $n$:

$$k \cdot s_1 \equiv z_1 + r \cdot d \pmod n \tag{1}$$
$$k \cdot s_2 \equiv z_2 + r \cdot d \pmod n \tag{2}$$

Subtracting $(2)$ from $(1)$ eliminates $r \cdot d$:

$$k(s_1 - s_2) \equiv z_1 - z_2 \pmod n \quad \Longrightarrow \quad \boxed{k = (z_1 - z_2) \cdot (s_1 - s_2)^{-1} \bmod n}$$

Substituting $k$ back into $(1)$ immediately recovers the victim's private key $d$:

$$r \cdot d \equiv s_1 \cdot k - z_1 \pmod n \quad \Longrightarrow \quad \boxed{d = (s_1 \cdot k - z_1) \cdot r^{-1} \bmod n}$$

Once $d$ is known, the attacker can sign **arbitrary forged transactions** paying themselves—indistinguishable from genuine transactions signed by the victim.

#### Worked Toy Example ($n = 23$)
Let $d = 7$, reused $k = 5$ ($5^{-1} \equiv 14 \pmod{23}$), and $r = 9$:
- Message 1 ($z_1 = 4$): $s_1 = 14(4 + 9 \cdot 7) \bmod 23 = 14 \cdot 67 \bmod 23 = 18$.
- Message 2 ($z_2 = 10$): $s_2 = 14(10 + 9 \cdot 7) \bmod 23 = 14 \cdot 73 \bmod 23 = 10$.
- Attacker observes $(z_1=4, r=9, s_1=18)$ and $(z_2=10, r=9, s_2=10)$:
  1. $k = (4 - 10)(18 - 10)^{-1} \bmod 23 = 17 \cdot 8^{-1} \bmod 23 = 17 \cdot 3 \bmod 23 = \mathbf{5}$.
  2. $d = (18 \cdot 5 - 4) \cdot 9^{-1} \bmod 23 = 86 \cdot 18 \bmod 23 = 17 \cdot 18 \bmod 23 = \mathbf{7}$.

#### Real-World Impact
- **Sony PlayStation 3 (2010):** Sony's firmware-signing ECDSA code reused a constant $k$, allowing researchers to recover the master private key and sign arbitrary homebrew firmware.
- **Android Bitcoin Wallets (2013):** A flaw in Android's `SecureRandom` PRNG caused wallets to emit duplicate $r$ values on the Bitcoin blockchain, enabling automated theft of funds within minutes.

### 2.2 Biased & Predictable Nonces (Single-Signature & Lattice Context)

Full key recovery does not even require exact nonce reuse:
- **Partially leaked / biased nonce (single signature):** If an attacker knows all but $b$ bits of $k$ (so $k = k_{\text{prefix}} + \delta$ with $0 \le \delta < 2^b$), they compute $P_0 = k_{\text{prefix}} \cdot G$ once and step $P_{\delta} = P_{\delta - 1} + G$ in $O(1)$ per candidate until $x(P_\delta) \bmod n = r$, immediately yielding $d = (sk - z)r^{-1} \bmod n$.
- **Weak PRNG (e.g., predictable LCG):** If $k$ is derived from a linear congruential generator `state = (1103515245 * state + 12345) & 0x7FFFFFFF` seeded with a guessable timestamp, iterating the PRNG from the guessed seed recovers $k$ and $d$ from a single signature.
- **Small bias across many signatures (Hidden Number Problem):** Even if only **1 to 4 bits** of $k$ are biased or leaked per signature (e.g., via cache/timing side-channels), collecting ~60–100 signatures reduces ECDSA key recovery to the **Hidden Number Problem (HNP)**, solved efficiently by lattice reduction (**LLL / BKZ**), as demonstrated in real-world attacks on OpenSSL, Minerva, and TPM chips.

### 2.3 Live Exploit Output & Countermeasure

Verified output from running `python attacks/ecdsa_nonce_reuse.py`:

```text
========================================================================
ATTACK 1A — ECDSA NONCE REUSE KEY RECOVERY (crypto.ecdsa)
========================================================================
Victim pubkey (33B) : 0299341491f85f793e50f6e35a80df01...
Victim privkey (d)  : 4f9f9e93be821500f4f8c90131d04848...
Tx1 r value         : b3776bd9790e8e4b8af9a3135ea7ba81...
Tx2 r value         : b3776bd9790e8e4b8af9a3135ea7ba81...
Same r detected?    : True
Recovered nonce k   : 0xeb289c0288da251d2117085a5f382104... (exact match: True)
Recovered privkey d : 4f9f9e93be821500f4f8c90131d04848... (exact match: True)
Forged tx valid?    : True  (Alice -> Eve (Attacker), 9999.0)
------------------------------------------------------------------------
FIX (ECDSA RFC 6979): distinct r values for tx1 vs tx2 -> True
FIX (EdDSA RFC 8032): distinct R values for tx1 vs tx2 -> True

========================================================================
ATTACK 1B — BIASED & WEAK-PRNG NONCE RECOVERY (SINGLE SIGNATURE)
========================================================================
[Biased Nonce]  12 unknown bits (4096 max tries) -> key recovered: True in 60.0 ms
[Weak LCG PRNG] found at step #37 -> key recovered: True in 64.9 ms
Note: Even a few leaked bits across ~60-100 signatures suffice via
      Hidden Number Problem (HNP) + LLL lattice reduction.
```

**Countermeasure:** **RFC 6979** eliminates runtime randomness in ECDSA by deriving $k$ deterministically from `(private_key, SHA-256(message))` using HMAC-SHA256. Any two distinct messages produce cryptographically independent nonces, neutralizing reuse, weak PRNGs, and most bias flaws.

---

## 3. Attack 2 — ECDSA $(r, s)$ Signature Malleability & `low-s` Fix

**Implementation:** [`attacks/ecdsa_malleability.py`](../attacks/ecdsa_malleability.py)

### 3.1 Algebraic & Geometric Cause

On a short Weierstrass curve $y^2 \equiv x^3 + 7 \pmod p$, every point $R = (x_R, y_R)$ has an additive inverse $-R = (x_R, -y_R \bmod p)$ sharing the **exact same x-coordinate**. Because ECDSA verification only checks the x-coordinate, **every valid signature $(r, s)$ has a second valid twin $(r, s')$** where:

$$s' = (n - s) \equiv -s \pmod n$$

An attacker with **no knowledge of the private key** can compute $(r, n - s)$ in one subtraction. Inside `verify()`:

1. $w' = (s')^{-1} \equiv (-s)^{-1} \equiv -w \pmod n$.
2. $u_1' = z w' \equiv -u_1 \pmod n$ and $u_2' = r w' \equiv -u_2 \pmod n$.
3. $P' = u_1' G + u_2' Q = -(u_1 G + u_2 Q) = -R = (x_R, -y_R \bmod p)$.
4. $x(P') \bmod n = x_R \bmod n = r \implies$ **`verify()` returns `True`.**

### 3.2 Impact on Our Blockchain (`txid` & Merkle Root Mutation)

In [`blockchain/transaction.py`](../blockchain/transaction.py) and [`blockchain/merkle.py`](../blockchain/merkle.py), each transaction's hash (`txid`) and Merkle leaf is computed as:

$$\text{txid} = \text{SHA-256}(\texttt{tx.to\_full\_bytes()})$$

Because `to_full_bytes()` **includes `signature`**, replacing $(r, s)$ with $(r, n - s)$ changes both the transaction ID and the block's **Merkle root** while leaving the sender, recipient, amount, and signature validity intact. In real systems (notably Bitcoin prior to **BIP 62 / BIP 146 / SegWit**, abused during the 2014 Mt. Gox crisis), attackers relayed mutated transactions to break unconfirmed transaction chains and confuse withdrawal tracking.

### 3.3 Countermeasure: `low-s` Canonical Enforcement (BIP 62 / BIP 146)

Because $n$ is odd, in every pair $\{s, n - s\}$, **exactly one** value satisfies $1 \le s \le \lfloor n / 2 \rfloor$ (*low-$s$*) and the other satisfies $s > \lfloor n / 2 \rfloor$ (*high-$s$*).
- **Signing rule:** Normalize $s \leftarrow \min(s, n - s)$.
- **Verification rule (`enforce_low_s=True`):** Reject any signature with $s > n // 2$.

### 3.4 Live Exploit Output & EdDSA Contrast

Verified output from running `python attacks/ecdsa_malleability.py`:

```text
========================================================================
ATTACK 2 — ECDSA (r, s) MALLEABILITY + low-s FIX (crypto.ecdsa)
========================================================================
Original s is low-s?          : True
Mutated (N - s) is low-s?     : False
Verify WITHOUT low-s (orig)   : True
Verify WITHOUT low-s (mutated): True  <-- MALLEABILITY EXPLOIT
Original txid                 : 47c3c99bfe478e54f9efa8a388ab86b1...
Mutated  txid                 : f3578294a6dda54d34a5aecc35fbc312...
txid changed?                 : True
Merkle root changed?          : True
------------------------------------------------------------------------
FIX — Verify WITH low-s=True (orig)   : True
FIX — Verify WITH low-s=True (mutated): False  <-- REJECTED
------------------------------------------------------------------------
EdDSA contrast — (R, L - S) accepted? : False
EdDSA contrast — (R, S + L) accepted? : False  (rejected by S < L)
```

---

## 4. Attack 3 — Transaction Replay Attack & `account_nonce` Fix

**Implementation:** [`attacks/replay_attack.py`](../attacks/replay_attack.py)

### 4.1 Threat Model: Why Perfect Cryptography Cannot Stop Replays

Unlike Attacks 1 and 2, a **replay attack** exploits the **ledger layer**, not the signature math. Therefore it succeeds identically against **both ECDSA and EdDSA**:

1. Alice legitimately signs one transaction `tx_legit` (`Alice -> Bob`, amount `30.0`, `account_nonce=0`).
2. `tx_legit` is mined in Block 1 and transfers `30.0` from Alice to Bob.
3. Because a digital signature only proves *"Alice signed these exact bytes"*—with **no memory of history**—an attacker copies `tx_legit` verbatim and rebroadcasts it in Blocks 2 and 3.
4. Without state tracking, every block passes cryptographic verification, draining Alice's balance `3×` (`100.0 -> 10.0`) from a single signature.

### 4.2 Countermeasure: Incrementing Per-Sender `account_nonce`

The blockchain maintains a map `expected_nonces[sender_pubkey_hex]` (initialized to `0`):
- Because `account_nonce` is serialized inside `tx.to_bytes()`, Alice's signature cryptographically binds the transaction to that exact sequence number.
- When `tx_legit` (`account_nonce=0`) is accepted, `expected_nonces[Alice]` advances to `1`.
- Replaying `tx_legit` (`account_nonce=0 != 1`) fails the nonce check.
- Editing `account_nonce` to `1` without Alice's private key alters `tx.to_bytes()`, causing signature verification to return `False`.
- Only a brand-new transaction signed by Alice with `account_nonce=1` is accepted.

*(Cross-chain note: In production ecosystems like Ethereum, **EIP-155** also includes `chain_id` inside the signed payload so a transaction signed on one network cannot be replayed on a fork or testnet.)*

### 4.3 Live Exploit Output (Verified for Both EdDSA & ECDSA)

Verified output from running `python attacks/replay_attack.py`:

```text
========================================================================
ATTACK 3 — TRANSACTION REPLAY ATTACK (EdDSA)
========================================================================
Initial balances      : Alice=100.0, Bob=0.0
One signed tx created : Alice -> Bob, 30.0, account_nonce=0
------------------------------------------------------------------------
[VULNERABLE — enforce_nonces=False] Replayed 2 extra times (3 blocks):
  Chain valid?        : True
  Final balances      : Alice=10.0, Bob=90.0  <-- DRAINED 3x!
------------------------------------------------------------------------
[PROTECTED  — enforce_nonces=True]
  Tx (nonce=0) mined  : Accepted (expected_nonce[Alice] -> 1)
  Replay (nonce=0)    : Blocked=True (Replay / invalid account_nonce for f943de771880...: expected 1, got 0)
  Tampered (nonce=1)  : Blocked=True (Invalid EdDSA transaction signature)
  Fresh tx (nonce=1)  : Accepted (signed by Alice with new nonce)
  Chain valid?        : True
  Final balances      : Alice=40.0, Bob=60.0

========================================================================
ATTACK 3 — TRANSACTION REPLAY ATTACK (ECDSA)
========================================================================
Initial balances      : Alice=100.0, Bob=0.0
One signed tx created : Alice -> Bob, 30.0, account_nonce=0
------------------------------------------------------------------------
[VULNERABLE — enforce_nonces=False] Replayed 2 extra times (3 blocks):
  Chain valid?        : True
  Final balances      : Alice=10.0, Bob=90.0  <-- DRAINED 3x!
------------------------------------------------------------------------
[PROTECTED  — enforce_nonces=True]
  Tx (nonce=0) mined  : Accepted (expected_nonce[Alice] -> 1)
  Replay (nonce=0)    : Blocked=True (Replay / invalid account_nonce for 031302539ce1...: expected 1, got 0)
  Tampered (nonce=1)  : Blocked=True (Invalid ECDSA transaction signature)
  Fresh tx (nonce=1)  : Accepted (signed by Alice with new nonce)
  Chain valid?        : True
  Final balances      : Alice=40.0, Bob=60.0
```

---

## 5. Why EdDSA (`Ed25519`) Resists These Flaws & Side-Channel Attacks

### 5.1 Deterministic Nonce Derivation (No RNG to Break)
In RFC 8032 Ed25519, the signing nonce $r$ is **mandatory deterministic**:

$$r = \text{int}_{\text{LE}}\bigl(\text{SHA-512}(\text{prefix} \parallel M)\bigr) \bmod L$$

where `prefix` is the secret upper 32 bytes of $\text{SHA-512}(\text{seed})$. Because no runtime PRNG is ever called, EdDSA eliminates weak-RNG failures and nonce reuse by design.

> **Important algebraic nuance:** EdDSA's *algebra* is not immune to nonce reuse if someone deliberately broke RFC 8032 and reused $r$ across two messages ($k_1 \neq k_2$). Subtracting $S_1 = r + k_1 a$ and $S_2 = r + k_2 a$ would still expose $a$:
> $$a = (S_1 - S_2) \cdot (k_1 - k_2)^{-1} \bmod L$$
> Its resistance comes from making deterministic SHA-512 derivation a **built-in requirement of the standard**, unlike original ECDSA where RFC 6979 was bolted on years later.

### 5.2 Built-In Malleability Rejection
1. **No negation twin ($L - S$):** EdDSA encodes the **full point** $\underline{R}$ (both $y$ and the sign bit of $x$) and verifies full point equality $S \cdot B = R + k \cdot A$. Negating $S$ yields $(-S) \cdot B = -(R + k \cdot A) \neq R + k \cdot A$.
2. **No wrap-around twin ($S + L$):** Because $L \cdot B = \mathcal{O}$, adding $L$ to $S$ would verify algebraically if unchecked. [`crypto/eddsa.py`](../crypto/eddsa.py) explicitly rejects `if s >= L: return False`, and `decode_point()` enforces canonical $y < p$ and rejects negative zero (`x == 0, sign_bit == 1`).

### 5.3 Cofactor ($h = 8$) Clamping & Side-Channel Resistance
- **Small-subgroup protection:** Because $\#E(\mathbb{F}_p) = 8L$, clamping applies `h[0] &= 248`, making secret scalar $a$ a multiple of $8$ so $a \cdot T = \mathcal{O}$ for every torsion point $T \in \mathcal{E}[8]$.
- **Unified & complete addition:** Twisted Edwards parameters ($a = -1$ square, $d$ non-square mod $p$) guarantee denominators $1 \pm d x_1 x_2 y_1 y_2$ are never zero. One single formula handles $P + Q$, $P + P$, $P + \mathcal{O}$, and $P + (-P)$ without secret-dependent `if/else` special-case branches that leak timing information in naive Weierstrass code.
- **Fixed 255-bit scalar length:** Clamping applies `h[31] |= 64` and `h[31] &= 127`, guaranteeing $2^{254} \le a < 2^{255}$ so scalar bit-length never leaks leading zeros.

> [!WARNING]
> **Honest implementation caveat (pure Python vs. C):** Ed25519's mathematical structure makes constant-time implementation dramatically simpler and less error-prone in production C libraries (e.g., `libsodium`). However, **pure Python** is *not* hardware constant-time: Python big integers run in variable time, and performance optimizations such as `if nibble:` in precomputed window lookups introduce minor branches. For production deployments, always use audited constant-time libraries (`libsodium` / `PyNaCl`, `OpenSSL` / `cryptography`, `libsecp256k1`).

---

## 6. Critical Comparison: ECDSA (`secp256k1`) vs. EdDSA (`Ed25519`)

| Criterion | ECDSA (`secp256k1`) | EdDSA (`Ed25519` / RFC 8032) |
| :--- | :--- | :--- |
| **Curve family** | Short Weierstrass | Twisted Edwards |
| **Curve equation** | $y^2 \equiv x^3 + 7 \pmod p$ | $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ |
| **Field prime $p$** | $2^{256} - 2^{32} - 977$ | $2^{255} - 19$ |
| **Subgroup order** | 256-bit prime $n$ | 253-bit prime $L$ |
| **Cofactor $h$** | $h = 1$ (no small-order torsion subgroup) | $h = 8$ (handled via clamping `&= 248`) |
| **Identity element** | Abstract point at infinity $\mathcal{O}$ | Concrete affine point $(0, 1)$ |
| **Addition formulas** | Branching special cases (`O`, `-P`, `P=Q`) | **Unified & complete** (zero special cases) |
| **Private key size** | 32 bytes | 32-byte seed |
| **Public key size (compressed)** | **33 bytes** (`0x02/0x03 \|\| x`) | **32 bytes** (`y \| sign(x)`) |
| **Signature size (raw)** | 64 bytes (`r \|\| s`; 70–72B in DER) | 64 bytes (`R \|\| S`) |
| **Nonce strategy** | Random CSPRNG originally; **RFC 6979** recommended | **Mandatory deterministic SHA-512** built in |
| **Malleability** | Inherently malleable $(r, n-s)$; requires `low-s` fix | Prevented by `S < L` and canonical point checks |
| **Hash function** | SHA-256 (standard here) | SHA-512 |
| **Side-channel posture** | Harder to make constant-time from scratch | Easier (unified formulas + fixed 255-bit clamping) |
| **Blockchain replay** | Vulnerable without `account_nonce` | Vulnerable without `account_nonce` |
| **Quick Python timing** *(preview)* | Keygen `10.50 ms` / Sign `11.13 ms` / Verify `22.24 ms` *(affine)* | Keygen `0.44 ms` / Sign `0.84 ms` / Verify `2.68 ms` *(proj. + table + Shamir)* |
| **Major blockchain adoption** | Bitcoin, Ethereum, Litecoin | Solana, Cardano, Stellar, Polkadot |

> *Timing note:* The preview figures above come from `python main.py --demo-all` (20 iterations, pure Python). Part of Ed25519's speedup reflects Adlane's extended projective coordinates, 4-bit base table, and Shamir's trick compared to affine `secp256k1` arithmetic.

---

## 7. Automated Verification & Conclusion

Running `python tests/test_attacks.py` executes 6 automated test suites verifying every exploit and countermeasure:

```text
[PASS] Attack 1A: ECDSA nonce reuse key recovery, forgery & deterministic fixes
[PASS] Attack 1B: Biased & weak-PRNG single-signature ECDSA key recovery
[PASS] Attack 2A: ECDSA (r, N-s) malleability, txid/Merkle change & low-s rejection
[PASS] Attack 2B: EdDSA rejects mutated (R, L-S) and non-canonical (R, S+L)
[PASS] Attack 3: Replay exploit drains 3x unprotected; account_nonce blocks it (EdDSA & ECDSA)
[PASS] DualSchemeBlockchain: mixed ECDSA+EdDSA block valid; tampering detected

All Phase D security attack tests passed!
```

### Overall Conclusion
Both `secp256k1` ECDSA and `Ed25519` EdDSA offer ~128-bit classical security against ECDLP (Pollard's $\rho$ / BSGS complexity $\approx 2^{126}\text{–}2^{128}$), yet their **practical engineering safety** differs sharply. Historically, almost every catastrophic ECDSA failure came from *implementation mistakes*—broken random nonces, missing `low-s` normalization, or branchy curve arithmetic—rather than breaking the discrete logarithm problem itself. EdDSA embeds deterministic nonces, canonical encoding, strict `S < L` verification, and unified complete curve formulas directly into the standard, shrinking the footgun surface dramatically. Meanwhile, **Attack 3** proves that cryptography alone is never enough: protocol-layer invariants such as incrementing `account_nonce` (and `chain_id` for cross-chain safety) remain mandatory regardless of which signature scheme is chosen.

---

## 8. Oral Defense Q&A Cheat Sheet

- **Q: How do you detect ECDSA nonce reuse on a public blockchain?**  
  **A:** Look for two different transactions from the same sender with the exact same $r$ value in their signatures. Since $r = x(k \cdot G) \bmod n$, identical $r$ immediately exposes reuse of $k$.
- **Q: Would EdDSA break if someone hacked it to reuse $r$?**  
  **A:** Yes—$S_1 - S_2 \equiv (k_1 - k_2) a \pmod L$ would recover $a$. EdDSA wins because RFC 8032 forces deterministic `SHA-512(prefix || M)` derivation so developers cannot accidentally plug in a weak RNG.
- **Q: Why does changing $(r, s)$ to $(r, n - s)$ hurt a blockchain even if the attacker can't change the amount?**  
  **A:** It changes `SHA-256(tx.to_full_bytes())`, altering both the `txid` and the Merkle root—breaking unconfirmed transaction tracking (as seen in pre-SegWit Bitcoin / Mt. Gox).
- **Q: Why doesn't EdDSA protect against Attack 3?**  
  **A:** A digital signature proves authenticity of message bytes with no memory of past blocks. Preventing replays requires ledger-level state (`expected_nonces[sender]`) bound inside the signed message.
- **Q: Is your pure-Python Ed25519 implementation truly constant-time?**  
  **A:** No—its unified formula and fixed-length clamping are *designed* for constant-time implementations, and production C libraries like `libsodium` achieve it, but Python big integers and window lookup branches still leak timing.

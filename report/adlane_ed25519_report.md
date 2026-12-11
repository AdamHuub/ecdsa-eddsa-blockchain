# Twisted Edwards Curves & EdDSA (Ed25519) — Theoretical Study & Verification

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Author:** Hadjmoussa Adlane  
**Professor:** Dr. Djamila Dahmani  

---

## 1. Twisted Edwards Curve Theory (`Ed25519`)

### 1.1 The Finite Field $\mathbb{F}_p$

Ed25519 operates over the prime finite field $\mathbb{F}_p$, where:

$$p = 2^{255} - 19$$

Why this prime was chosen by Bernstein et al.:
1. **Proximity to a power of 2:** $2^{255} \equiv 19 \pmod p$, which makes modular reduction very fast in 64-bit hardware implementations (reducing a 512-bit product only requires multiplying the high limb by $19$).
2. **Congruence $p \equiv 5 \pmod 8$:** Because $(p - 1)$ is divisible by $4$ (and not by $8$), $-1$ is a quadratic residue in $\mathbb{F}_p$, and a square root of $-1$ can be computed directly as:

$$\sqrt{-1} \equiv 2^{(p - 1) / 4} \pmod p$$

Similarly, computing a square root $x = \sqrt{u} \pmod p$ for any quadratic residue $u$ reduces to a single candidate exponentiation $x_0 = u^{(p + 3)/8} \bmod p$:
- Either $x_0^2 \equiv u \pmod p$, or
- $x_0^2 \equiv -u \pmod p$, in which case $x = x_0 \cdot \sqrt{-1} \bmod p$ satisfies $x^2 \equiv u \pmod p$.

---

### 1.2 Curve Equation & Parameters (RFC 8032)

A **Twisted Edwards curve** over $\mathbb{F}_p$ ($p \neq 2$) with parameters $a, d \in \mathbb{F}_p^*$ is defined by:

$$a x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$$

For **Ed25519**, RFC 8032 fixes:
- $a = -1 \equiv p - 1 \pmod p$
- $d = -\dfrac{121665}{121666} \bmod p = (-121665 \cdot 121666^{-1}) \bmod p$
- **Curve equation:**

$$-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$$

- **Identity (neutral) element:** $\mathcal{O} = (0, 1)$, since $-0^2 + 1^2 = 1 = 1 + 0$.
- **Point inverse:** For any point $P = (x, y)$, its additive inverse is $-P = (-x \bmod p, y)$, since $(-x)^2 = x^2$.
- **Base point $B = (B_x, B_y)$:** $B_y = 4 \cdot 5^{-1} \bmod p$, and $B_x$ is the positive (even) root satisfying the curve equation.

---

### 1.3 Why $d$ Non-Square Guarantees Unified & Complete Addition

Given two points $P_1 = (x_1, y_1)$ and $P_2 = (x_2, y_2)$ on $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$, the **Twisted Edwards addition law** is:

$$x_3 \equiv \frac{x_1 y_2 + y_1 x_2}{1 + d x_1 x_2 y_1 y_2} \pmod p, \qquad y_3 \equiv \frac{y_1 y_2 + x_1 x_2}{1 - d x_1 x_2 y_1 y_2} \pmod p$$

Notice the sign in $y_3$: in general Twisted Edwards form the numerator is $y_1 y_2 - a x_1 x_2$; because $a = -1$, it becomes $y_1 y_2 + x_1 x_2$.

**Completeness theorem (Bernstein & Lange):**  
If $a$ is a **square** in $\mathbb{F}_p$ and $d$ is a **non-square** in $\mathbb{F}_p$:
- Because $p \equiv 5 \pmod 8$, $-1$ **is a square** in $\mathbb{F}_p$ (so $a = -1$ is a square).
- By Legendre symbol check, $d^{(p-1)/2} \equiv -1 \pmod p$, so $d$ **is non-square** in $\mathbb{F}_p$.
- Consequently, the denominators $1 + d x_1 x_2 y_1 y_2$ and $1 - d x_1 x_2 y_1 y_2$ are **never zero** for any pair of affine points $(P_1, P_2)$ on the curve.

| Property | Weierstrass (`secp256k1`) | Twisted Edwards (`Ed25519`) |
| :--- | :--- | :--- |
| Equation | $y^2 \equiv x^3 + 7 \pmod p$ | $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ |
| Identity element | Abstract point at infinity $\mathcal{O}$ | Concrete affine point $(0, 1)$ |
| Doubling ($P_1 = P_2$) | Separate tangent formula required | Same formula works (**unified**) |
| Edge cases ($P_1 + \mathcal{O}$, $P_1 + (-P_1)$) | Requires explicit `if/else` branches | Zero exceptions (**complete**) |
| Side-channel risk | Branches leak execution path | Uniform control flow |

---

## 2. Group Order, Cofactor ($h = 8$), Small-Order Subgroups & Clamping

### 2.1 Group Structure

The total number of rational points on the Ed25519 curve over $\mathbb{F}_p$ is:

$$N = 8 \cdot L$$

where:
- **Subgroup order $L$:** $L = 2^{252} + 27742317777372353535851937790883648493$ (a 253-bit prime).
- **Cofactor $h = 8$:** The full group decomposes as $E(\mathbb{F}_p) \cong \mathbb{Z}_8 \times \mathbb{Z}_L$.
- The base point $B$ generates the prime-order subgroup of size $L$, so $L \cdot B = (0, 1) = \mathcal{O}$.

Because $h = 8$, there exist **8 torsion points** (the small-order subgroup $\mathcal{E}[8]$ whose orders divide $8$), including:
- Order $1$: $(0, 1)$
- Order $2$: $(0, -1)$
- Order $4$: $(\pm \sqrt{-1}, 0)$
- Order $8$: $4$ additional points

### 2.2 Small-Subgroup Attacks & Why Clamping Neutralizes Them

If an attacker sends a public key or nonce commitment lying inside the small-order subgroup $\mathcal{E}[8]$ (or adds a small-order point $T \in \mathcal{E}[8]$ to a valid point), any scalar operation $s \cdot P$ leaks $s \bmod 8$ unless $s$ is divisible by $8$ (or the subgroup is cleared).

In **RFC 8032 Section 5.1.5**, a 32-byte random seed is hashed with SHA-512 to produce a 64-byte digest $h = (h_0, \dots, h_{63})$. The first 32 bytes (little-endian scalar $a$) are clamped with **three bitmasks**:

| Bitmask | Effect on Scalar $a$ | Security Purpose |
| :--- | :--- | :--- |
| `h[0] &= 248` (`0xF8`) | Clears the lowest 3 bits ($a \equiv 0 \pmod 8$) | Guarantees $a \cdot T = \mathcal{O}$ for every small-order point $T \in \mathcal{E}[8]$, neutralizing small-subgroup key-leakage attacks. |
| `h[31] &= 127` (`0x7F`) | Clears bit $255$ ($a < 2^{255}$) | Keeps $a$ strictly within 255 bits. |
| `h[31] |= 64` (`0x40`) | Sets bit $254$ ($2^{254} \le a < 2^{255}$) | Fixes the bit-length of $a$ to exactly $255$ bits, preventing variable-length scalar-multiplication timing leaks. |

Additionally, during verification, RFC 8032 strictly enforces **$0 \le S < L$** (`if s >= L: return False`). Without this check, an attacker could add multiples of $L$ to $S$ ($S' = S + m \cdot L$ while $S' < 2^{256}$) and produce a second valid signature for the same message (**signature malleability**).

---

## 3. EdDSA (RFC 8032) Correctness Proof, Deterministic Nonces & Point Compression

### 3.1 Signing & Verification Summary

Given a 32-byte seed `sk`, message $M$, and public key $A = a \cdot B$ (encoded as $\underline{A}$):
1. Expand `sk`: $\text{SHA-512}(\text{sk}) \to (a, \text{prefix})$ where $a$ is clamped and $\text{prefix}$ is the upper 32 bytes.
2. Deterministic nonce: $r = \text{int}_{\text{LE}}(\text{SHA-512}(\text{prefix} \parallel M)) \bmod L$.
3. Commitment point: $R = r \cdot B$, encoded as $\underline{R}$ (32 bytes).
4. Challenge scalar: $k = \text{int}_{\text{LE}}(\text{SHA-512}(\underline{R} \parallel \underline{A} \parallel M)) \bmod L$.
5. Response scalar: $S = (r + k \cdot a) \bmod L$.
6. Signature: $\sigma = \underline{R} \parallel \text{bytes}_{\text{LE}}(S)$ (64 bytes).

**Verification:** Decode $\underline{A} \to A$, decode $\underline{R} \to R$, verify $0 \le S < L$, recompute $k$, and check:

$$S \cdot B \stackrel{?}{=} R + k \cdot A$$

---

### 3.2 Mathematical Proof of Correctness

We want to prove that any signature $(R, S)$ produced by an honest signer satisfies $S \cdot B = R + k \cdot A$.

By definition of $S$:

$$S \equiv r + k \cdot a \pmod L$$

Thus, there exists an integer $q \in \mathbb{Z}$ such that:

$$S = (r + k \cdot a) - q \cdot L$$

Multiplying both sides by the base point $B$ in the curve group:

$$S \cdot B = ((r + k \cdot a) - q \cdot L) \cdot B = (r + k \cdot a) \cdot B - q \cdot (L \cdot B)$$

Because $B$ has exact order $L$, we know $L \cdot B = \mathcal{O}$ (the identity element $(0, 1)$), so $q \cdot (L \cdot B) = \mathcal{O}$. Using associativity and distributivity of scalar multiplication:

$$S \cdot B = r \cdot B + (k \cdot a) \cdot B = r \cdot B + k \cdot (a \cdot B)$$

Substituting $R = r \cdot B$ and $A = a \cdot B$:

$$S \cdot B = R + k \cdot A \qquad \blacksquare$$

---

### 3.3 Deterministic Nonces vs. ECDSA Nonce Failures

In standard randomized **ECDSA**, the nonce $k_{\text{ecdsa}}$ must be freshly generated per signature using a CSPRNG. If $k_{\text{ecdsa}}$ is **reused** across two messages $M_1 \neq M_2$ (same $r$), or even **partially biased/leaked**, an attacker immediately recovers the private key:

$$k_{\text{ecdsa}} = \frac{z_1 - z_2}{s_1 - s_2} \bmod n, \qquad d = \frac{s_1 k_{\text{ecdsa}} - z_1}{r} \bmod n$$

In **EdDSA**, $r = \text{SHA-512}(\text{prefix} \parallel M) \bmod L$ is derived **deterministically** from a secret key-derived prefix and the message $M$ itself:
- Signing the same $(sk, M)$ always produces the same $(r, R, S)$, eliminating reliance on runtime RNG quality.
- Two different messages $M_1 \neq M_2$ produce computationally independent 512-bit hashes, preventing nonce reuse and bit-bias attacks.

---

### 3.4 32-Byte Point Compression & Decompression

An affine point $(x, y) \in \mathbb{F}_p \times \mathbb{F}_p$ has two 255-bit coordinates, which would take 64 bytes uncompressed. Because $y < p = 2^{255} - 19$ always fits in **255 bits**, bit $255$ (the most significant bit of byte 31 in little-endian order) is unused and stores the **parity of $x$** (`x & 1`):

$$\text{encode}(x, y) = \text{bytes}_{\text{LE}}\bigl(y \mid ((x \bmod 2) \ll 255)\bigr) \quad (32 \text{ bytes})$$

**Decompression (`decode_point`):**
1. Reject if length $\neq 32$.
2. Split `sign_bit = (raw >> 255) & 1` and `y = raw & ((1 << 255) - 1)`. Reject if $y \ge p$ (non-canonical).
3. Rearrange $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ for $x^2$:

$$x^2 \equiv \frac{y^2 - 1}{d y^2 + 1} \pmod p$$

4. Compute candidate $x = (x^2)^{(p+3)/8} \bmod p$. If $x^2 \not\equiv x_2 \pmod p$, multiply by $\sqrt{-1}$ and re-check; if still not equal, reject (point not on curve).
5. Reject if $x = 0$ and `sign_bit == 1` (non-canonical negative zero).
6. If $(x \bmod 2) \neq \text{sign\_bit}$, flip $x \leftarrow p - x$.

---

## 4. ECDLP Hardness Analysis

### 4.1 Problem Definition

The **Elliptic Curve Discrete Logarithm Problem (ECDLP)** on Ed25519 is:
> Given the base point $B$ of prime order $L$ and a public key $A \in \langle B \rangle$, find the unique scalar $a \in \{0, 1, \dots, L - 1\}$ such that $A = a \cdot B$.

### 4.2 Attack Algorithms & Complexity Comparison

Unlike RSA ($\mathbb{Z}_n^*$) or finite-field Diffie-Hellman ($\mathbb{F}_p^*$), there is **no known sub-exponential index-calculus attack** on a properly chosen elliptic curve group like Ed25519. The best classical attacks are generic group algorithms:

| Algorithm | Time Complexity | Memory Complexity | Operations on Ed25519 ($L \approx 2^{252.5}$) | Practical Feasibility |
| :--- | :--- | :--- | :--- | :--- |
| **Brute Force** (linear scan) | $O(L)$ | $O(1)$ | $\approx 2^{252}$ point additions | Completely infeasible |
| **Baby-Step Giant-Step (BSGS)** | $O(\sqrt{L})$ | $O(\sqrt{L})$ | $\approx 2^{126.3}$ time & $\approx 2^{126.3}$ points stored | Infeasible (both time and memory exceed planetary storage) |
| **Pollard's Rho** | $O(\sqrt{L})$ | $O(1)$ | $\approx \sqrt{\pi L / 2} \approx 2^{126}$ point additions | Best classical attack; still infeasible ($\approx 126\text{–}128$-bit security) |

1. **Brute Force:** Tests $1\cdot B, 2\cdot B, \dots$ until matching $A$. Average $L/2 \approx 2^{251}$ operations.
2. **Baby-Step Giant-Step (Shanks):** Writes $a = i \cdot m + j$ with $m = \lceil \sqrt{L} \rceil$. Precomputes and stores the hash table of $m$ baby steps $j \cdot B$, then searches giant steps $A - i(mB)$. Cuts time to $O(\sqrt{L})$, at the cost of $O(\sqrt{L})$ RAM.
3. **Pollard's Rho:** Uses pseudo-random walks and Floyd's/Brent's cycle detection to find a collision $u_1 B + v_1 A = u_2 B + v_2 A \implies a \equiv (u_1 - u_2)(v_2 - v_1)^{-1} \pmod L$. Achieves the same $O(\sqrt{L}) \approx 2^{126}$ time as BSGS with **$O(1)$ memory** (and parallelizes linearly across GPUs/ASICs with distinguished points).

Because $2^{126}$ elliptic curve operations far exceed global computing capacity, Ed25519 achieves roughly **128-bit classical security** with only **32-byte keys** (whereas equivalent classical security in RSA requires **3072-bit** / 384-byte keys).

---

## 5. Implementation Mapping & Verification Summary

### 5.1 Code Mapping

| Layer | Module | Key Functions / Symbols |
| :--- | :--- | :--- |
| **Layer 1** | [`crypto/ed25519_curve.py`](../crypto/ed25519_curve.py) | `P`, `L`, `D`, `IDENTITY`, `SQRT_M1`, `B`, `mod_inv`, `is_on_curve` |
| **Layer 2** | [`crypto/ed25519_curve.py`](../crypto/ed25519_curve.py) | `point_add` (unified & complete), `scalar_mult`, `encode_point`, `decode_point` |
| **Layer 3** | [`crypto/eddsa.py`](../crypto/eddsa.py) | `expand_private_key` (SHA-512 + RFC 8032 clamping) |
| **Layer 4** | [`crypto/eddsa.py`](../crypto/eddsa.py) | `EdDSAScheme(SignatureScheme)` — `generate_keypair`, `derive_public_key`, `sign`, `verify` |
| **Tests** | [`tests/test_rfc8032.py`](../tests/test_rfc8032.py) | Layers 1–4 sanity checks, negative/malleability tests, RFC 8032 §7.1 vectors, `PyNaCl` & `cryptography` cross-checks |

### 5.2 Verification Results

Running `python tests/test_rfc8032.py` validates:
- **Curve & Group Laws:** `is_on_curve(IDENTITY)`, `is_on_curve(B)`, `point_add(B, IDENTITY) == B`, `scalar_mult(L, B) == IDENTITY`, and round-trip 32-byte compression/decompression of `B`.
- **Clamping & Key Expansion:** `a % 8 == 0`, `a.bit_length() == 255`, and rejection of invalid seed lengths.
- **RFC 8032 Section 7.1 Official Test Vectors:** Byte-for-byte match for public keys and 64-byte signatures on **TEST 1** (empty message), **TEST 2** (`0x72`), and **TEST 3** (`0xaf82`).
- **Negative & Malleability Checks:** Bit-flipped messages, wrong public keys, bit-flipped $R$ or $S$, non-canonical $S \ge L$, invalid compressed points, and malformed key/signature lengths all return `False`.
- **Reference Library Interoperability:** Signatures generated by our from-scratch `EdDSAScheme` match and verify cleanly under both **`PyNaCl`** (`libsodium`) and **`cryptography`** (`OpenSSL`), and vice versa.

---

## 6. Quick Oral Defense Q&A Cheat Sheet

- **Q: Why does Ed25519 not need `if/else` special cases in `point_add`?**  
  **A:** Because in Twisted Edwards form $-x^2 + y^2 = 1 + dx^2y^2$, $a = -1$ is a square mod $p$ and $d$ is non-square mod $p$, which guarantees $1 \pm d x_1 x_2 y_1 y_2 \neq 0$ for every pair of curve points (completeness theorem).
- **Q: What does each of the 3 clamping operations do?**  
  **A:** `& 248` clears the bottom 3 bits so $a$ is a multiple of the cofactor $8$ (stopping small-subgroup attacks); `& 127` keeps $a < 2^{255}$; `| 64` sets bit 254 so $a$ always has a fixed 255-bit length (mitigating timing leaks).
- **Q: Why is EdDSA safe against ECDSA's nonce-reuse private key recovery attack?**  
  **A:** Because EdDSA derives the nonce deterministically via $r = \text{SHA-512}(\text{prefix} \parallel M) \bmod L$ rather than relying on a runtime random number generator.
- **Q: How do you prevent signature malleability in EdDSA?**  
  **A:** By checking `0 <= S < L` during verification (`if s >= L: return False`), rejecting any signature shifted by a multiple of $L$.

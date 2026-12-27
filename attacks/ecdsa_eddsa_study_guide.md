# Complete Study Guide: ECDSA (`secp256k1`), EdDSA (`Ed25519`) & Security Vulnerabilities

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  
**Branch:** `yasser`  
**How to read this guide:**
- **Part 1** teaches **ECDSA (`secp256k1`) ONLY** — zero mention of EdDSA math.
- **Part 2** teaches **EdDSA (`Ed25519`) ONLY** — zero mixing with ECDSA math.
- **Part 3** puts both side by side in a Rosetta Stone table *after* you've learned each one cleanly.
- **Part 4** shows **where every security vulnerability lives**, how real attackers exploit it, and which exact line in your code proves it.
- **Part 5** maps every attack onto the full blockchain transaction lifecycle.

Take it one part at a time. You don't need to memorize every constant—focus on *why* each variable exists and *what breaks* when it's handled badly.

---

## Table of Contents

- [Part 0 — Disambiguating the 3 Different "Nonces"](#part-0--disambiguating-the-3-different-nonces)
- [Part 1 — ECDSA (`secp256k1`) From Top to Bottom (ECDSA Only)](#part-1--ecdsa-secp256k1-from-top-to-bottom-ecdsa-only)
- [Part 2 — EdDSA (`Ed25519` / RFC 8032) From Top to Bottom (EdDSA Only)](#part-2--eddsa-ed25519--rfc-8032-from-top-to-bottom-eddsa-only)
- [Part 3 — Rosetta Stone: ECDSA vs. EdDSA (Avoiding the Letter-Swap Trap)](#part-3--rosetta-stone-ecdsa-vs-eddsa-avoiding-the-letter-swap-trap)
- [Part 4 — Where Every Security Vulnerability Lives & How It Is Exploited](#part-4--where-every-security-vulnerability-lives--how-it-is-exploited)
- [Part 5 — Full Transaction Lifecycle Map (Where Each Attack Plugs In)](#part-5--full-transaction-lifecycle-map-where-each-attack-plugs-in)

---

## Part 0 — Disambiguating the 3 Different "Nonces"

The #1 reason this project feels confusing at first is that **three completely unrelated values** are all called a "nonce":

| Name | Where It Lives | Secret or Public? | What It Actually Does |
| :--- | :--- | :--- | :--- |
| **1. Signing Nonce** ($k$ in ECDSA, $r$ in EdDSA) | Inside `sign()` | **MUST stay secret** (unique per signature) | A one-time mathematical mask that hides your private key inside the signature. Leaking or reusing it steals the private key. |
| **2. Account Nonce** (`tx.account_nonce`) | Inside `Transaction` | **Public** (`0, 1, 2, ...`) | A per-sender sequence counter included in the signed data so nobody can copy-paste your old valid transaction again. |
| **3. PoW Nonce** (`block.pow_nonce`) | Inside `Block` | **Public** (`0, 1, 2, ...`) | A throwaway counter miners increment until `SHA-256(block_header)` starts with `difficulty` leading zeros. |

Whenever you read the word "nonce," check which of those three columns it belongs to.

---

## Part 1 — ECDSA (`secp256k1`) From Top to Bottom (ECDSA Only)

This entire section is **100% ECDSA on `secp256k1`** — the exact signature algorithm used by Bitcoin and Ethereum, and implemented by Akram in [`crypto/secp256k1_curve.py`](../crypto/secp256k1_curve.py) and [`crypto/ecdsa.py`](../crypto/ecdsa.py).

### 1.0 The 30-Second Big Picture

```text
KEYGEN:   random private key d  --->  public key Q = d * G  (33 bytes compressed)

SIGN:     message M  --->  SHA-256(M)  --->  integer z
          secret nonce k  --->  R = k * G = (x_R, y_R)  --->  r = x_R mod n
          (k, z, r, d)    --->  s = k^(-1) * (z + r * d) mod n
          OUTPUT:  64-byte signature = (r || s)

VERIFY:   (Q, M, r, s)  --->  w  = s^(-1) mod n
                              u1 = z * w mod n,   u2 = r * w mod n
                              P  = u1 * G + u2 * Q
                              VALID iff  P != O  AND  (P.x mod n) == r
```

Now let's unpack every layer from bottom to top.

---

### 1.1 Layer 1 — Finite Field $\mathbb{F}_p$

All curve point coordinates $(x, y)$ are integers inside the prime finite field $\mathbb{F}_p = \{0, 1, \dots, p - 1\}$, where:

$$p = 2^{256} - 2^{32} - 977$$

(In hex: `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F`.)

In $\mathbb{F}_p$, there are **no decimals, no negative numbers, and no overflow**:
- **Add / Subtract / Multiply:** Normal integer math, then take `% P`.
- **Negation:** $-x \equiv (p - x) \bmod p$.
- **Division ($u / v \bmod p$):** Multiply by the **modular inverse** $v^{-1}$, defined as the unique integer where $v \cdot v^{-1} \equiv 1 \pmod p$. Python computes it with `pow(v, -1, P)` (`mod_inv`).
- **Modular square root:** Because $p \equiv 3 \pmod 4$, finding $y$ from $y^2 \equiv u \pmod p$ takes a single exponentiation:
  $$y = u^{(p + 1) / 4} \bmod p$$
  If $y^2 \bmod p = u$, you found a valid square root (and the other root is $p - y$). If not, $u$ has no square root in $\mathbb{F}_p$.

---

### 1.2 Layer 2 — Short Weierstrass Curve (`secp256k1`)

A point $(x, y) \in \mathbb{F}_p \times \mathbb{F}_p$ lies on `secp256k1` if and only if:

$$y^2 \equiv x^3 + 7 \pmod p$$

(General short Weierstrass form is $y^2 \equiv x^3 + a x + b \pmod p$ with $a = 0, b = 7$.)

- **Identity element (point at infinity) $\mathcal{O}$:** An abstract "off-grid" point representing zero (`IDENTITY = (None, None)` in Python). For every curve point $P$: $P + \mathcal{O} = \mathcal{O} + P = P$.
- **Point inverse ($-P$):** Notice $y$ is squared in $y^2 = x^3 + 7$, so $(x, y)$ and $(x, -y \bmod p)$ are **both** on the curve and mirror each other vertically across the x-axis:
  $$-(x, y) = (x,\; -y \bmod p)$$
  Adding them yields the identity: $P + (-P) = \mathcal{O}$. *(Keep this vertical mirror in mind — it directly causes ECDSA signature malleability in Part 4!)*
- **Generator (base point) $G$:** A fixed, public starting point shared by everyone using `secp256k1`.
- **Subgroup order $n$:** A 256-bit prime equal to the exact cycle length of $G$:
  $$n = \text{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141}$$
  Adding $G$ to itself $n$ times wraps back to infinity: $n \cdot G = \mathcal{O}$.
- **Cofactor $h = 1$:** Every single valid point on `secp256k1` belongs to the prime-order-$n$ group generated by $G$. There are **no** small-order torsion points on `secp256k1`.

> **Golden Rule of the Two Moduli (ECDSA):**
> - **Point coordinates $(x, y)$** wrap around **$\bmod p$**.
> - **Scalars ($d, k, r, s, z, w, u_1, u_2$)** wrap around **$\bmod n$**.
> Never mix `P` and `N`.

---

### 1.3 Layer 3 — Group Law (Point Addition & Scalar Multiplication)

To add two points $P_1 = (x_1, y_1)$ and $P_2 = (x_2, y_2)$ on `secp256k1`, draw a straight line through them, find where it hits the curve a third time, and flip that point vertically across the x-axis:

1. **Special case 1 (Identity):** If $P_1 = \mathcal{O}$, return $P_2$. If $P_2 = \mathcal{O}$, return $P_1$.
2. **Special case 2 (Vertical line / Inverses):** If $x_1 = x_2$ and $y_1 + y_2 \equiv 0 \pmod p$, return $\mathcal{O}$.
3. **Special case 3 (Doubling, $P_1 = P_2$):** You can't draw a chord through one point, so use the **tangent slope**:
   $$\lambda = \frac{3 x_1^2}{2 y_1} \bmod p$$
   *(If $y_1 = 0$, the tangent is vertical, so return $\mathcal{O}$.)*
4. **General case (Distinct points, $P_1 \neq P_2$):** Use the **chord slope**:
   $$\lambda = \frac{y_2 - y_1}{x_2 - x_1} \bmod p$$
5. **Compute the sum $(x_3, y_3)$:**
   $$x_3 = (\lambda^2 - x_1 - x_2) \bmod p, \qquad y_3 = (\lambda (x_1 - x_3) - y_1) \bmod p$$

Notice all the `if/else` branches required! That is a defining trait of Weierstrass curves.

#### Scalar Multiplication ($k \cdot P$) via Double-and-Add
To compute $d \cdot G$ for a 256-bit number $d$, walk through the binary bits of $d$:
- Start with `result = IDENTITY` and `addend = G`.
- For each bit of $d$ (from lowest to highest):
  - If the bit is `1`: `result = point_add(result, addend)`.
  - Always double: `addend = point_double(addend)`.

For example, $13 = 1101_2 = 8 + 4 + 1$, so $13 \cdot G = 1G + 4G + 8G$. A 256-bit scalar takes at most 256 doublings and 256 additions (milliseconds), whereas reversing $Q = d \cdot G$ back to $d$ (**ECDLP**) requires $\approx \sqrt{n} \approx 2^{128}$ operations using Pollard's $\rho$ or Baby-Step Giant-Step — completely infeasible.

---

### 1.4 Layer 4 — SEC1 Point Encoding & Decoding (33 Bytes vs. 65 Bytes)

A raw point $(x, y)$ has two 32-byte coordinates (64 bytes):
- **Uncompressed (65 bytes):** `0x04 || x (32B) || y (32B)`.
- **Compressed (33 bytes — used in this project):** Because $y^2 = x^3 + 7$ gives only two possible values for $y$ (one even, one odd, since $p$ is odd), you only store $x$ plus a 1-byte parity flag:
  - `0x02 || x` if $y$ is even (`y & 1 == 0`)
  - `0x03 || x` if $y$ is odd (`y & 1 == 1`)

To **decode** a 33-byte compressed key: verify $x < p$, compute $y^2 = (x^3 + 7) \bmod p$, compute $y = (y^2)^{(p+1)/4} \bmod p$, verify $y^2 \equiv x^3 + 7 \pmod p$, and replace $y \leftarrow p - y$ if its parity doesn't match `0x02`/`0x03`.

---

### 1.5 Layer 5 — Key Generation

1. Pick a cryptographically random 32-byte integer $d$ such that $1 \le d < n$. This is your **private key**.
2. Compute your public key point:
   $$Q = d \cdot G$$
3. Compress $Q$ into **33 bytes** (`0x02`/`0x03 || x`).

---

### 1.6 Layer 6 — Signing (`ecdsa_sign`)

**Inputs:** 32-byte private key $d$, raw message bytes $M$ (in the blockchain: `tx.to_bytes()`, sorted JSON *without* `signature`).

1. **Hash the message:**
   $$z = \text{bits2int}(\text{SHA-256}(M),\; 256)$$
   (A 256-bit integer representing the exact message bytes.)
2. **Choose the secret ephemeral signing nonce $k \in [1, n - 1]$:**
   - *Classic (dangerous) ECDSA:* pick a random $k$ with a CSPRNG. **If the RNG breaks, leaks bits, or repeats $k$, your private key $d$ is stolen.**
   - *Safe ECDSA (RFC 6979):* derive $k$ **deterministically** from `(d, SHA-256(M))` using an HMAC-SHA256 loop (implemented in `rfc6979_nonce()` inside [`crypto/ecdsa.py`](../crypto/ecdsa.py)). Same `(d, M)` always gives the same $k$; different messages give completely independent $k$ values, with zero runtime RNG calls.
3. **Compute the curve commitment point $R$ and its x-coordinate $r$:**
   $$R = k \cdot G = (x_R, y_R), \qquad r = x_R \bmod n$$
   *(If $r = 0$, pick another $k$.)*
4. **Compute the response scalar $s$:**
   $$s = k^{-1} \cdot (z + r \cdot d) \bmod n$$
   *(If $s = 0$, pick another $k$.)*
   - *Optional canonical `low-s` step (BIP 62 / BIP 146):* if `enforce_low_s=True` and $s > \lfloor n/2 \rfloor$, replace $s \leftarrow n - s$.
5. **Output the 64-byte raw signature:**
   $$\sigma = r\text{ (32B big-endian)} \;\parallel\; s\text{ (32B big-endian)}$$
   *(Note: Bitcoin on-chain uses variable-length DER encoding of 70–72 bytes; this project uses clean fixed 64-byte raw `r || s`.)*

---

### 1.7 Layer 7 — Verification (`ecdsa_verify`) & Correctness Proof

**Inputs:** 33-byte compressed public key $Q$, message bytes $M$, 64-byte signature $(r, s)$.

1. Decode $Q$ back to a curve point (reject if invalid or off-curve).
2. Parse $r, s$ and verify $1 \le r < n$ and $1 \le s < n$.
   - *(If `enforce_low_s=True`, also reject if $s > \lfloor n/2 \rfloor$.)*
3. Compute $z = \text{bits2int}(\text{SHA-256}(M),\; 256)$.
4. Compute three helper scalars modulo $n$:
   $$w = s^{-1} \bmod n, \qquad u_1 = z \cdot w \bmod n, \qquad u_2 = r \cdot w \bmod n$$
5. Compute the curve point:
   $$P = u_1 \cdot G + u_2 \cdot Q$$
6. Accept (`True`) **if and only if** $P \neq \mathcal{O}$ **and** $P_x \bmod n = r$.

#### Algebraic Proof of Correctness
Start from the signing equation $s \equiv k^{-1}(z + r d) \pmod n$. Multiply by $k$ and divide by $s$ (multiply by $w = s^{-1}$):
$$k \equiv z \cdot w + r \cdot w \cdot d = u_1 + u_2 \cdot d \pmod n$$
Now multiply both sides by $G$ (and use $n \cdot G = \mathcal{O}$):
$$P = u_1 \cdot G + u_2 \cdot Q = u_1 \cdot G + u_2 \cdot (d \cdot G) = (u_1 + u_2 \cdot d) \cdot G = k \cdot G = R$$
Therefore $P_x \bmod n = x_R \bmod n = r$. $\blacksquare$

#### Worked Toy Numerical Example ($n = 23$)
Pretend $G$ has tiny prime order $n = 23$, Alice's secret key is $d = 7$, her secret nonce is $k = 5$, and suppose $x(5G) \bmod 23$ gives $r = 9$:
- Notice $5^{-1} \equiv 14 \pmod{23}$ (because $5 \times 14 = 70 = 3 \times 23 + 1$).
- **Signing** message 1 with hash $z_1 = 4$:
  $$s_1 = 14 \cdot (4 + 9 \cdot 7) \bmod 23 = 14 \cdot 67 \bmod 23 = 14 \cdot 21 \bmod 23 = 294 \bmod 23 = \mathbf{18}$$
  Signature is **$(r = 9,\; s_1 = 18)$**.
- **Verification** sees only $(Q = 7G,\; z_1 = 4,\; r = 9,\; s_1 = 18)$:
  1. $w = 18^{-1} \bmod 23 = 9$ (check: $18 \times 9 = 162 = 7 \times 23 + 1$).
  2. $u_1 = 4 \times 9 \bmod 23 = 36 \bmod 23 = 13$.
  3. $u_2 = 9 \times 9 \bmod 23 = 81 \bmod 23 = 12$.
  4. $P = 13G + 12(7G) = 97G = (4 \times 23 + 5)G = 5G = R$.
  5. $x(P) \bmod 23 = x(5G) \bmod 23 = 9 == r \implies$ **`True`!**

---

### 1.8 Master ECDSA Variable Lookup Table

| Symbol | Code Name (`crypto/ecdsa.py` / `secp256k1_curve.py`) | Size / Type | Secret / Public | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| $p$ | `P` | 256-bit prime | Public constant | Field modulus for coordinates $(x, y)$ |
| $a, b$ | `A = 0, B = 7` | Small ints | Public constant | Curve equation $y^2 = x^3 + 7 \pmod p$ |
| $n$ | `N` | 256-bit prime | Public constant | Order of $G$; modulus for scalars $(d, k, r, s, z)$ |
| $h$ | — | `1` | Public constant | Cofactor (no small-order subgroups) |
| $\mathcal{O}$ | `IDENTITY` | `(None, None)` | Public constant | Point at infinity (neutral element) |
| $G$ | `G` | `(Gx, Gy)` | Public constant | Fixed base/generator point |
| $d$ | `d` / `private_key` | 32 bytes | **SECRET** | Wallet private key ($1 \le d < n$) |
| $Q$ | `pub` / `public_key` | 33 bytes (compressed) | Public | Public key $Q = d \cdot G$ (`0x02/0x03 \|\| x`) |
| $M$ | `message` | Arbitrary bytes | Public | Raw signed data (e.g. `tx.to_bytes()`) |
| $z$ | `z` | 256-bit int | Public | Message hash `bits2int(SHA-256(M), 256)` |
| $k$ | `nonce` / `k` | Scalar $\in [1, n-1]$ | **SECRET** (per msg) | Ephemeral signing nonce (random or RFC 6979) |
| $R$ | `r_point` | Curve point | Public (x only) | Commitment $R = k \cdot G = (x_R, y_R)$ |
| $r$ | `r` | 32B big-endian | Public (in sig) | $x_R \bmod n$ (first half of signature) |
| $s$ | `s` | 32B big-endian | Public (in sig) | $k^{-1}(z + r d) \bmod n$ (second half of signature) |
| $w, u_1, u_2$ | `w, u1, u2` | Scalars $\bmod n$ | Public (verify) | Verification scalars ($s^{-1}, z w, r w$) |

---

## Part 2 — EdDSA (`Ed25519` / RFC 8032) From Top to Bottom (ECDSA-Free!)

This entire section is **100% EdDSA on `Ed25519`** — used by Solana, Cardano, and Stellar, and implemented directly by Adlane in [`crypto/ed25519_curve.py`](../crypto/ed25519_curve.py) and [`crypto/eddsa.py`](../crypto/eddsa.py).

### 2.0 The 30-Second Big Picture

```text
KEYGEN:   random 32B seed  --->  SHA-512(seed) = (lower 32B, upper 32B)
          lower 32B  --->  Clamp  --->  secret scalar a  --->  A = a * B  --->  A_bytes (32B pubkey)
          upper 32B  --->  secret prefix (32B, kept only for nonces)

SIGN:     (prefix, M)           --->  r = SHA-512(prefix || M) mod L
          r                     --->  R = r * B  --->  R_bytes (32B)
          (R_bytes, A_bytes, M) --->  k = SHA-512(R_bytes || A_bytes || M) mod L
          (r, k, a)             --->  S = (r + k * a) mod L
          OUTPUT:  64-byte signature = (R_bytes || S_bytes)

VERIFY:   (A_bytes, M, R_bytes, S)  --->  Reject if S >= L or A/R decode fails
                                          Recompute k = SHA-512(R_bytes || A_bytes || M) mod L
                                          VALID iff  S * B == R + k * A
```

Now let's unpack every layer from bottom to top.

---

### 2.1 Layer 1 — Finite Field $\mathbb{F}_p$

All curve coordinates $(x, y)$ live in the prime finite field $\mathbb{F}_p = \{0, 1, \dots, p - 1\}$, where:

$$p = 2^{255} - 19$$

- **Add / Subtract / Multiply:** Normal integer math, then `% P`.
- **Negation:** $-x \equiv (p - x) \bmod p$.
- **Division:** Multiply by modular inverse $v^{-1} \bmod p$ (`pow(v, -1, P)` in `mod_inv`).
- **Two reasons $p = 2^{255} - 19$ was chosen:**
  1. Every coordinate $y < p$ fits in **255 bits**, leaving **bit 255** of a 32-byte (256-bit) buffer completely free for point compression.
  2. Because $p \equiv 5 \pmod 8$, $\sqrt{-1} \bmod p$ is the fixed constant `SQRT_M1` $= 2^{(p-1)/4} \bmod p$. To solve $x^2 \equiv u \pmod p$, compute $x_0 = u^{(p+3)/8} \bmod p$; either $x_0^2 \equiv u$ or $(x_0 \cdot \text{SQRT\_M1})^2 \equiv u$ (otherwise no square root exists).

---

### 2.2 Layer 2 — Twisted Edwards Curve (`Ed25519`)

A point $(x, y) \in \mathbb{F}_p \times \mathbb{F}_p$ lies on `Ed25519` if and only if:

$$-x^2 + y^2 \equiv 1 + d \cdot x^2 y^2 \pmod p$$

where the curve constant is:

$$d = -\frac{121665}{121666} \bmod p = (-121665 \cdot 121666^{-1}) \bmod p$$

- **Identity element $\mathcal{O}$:** The **real affine point** $(0, 1)$. Check: $-0^2 + 1^2 = 1 = 1 + 0$. No abstract "point at infinity."
- **Point inverse ($-P$):** Since $x$ is squared, negating $x$ stays on the curve (horizontal mirror across the y-axis):
  $$-(x, y) = (-x \bmod p,\; y)$$
  And $P + (-P) = (0, 1) = \mathcal{O}$.
- **Base point $B = (B_x, B_y)$:** Fixed RFC 8032 generator with $B_y = 4 \cdot 5^{-1} \bmod p$ and $B_x$ the positive even root.
- **Subgroup order $L$:** A 253-bit prime equal to the cycle length of $B$:
  $$L = 2^{252} + 27742317777372353535851937790883648493$$
  So $L \cdot B = (0, 1) = \mathcal{O}$.
- **Cofactor $h = 8$:** The full curve contains $\#E(\mathbb{F}_p) = 8 \cdot L$ rational points — meaning there exist **8 small-order torsion points** $T$ with $8 \cdot T = \mathcal{O}$ (orders 1, 2, 4, and 8). Clamping (Layer 5) completely neutralizes them.

> **Golden Rule of the Two Moduli (EdDSA):**
> - **Point coordinates $(x, y)$** wrap around **$\bmod p$** ($2^{255} - 19$).
> - **Scalars ($a, r, k, S$)** wrap around **$\bmod L$**.
> Never mix `P` and `L`.

---

### 2.3 Layer 3 — Unified Complete Addition, Scalar Multiplication & Adlane's Speed Tricks

Given **any** two points $P_1 = (x_1, y_1)$ and $P_2 = (x_2, y_2)$ on `Ed25519`:

$$x_3 = \frac{x_1 y_2 + y_1 x_2}{1 + d \cdot x_1 x_2 y_1 y_2} \bmod p, \qquad y_3 = \frac{y_1 y_2 + x_1 x_2}{1 - d \cdot x_1 x_2 y_1 y_2} \bmod p$$

- **Unified:** The **same** formula adds distinct points ($P_1 + P_2$), doubles a point ($P_1 + P_1$), handles identity ($P + (0, 1) = P$), and handles inverses ($P + (-P) = (0, 1)$).
- **Complete:** Because $-1$ is a square mod $p$ and $d$ is **non-square** mod $p$, the denominators $1 \pm d x_1 x_2 y_1 y_2$ can **never be $0 \pmod p$** for any valid pair of curve points. Result: **zero `if/else` special cases** in the group law!

#### Scalar Multiplication & ECDLP
Just like any cyclic group, $a \cdot B$ is computed in ~255 steps via Double-and-Add (e.g., $13 \cdot B = 1B + 4B + 8B$), while reversing $A = a \cdot B$ back to $a$ (**ECDLP**) takes $\approx \sqrt{L} \approx 2^{126.3}$ operations via Pollard's $\rho$ or Baby-Step Giant-Step (~128-bit classical security).

#### Plain-English Summary of Adlane's 3 Optimizations in [`crypto/ed25519_curve.py`](../crypto/ed25519_curve.py)
They produce the **exact same points** as the affine formula above—just ~20× faster in pure Python:
1. **Extended Projective Coordinates `(X, Y, Z, T)`:** Stores $x = X/Z, y = Y/Z, xy = T/Z$ so the loop performs **zero** slow `mod_inv` calls and divides by $Z$ just once at the end (`to_affine`).
2. **4-Bit Precomputed Base Table (`_BASE_TABLE`):** Precomputes $(d \cdot 16^i) \cdot B$ so $a \cdot B$ and $r \cdot B$ need at most 64 additions and **0 doublings**.
3. **Shamir's Trick (`shamir_double_scalar_mult`):** Computes $S \cdot B + k \cdot (-A)$ in **one shared loop** during verification instead of two separate loops.

---

### 2.4 Layer 4 — 32-Byte Point Compression & Decompression

- **Encoding (`encode_point`):** Since $y < 2^{255} - 19$ fits in bits `0..254`, bit `255` (top bit of byte 31, little-endian) stores the parity of $x$ (`x & 1`):
  $$\text{encode}(x, y) = \text{bytes}_{\text{LE}}\bigl(y \mid ((x \bmod 2) \ll 255)\bigr) \quad \text{(32 bytes)}$$
- **Decoding (`decode_point`):**
  1. Require `len(data) == 32`.
  2. Split `sign_bit = bit 255` and `y = lower 255 bits`. **Reject if $y \ge p$** (non-canonical).
  3. Solve $x^2 \equiv (y^2 - 1) / (d y^2 + 1) \pmod p$.
  4. Take the modular square root using `(P + 3) // 8` (and `SQRT_M1` if needed). Reject if no root exists (not on curve).
  5. **Reject negative zero:** if `x == 0` and `sign_bit == 1`, return `None`.
  6. If `(x & 1) != sign_bit`, flip `x = P - x`.

---

### 2.5 Layer 5 — Key Generation & Clamping (`expand_private_key`)

1. Generate a random 32-byte `seed` (stored as the wallet private key).
2. Hash with SHA-512 to get **64 bytes**: $H = \text{SHA-512}(\text{seed})$.
   - Lower 32 bytes $H[0..31]$ $\to$ clamped into signing scalar $a$.
   - Upper 32 bytes $H[32..63]$ $\to$ kept secret as `prefix` (used **only** to derive deterministic signing nonces).
3. **Clamp $H[0..31]$ (little-endian):**
   - `h[0] &= 248` (`0xF8`): clears bottom 3 bits $\implies a$ is a **multiple of 8** (cofactor $h = 8$), so $a \cdot T = \mathcal{O}$ for every small-order torsion point $T$.
   - `h[31] &= 127` (`0x7F`): clears bit 255 $\implies a < 2^{255}$.
   - `h[31] |= 64` (`0x40`): forces bit 254 to `1` $\implies 2^{254} \le a < 2^{255}$ (fixed 255-bit length; avoids leading-zero timing leaks).
4. Compute public key $A = a \cdot B$ and compress to **32 bytes** $\underline{A}$ (`encode_point`).

---

### 2.6 Layer 6 — Signing (`EdDSAScheme.sign`)

**Inputs:** 32-byte `seed`, raw message bytes $M$ (`tx.to_bytes()`).

1. Expand `seed` $\to$ `(a, prefix)` and compressed public key $\underline{A}$.
2. **Deterministic signing nonce $r$ (no RNG!):**
   $$r = \text{int}_{\text{LE}}\bigl(\text{SHA-512}(\text{prefix} \parallel M)\bigr) \bmod L$$
3. **Commitment point $R$:**
   $$R = r \cdot B, \qquad \underline{R} = \text{encode\_point}(R) \quad \text{(32 bytes)}$$
4. **Fiat-Shamir challenge scalar $k$:**
   $$k = \text{int}_{\text{LE}}\bigl(\text{SHA-512}(\underline{R} \parallel \underline{A} \parallel M)\bigr) \bmod L$$
   Hashing $\underline{R}$, $\underline{A}$, and $M$ locks the signature to the exact commitment, public key, and message.
5. **Response scalar $S$:**
   $$S = (r + k \cdot a) \bmod L$$
6. **Output 64-byte signature:**
   $$\sigma = \underline{R} \text{ (32B)} \;\parallel\; \text{bytes}_{\text{LE}}(S) \text{ (32B)}$$

---

### 2.7 Layer 7 — Verification (`EdDSAScheme.verify`) & Correctness Proof

**Inputs:** 32-byte public key $\underline{A}$, message $M$, 64-byte signature $(\underline{R}, S)$.

1. Check `len(A) == 32` and `len(sig) == 64`.
2. **Anti-malleability gate:** parse $S = \text{int}_{\text{LE}}(\text{sig}[32:])$ and **reject immediately if $S \ge L$**.
3. Decode $A = \text{decode\_point}(\underline{A})$ and $R = \text{decode\_point}(\underline{R})$ (reject if either returns `None`).
4. Recompute $k = \text{int}_{\text{LE}}(\text{SHA-512}(\underline{R} \parallel \underline{A} \parallel M)) \bmod L$.
5. Accept (`True`) **if and only if** full point equality holds:
   $$S \cdot B = R + k \cdot A$$
   *(Adlane rewrites this as $S \cdot B + k \cdot (-A) = R$ so Shamir's trick evaluates it in one loop.)*

#### Algebraic Proof of Correctness
Since $S \equiv r + k \cdot a \pmod L$, there is an integer $q$ with $S = r + k \cdot a - q \cdot L$. Multiply by $B$:
$$S \cdot B = (r + k \cdot a - q \cdot L) \cdot B = r \cdot B + k \cdot (a \cdot B) - q \cdot \underbrace{(L \cdot B)}_{\mathcal{O}} = R + k \cdot A \qquad \blacksquare$$

#### Worked Toy Numerical Example ($L = 23$)
Pretend $B$ has tiny prime order $L = 23$ (so $23 \cdot B = \mathcal{O}$), Alice's clamped scalar is $a = 7$ (public key $A = 7B$):
- **Signing:** Suppose $\text{SHA-512}(\text{prefix} \parallel M) \bmod 23$ gives $r = 5$ (so $R = 5B$), and $\text{SHA-512}(\underline{R} \parallel \underline{A} \parallel M) \bmod 23$ gives $k = 11$.
  $$S = (5 + 11 \times 7) \bmod 23 = 82 \bmod 23 = \mathbf{13}$$
  Signature is **$(R = 5B,\; S = 13)$**.
- **Verification:**
  - Left side: $S \cdot B = 13B$.
  - Right side: $R + k \cdot A = 5B + 11(7B) = 82B = (3 \times 23 + 13)B = 13B$.
  - $13B == 13B \implies$ **`True`!**
- **Tampered message:** Flip 1 bit of $M$ so $k$ changes to $k' = 12$. Right side becomes $(5 + 12 \times 7) \bmod 23 \cdot B = 89 \bmod 23 \cdot B = 20B \neq 13B \implies$ **`False`!**

---

### 2.8 Master EdDSA Variable Lookup Table

| Symbol | Code Name (`crypto/eddsa.py`) | Size / Type | Secret / Public | Meaning |
| :--- | :--- | :--- | :--- | :--- |
| $p$ | `P` | $2^{255} - 19$ | Public constant | Field modulus for coordinates $(x, y)$ |
| $d$ | `D` | Element of $\mathbb{F}_p$ | Public constant | Non-square curve parameter ($-121665/121666 \bmod p$) |
| $L$ | `L` | 253-bit prime | Public constant | Order of $B$; modulus for scalars $(a, r, k, S)$ |
| $h$ | — | `8` | Public constant | Cofactor ($\#E(\mathbb{F}_p) = 8L$) |
| $\mathcal{O}$ | `IDENTITY` | `(0, 1)` | Public constant | Neutral point |
| $B$ | `B` | `(Bx, By)` | Public constant | Official RFC 8032 base point |
| `seed` | `private_key` | 32 bytes | **SECRET** | Random wallet private key |
| `prefix` | `prefix` | 32 bytes | **SECRET** | Upper half of `SHA-512(seed)`, used only to derive $r$ |
| $a$ | `a` | 255-bit int (clamped) | **SECRET** | Clamped lower half of `SHA-512(seed)` |
| $A, \underline{A}$ | `public_key` / `a_bytes` | Point / 32B | Public | Public key $A = a \cdot B$ (`y \| sign(x)`) |
| $M$ | `message` | Arbitrary bytes | Public | Raw signed data (`tx.to_bytes()`) |
| $r$ | `r` | Scalar $\in [0, L-1]$ | **SECRET** (per msg) | Deterministic nonce `SHA-512(prefix \|\| M) mod L` |
| $R, \underline{R}$ | `r_point` / `r_bytes` | Point / 32B | Public (in sig) | Commitment $R = r \cdot B$ (first 32B of sig) |
| $k$ | `k` | Scalar $\in [0, L-1]$ | Public (recomputed) | Challenge `SHA-512(R_bytes \|\| A_bytes \|\| M) mod L` |
| $S$ | `s` | Scalar $\in [0, L-1]$ | Public (in sig) | Response $(r + k \cdot a) \bmod L$ (last 32B of sig) |

---

## Part 3 — Rosetta Stone: ECDSA vs. EdDSA (Avoiding the Letter-Swap Trap)

Now that you've learned each scheme independently, notice the nasty notation trap: **both standards reuse the letters $r$ and $k$ for completely different roles!** Keep this table handy:

| Role | ECDSA (`secp256k1`) | EdDSA (`Ed25519`) |
| :--- | :--- | :--- |
| Field prime (coordinates) | $p = 2^{256} - 2^{32} - 977$ | $p = 2^{255} - 19$ |
| Curve equation | $y^2 \equiv x^3 + 7 \pmod p$ | $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$ |
| Group order (scalars) | $n$ (256-bit prime) | $L$ (253-bit prime) |
| Cofactor | $h = 1$ | $h = 8$ |
| Identity point | Abstract $\mathcal{O}$ | Concrete $(0, 1)$ |
| Point negation | $(x,\; -y \bmod p)$ | $(-x \bmod p,\; y)$ |
| Addition edge cases | 3 `if/else` branches (`O`, `-P`, `P=Q`) | **None** (unified & complete) |
| Base point | $G$ | $B$ |
| **Private scalar** | **$d$** | **$a$** (clamped from `SHA-512(seed)`) |
| **Public key (compressed)** | $Q = d \cdot G$ (**33 bytes**) | $A = a \cdot B$ (**32 bytes**) |
| **Secret signing nonce** | **$k$** (random or RFC 6979) | **$r$** (`SHA-512(prefix \|\| M) mod L`) |
| Commitment point | $R = k \cdot G = (x_R, y_R)$ | $R = r \cdot B$ |
| **Message hash** | **$z$** (`SHA-256(M)`) | **$k$** (`SHA-512(R \|\| A \|\| M) mod L`) |
| **Signature (64 bytes)** | **$(r, s)$** with $r = x_R \bmod n$ | **$(\underline{R}, S)$** with $S = (r + k a) \bmod L$ |
| Verification check | $x(u_1 G + u_2 Q) \bmod n \stackrel{?}{=} r$ | $S \cdot B \stackrel{?}{=} R + k \cdot A$ |
| Adopted by | Bitcoin, Ethereum, Litecoin | Solana, Cardano, Stellar, Polkadot |

---

## Part 4 — Where Every Security Vulnerability Lives & How It Is Exploited

Every vulnerability below is implemented, demonstrated, and verified on your `yasser` branch.

---

### Vulnerability 1 — ECDSA Nonce Reuse (Full Private-Key Theft)

- **Where the flaw lives:** The signing equation $s = k^{-1}(z + r \cdot d) \bmod n$ in ECDSA `sign()` whenever a wallet uses the **same secret nonce $k$** on two different messages.
- **How attackers detect it in the wild:** On a public blockchain, $r = x(k \cdot G) \bmod n$. Reusing $k$ forces **two transactions from the same sender to have the exact same `r`**. Automated bots scan every block for duplicate `(sender, r)` pairs.
- **How the exploit works mathematically:**
  $$k s_1 \equiv z_1 + r d \pmod n \qquad (1)$$
  $$k s_2 \equiv z_2 + r d \pmod n \qquad (2)$$
  Subtract $(2)$ from $(1)$ — the unknown $r d$ vanishes:
  $$k = (z_1 - z_2) \cdot (s_1 - s_2)^{-1} \bmod n \quad \Longrightarrow \quad d = (s_1 k - z_1) \cdot r^{-1} \bmod n$$
- **Continuation of our ECDSA toy example ($n = 23, d = 7, k = 5, r = 9$):**
  - Message 1 ($z_1 = 4$) gave $s_1 = 18$.
  - Message 2 ($z_2 = 10$) reusing $k = 5$ gives $s_2 = 14(10 + 9 \cdot 7) \bmod 23 = 14 \cdot 4 \bmod 23 = 10$.
  - Attacker sees $(z_1=4, r=9, s_1=18)$ and $(z_2=10, r=9, s_2=10)$:
    1. $k = (4 - 10)(18 - 10)^{-1} \bmod 23 = 17 \cdot 8^{-1} \bmod 23 = 17 \cdot 3 \bmod 23 = \mathbf{5}$.
    2. $d = (18 \cdot 5 - 4) \cdot 9^{-1} \bmod 23 = 86 \cdot 18 \bmod 23 = 17 \cdot 18 \bmod 23 = \mathbf{7}$ (stolen!).
- **What the attacker does next:** Signs a brand-new fake transaction (`Alice -> Eve (Attacker), 9999.0`) with the recovered `d`. The network accepts it as 100% genuine.
- **Real-world disasters:** Sony PlayStation 3 master key (2010), Android Bitcoin wallets (2013).
- **Where it is in your code:** [`recover_nonce_and_private_key()` and `run_nonce_reuse_attack()` in `attacks/ecdsa_nonce_reuse.py`](ecdsa_nonce_reuse.py).
- **Countermeasure:** **RFC 6979** (ECDSA) and **RFC 8032** (EdDSA) both derive nonces deterministically from the secret key and message hash—no runtime RNG to repeat.
- **Honest nuance for EdDSA:** If someone *deliberately hacked* EdDSA to reuse the same $r$ on two messages ($k_1 \neq k_2$), subtracting $S_1 = r + k_1 a$ and $S_2 = r + k_2 a$ **would still steal $a$**:
  $$a = (S_1 - S_2) \cdot (k_1 - k_2)^{-1} \bmod L$$
  *(Check with our EdDSA toy example, $L = 23, a = 7, r = 5$: $k_1=11 \implies S_1=13$; $k_2=14 \implies S_2=(5+98)\bmod 23 = 11$. Then $a = (13 - 11)(11 - 14)^{-1} \bmod 23 = 2 \cdot 20^{-1} \bmod 23 = 2 \cdot 15 \bmod 23 = \mathbf{7}$!)*  
  EdDSA wins because deterministic SHA-512 derivation is **mandatory in the standard**, not an optional add-on.

---

### Vulnerability 2 — Biased or Predictable ECDSA Nonces

- **Where the flaw lives:** Still inside `k` generation in ECDSA `sign()` — even if `k` is **never repeated verbatim**, it fails if an attacker can guess or narrow down `k`.
- **Two attack modes:**
  1. **Single-signature search (demonstrated in your code):**
     - *Biased / leaked bits:* Suppose 244 upper bits of $k$ are known (e.g., leaked by a side-channel or fixed bug), leaving only 12 bits (4,096 possibilities) unknown. `recover_from_biased_nonce()` computes `known_prefix * G` once and adds `G` in a loop until `x(candidate) mod N == r`, recovering `d` in milliseconds (~50–110 ms).
     - *Weak PRNG:* Suppose a wallet picks `k` from a predictable LCG seeded with a Unix timestamp. `recover_from_weak_prng_nonce()` replays the LCG until `x(k * G) mod N == r`, verifies `d * G == Q`, and steals `d` from one signature (~60 ms).
  2. **Multi-signature lattice attack (theory for your report):** Even if just **1–4 bits** of `k` are biased across ~60–100 signatures, the **Hidden Number Problem (HNP)** solved with **LLL / BKZ lattice reduction** recovers `d` in seconds.
- **Where it is in your code:** [`recover_from_biased_nonce()`, `recover_from_weak_prng_nonce()`, and `run_biased_nonce_attack()` in `attacks/ecdsa_nonce_reuse.py`](ecdsa_nonce_reuse.py).
- **Countermeasure:** Deterministic RFC 6979 (ECDSA) or mandatory RFC 8032 SHA-512 (EdDSA).

---

### Vulnerability 3 — ECDSA `(r, s)` Signature Malleability

- **Where the flaw lives:** **Two** places working together:
  1. On `secp256k1`, $R = (x_R, y_R)$ and $-R = (x_R, -y_R \bmod p)$ share the **same x-coordinate**, and ECDSA verification only checks $P_x \bmod n == r$.
  2. In [`blockchain/transaction.py`](../blockchain/transaction.py) and [`blockchain/merkle.py`](../blockchain/merkle.py), `txid = SHA-256(tx.to_full_bytes())` **hashes the signature bytes too**.
- **How the attacker exploits it (NO private key needed!):**
  Intercept a valid signature $(r, s)$ and replace $s$ with $s' = n - s \equiv -s \pmod n$.
  - $w' = (-s)^{-1} \equiv -w \implies u_1' \equiv -u_1, u_2' \equiv -u_2$.
  - $P' = u_1' G + u_2' Q = -(u_1 G + u_2 Q) = -R = (x_R, -y_R \bmod p)$.
  - Since $x(-R) \bmod n = x_R \bmod n = r$, **verification still returns `True`**, yet `txid` and `merkle_root` completely change!
- **Toy check ($n = 23, z_1 = 4, r = 9, s_1 = 18$):**
  - Flip to $s' = 23 - 18 = 5$.
  - $w' = 5^{-1} \bmod 23 = 14$, $u_1' = 4(14) \bmod 23 = 10$, $u_2' = 9(14) \bmod 23 = 11$.
  - $P' = 10G + 11(7G) = 87G = (3 \times 23 + 18)G = -5G = -R \implies$ still hits $r = 9$!
- **Real-world disaster:** Pre-SegWit Bitcoin / **Mt. Gox (2014)** — attackers mutated withdrawal `txid`s in flight so the exchange's tracker thought the original transaction failed while the mutated copy actually confirmed on-chain.
- **Where it is in your code:** [`malleate_ecdsa_signature()`, `is_low_s()`, and `run_malleability_attack()` in `attacks/ecdsa_malleability.py`](ecdsa_malleability.py).
- **Countermeasure (BIP 62 / BIP 146 `low-s`):** Because $n$ is odd, exactly one of $\{s, n - s\}$ lies in $[1, \lfloor n/2 \rfloor]$. Setting `enforce_low_s=True` rejects the high-$s$ twin.
- **Why EdDSA blocks this automatically:**
  1. Negation ($L - S$) fails because EdDSA encodes the **full point** $\underline{R}$ (both $y$ and sign of $x$) and checks full equality $S \cdot B = R + k \cdot A$.
  2. Wrap-around ($S + L$) fails because `crypto/eddsa.py` explicitly enforces `if s >= L: return False`, and `decode_point()` rejects non-canonical $y \ge p$ and negative zero.

---

### Vulnerability 4 — Transaction Replay Attack (Ledger Layer!)

- **Where the flaw lives:** **NOT in ECDSA or EdDSA at all!** It lives in the **blockchain validation layer** (`blockchain/chain.py`) whenever the chain checks *signature validity* without tracking *which transactions were already executed*.
- **Why it hits BOTH ECDSA and EdDSA equally:** A digital signature proves *"Alice signed these exact bytes (`tx.to_bytes()`)."* It carries **zero memory of time or past blocks**.
- **How the attacker exploits it:**
  1. Alice legitimately signs one tx: `Alice -> Bob, amount=30.0, account_nonce=0`.
  2. Block 1 mines it (`Alice: 100 -> 70`, `Bob: 0 -> 30`).
  3. Attacker copies the exact signed bytes and submits them again for Block 2 and Block 3.
  4. If `enforce_nonces=False`, all 3 blocks pass signature verification and Alice loses **90.0** (`100 -> 10`) from a single signature!
- **Where it is in your code:** [`run_replay_attack()` in `attacks/replay_attack.py`](replay_attack.py) (proves it works and is fixed identically for both `EdDSA` and `ECDSA`).
- **Countermeasure (Per-sender `account_nonce`):**
  - `expected_nonces[Alice]` starts at `0`, increments to `1` after Block 1.
  - Replaying the old tx (`nonce=0`) fails the nonce check (`expected 1, got 0`).
  - Editing `account_nonce` to `1` without Alice's private key changes `tx.to_bytes()`, causing signature verification to return `False`.
  - *(Real-world cross-chain extension: Ethereum's **EIP-155** also signs `chain_id` so transactions cannot be replayed across forks/testnets.)*

---

### Vulnerability 5 — Side-Channel Leaks & Small-Subgroup Torsion Attacks

- **Side-channel attacks (implementation layer):** Instead of breaking the math, an attacker measures execution time, CPU cache activity, or power draw while `sign()` runs to deduce secret bits of `d`/`a` or `k`/`r` (which then feed straight into Vulnerability 2!).
  - **Naive Weierstrass ECDSA weak spot:** `point_add` must branch (`if P == O`, `if P == -Q`, `if P == Q`) and variable-length scalars skip leading zeros—different paths take different times.
  - **Ed25519 strength:** Unified complete addition removes group-law special-case branches, and clamping (`h[31] |= 64`) fixes scalar `a` to always be exactly 255 bits.
  - **Honest pure-Python caveat:** Pure Python big-integers and `if nibble:` window checks are **not** hardware constant-time. Production systems must rely on audited C libraries (`libsodium` / `PyNaCl`, `libsecp256k1`, `OpenSSL`).
- **Small-subgroup attacks (Ed25519 cofactor $h = 8$):**
  - Because `Ed25519` has $8L$ points, there exist 8 torsion points $T$ with $8 \cdot T = \mathcal{O}$. If a scalar were not a multiple of 8, multiplying a malicious torsion point could leak `scalar mod 8`.
  - Clamping (`h[0] &= 248`) forces `a % 8 == 0`, so $a \cdot T = \mathcal{O}$ always—zero leakage. (`secp256k1` has cofactor $h = 1$, so it has no torsion subgroup to begin with.)

---

## Part 5 — Full Transaction Lifecycle Map (Where Each Attack Plugs In)

```text
  [1] Transaction(sender, recipient, amount, account_nonce, timestamp, scheme_type)
        │
        ├── tx.to_bytes()   (JSON WITHOUT signature — locked by the signature)
        │         ▲
        │         └── If attacker edits account_nonce or amount here -> sig FAILS!
        ▼
  [2] tx.sign(private_key, scheme)
        │
        ├── [VULN 1] Reused ECDSA nonce k       --> attacks/ecdsa_nonce_reuse.py (1A)
        ├── [VULN 2] Biased / weak-PRNG nonce k --> attacks/ecdsa_nonce_reuse.py (1B)
        ├── [VULN 5] Timing / branch side-channels (leaks bits of k or d)
        ▼
  [3] Signed Transaction (now holds 64-byte signature)
        │
        ├── [VULN 3] Flip ECDSA (r, s) -> (r, N-s) --> attacks/ecdsa_malleability.py
        │             (no privkey needed! changes txid & Merkle root!)
        ▼
  [4] MerkleTree: leaf = SHA-256(tx.to_full_bytes())   (INCLUDES signature!)
        ▼
  [5] Block.mine_block(difficulty)   (increments public pow_nonce)
        ▼
  [6] DualSchemeBlockchain.add_block() / validate_chain()
        ├── Checks PoW, prev_hash, merkle_root  (Adem's Blockchain)
        ├── Routes signature to ECDSA or EdDSA  (enforces low-s / S < L)
        └── Checks expected_nonces[sender]
                  ▲
                  └── [VULN 4] Rebroadcast old valid tx --> attacks/replay_attack.py
                               (hits BOTH ECDSA & EdDSA if enforce_nonces=False!)
```

### Quick Commands to Watch Each Vulnerability Live

```powershell
python attacks/ecdsa_nonce_reuse.py    # Vulnerabilities 1 & 2 (plus RFC 6979/8032 fix)
python attacks/ecdsa_malleability.py   # Vulnerability 3 (plus low-s fix & EdDSA contrast)
python attacks/replay_attack.py        # Vulnerability 4 (EdDSA & ECDSA, off vs on)
python tests/test_attacks.py           # Automated pass/fail suite for all of the above
python main.py                         # Interactive oral defense demo menu
```

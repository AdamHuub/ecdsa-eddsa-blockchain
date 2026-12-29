# Blockchain with Dual-Scheme Digital Signatures: ECDSA (`secp256k1`) and EdDSA (`Ed25519`)

**Module:** ARMO (Arithmétique Modulaire) — Master 1 SSI (Sécurité des Systèmes d'Information)  
**Supervisor:** Dr. Djamila Dahmani  
**Project Authors:**
- **Benzaid Akram** (`akram`) — Finite Fields, `secp256k1` Curve Arithmetic & ECDSA (RFC 6979)
- **Hadjmoussa Adlane** (`adlane`) — Twisted Edwards `Ed25519` Curve Arithmetic & EdDSA (RFC 8032)
- **Djini Adem** (`adem` / `main`) — Minimal Blockchain Architecture (`Transaction`, `MerkleTree`, `Block`, `Blockchain`)
- **Mokdad Abdellah Yasser** (`yasser`) — Security Attacks, Countermeasures, System Integration & CLI Demo Lead

**Repository:** `https://github.com/AdamHuub/ecdsa-eddsa-blockchain`  
**Unified Final Report Version:** Complete Consolidated Deliverable (Phases A–E)

---

## Abstract

Modern public blockchains depend on two foundational cryptographic pillars: collision-resistant hash functions (for block chaining, Merkle trees, and Proof of Work) and elliptic-curve digital signatures (for transaction authentication, integrity, and non-repudiation). While pioneering networks such as Bitcoin and Ethereum adopted **ECDSA** over the short Weierstrass curve **`secp256k1`**, newer ecosystems such as Solana, Cardano, and Stellar standardized on **EdDSA** over the Twisted Edwards curve **`Ed25519`**.

This report presents the complete mathematical study, from-scratch pure-Python implementation, blockchain integration, live security exploitation, and experimental performance evaluation of a **minimal dual-scheme blockchain** supporting both ECDSA (`secp256k1`, RFC 6979) and EdDSA (`Ed25519`, RFC 8032) transactions side by side within the same ledger. Every cryptographic primitive—from prime finite field inversion and elliptic curve group laws to deterministic nonce derivation and compressed point serialization—was implemented from first principles without external cryptographic dependencies, then validated against official RFC 6979 and RFC 8032 Section 7.1 test vectors and cross-verified against production reference libraries (`python-ecdsa`, `cryptography`/OpenSSL, and `PyNaCl`/libsodium).

On top of this cryptographic layer, we construct a dual-scheme blockchain featuring deterministic JSON transaction serialization, SHA-256 binary Merkle trees, Proof-of-Work block mining, full chain validation, and a Linux-style interactive CLI console (`main.py`) built for live oral defense demonstrations. We then execute three concrete exploit families against the system—ECDSA nonce reuse and biased/weak-PRNG private-key recovery, ECDSA $(r, n-s)$ signature malleability with `txid`/Merkle-root mutation, and protocol-layer transaction replay attacks—proving both how each attack succeeds in unprotected configurations and how RFC 6979/8032 deterministic nonces, BIP-62/146 canonical `low-s` enforcement, and per-sender incrementing `account_nonce` counters defeat them. Finally, comprehensive benchmarks across six implementations and 50/100/500-transaction blocks quantify latency, byte overhead, Proof-of-Work scaling, and throughput, isolating the impact of coordinate representations (extended projective + 4-bit base table + Shamir's trick vs. affine coordinates) from Ed25519's intrinsic C-level performance advantage (**3.65×–4.0× faster verification** and **11.4×–13.3× faster signing** than OpenSSL `secp256k1`).

---

## Table of Contents

1. [Introduction, Context & System Architecture](#1-introduction-context--system-architecture)
2. [Mathematical Foundations — Finite Fields, Elliptic Curves & ECDLP Hardness](#2-mathematical-foundations--finite-fields-elliptic-curves--ecdlp-hardness)
3. [Cryptographic Layer A — ECDSA on `secp256k1` & RFC 6979 (Benzaid Akram)](#3-cryptographic-layer-a--ecdsa-on-secp256k1--rfc-6979-benzaid-akram)
4. [Cryptographic Layer B — Twisted Edwards Curves & EdDSA on `Ed25519` (Hadjmoussa Adlane)](#4-cryptographic-layer-b--twisted-edwards-curves--eddsa-on-ed25519-hadjmoussa-adlane)
5. [Minimal Dual-Scheme Blockchain Architecture & Integration (Djini Adem & Integration Lead)](#5-minimal-dual-scheme-blockchain-architecture--integration-djini-adem--integration-lead)
6. [Security Analysis — Live Exploits, Countermeasures & EdDSA Resistance (Mokdad Abdellah Yasser)](#6-security-analysis--live-exploits-countermeasures--eddsa-resistance-mokdad-abdellah-yasser)
7. [Experimental Evaluation & Performance Benchmarks (Phase E)](#7-experimental-evaluation--performance-benchmarks-phase-e)
8. [Critical Comparison (ECDSA vs. EdDSA), Limitations & Conclusion](#8-critical-comparison-ecdsa-vs-eddsa-limitations--conclusion)
9. [Appendix A — Verification Transcripts, CLI Guide & Oral Defense Q&A](#9-appendix-a--verification-transcripts-cli-guide--oral-defense-qa)

---

## 1. Introduction, Context & System Architecture

### 1.1 Context and Motivation

A blockchain is an append-only distributed ledger whose tamper-evidence and authorization guarantees rest on two modular cryptographic mechanisms:

1. **Cryptographic Hash Functions (SHA-256 / SHA-512):** Bind every transaction into a binary Merkle tree whose root is embedded inside the block header, link every block irreversibly to its predecessor via `prev_hash`, and power the Proof-of-Work (PoW) consensus puzzle.
2. **Elliptic-Curve Digital Signatures (ECDSA / EdDSA):** Authenticate transaction authorship (the sender's public key acts as their identity) and provide integrity and non-repudiation over the transaction payload.

Although **ECDSA on `secp256k1`** (adopted by Bitcoin, Ethereum, and Litecoin) and **EdDSA on `Ed25519`** (adopted by Solana, Cardano, Stellar, and Polkadot) deliver comparable classical security (~128 bits against Elliptic Curve Discrete Logarithm attacks), their algebraic structure, engineering ergonomics, failure modes, and runtime performance differ substantially. Designing a single minimal blockchain capable of accepting, routing, and validating **both signature schemes simultaneously** allows a rigorous, apples-to-apples comparison across theory, code complexity, attack surface, and empirical throughput.

### 1.2 Project Objectives and Team Division

Following Dr. Djamila Dahmani's specification (`Description du Projet M1SSI.pdf`), the project is structured into five progressive phases distributed across four team members working on dedicated Git branches:

| Member | Git Branch | Owned Modules | Project Phases & Responsibilities |
| :--- | :--- | :--- | :--- |
| **Benzaid Akram** | `akram` | `crypto/secp256k1_curve.py`, `crypto/ecdsa.py`, `tests/test_rfc6979.py` | **Phases A & B (ECDSA):** Finite field $\mathbb{F}_p$, `secp256k1` Weierstrass group law, double-and-add, RFC 6979 deterministic nonce, ECDSA proof & reference validation |
| **Hadjmoussa Adlane** | `adlane` | `crypto/ed25519_curve.py`, `crypto/eddsa.py`, `tests/test_rfc8032.py` | **Phases A & B (EdDSA):** Twisted Edwards `Ed25519` complete/unified arithmetic, extended projective + base table + Shamir optimizations, RFC 8032 clamping/signing/vectors, ECDLP & cofactor theory |
| **Djini Adem** | `adem` / `main` | `blockchain/transaction.py`, `blockchain/merkle.py`, `blockchain/block.py`, `blockchain/chain.py` | **Phases C & E (Blockchain & Benchmarks):** Dual-scheme transaction serialization, SHA-256 Merkle tree, PoW block mining, chain validator, and benchmark methodology |
| **Mokdad Abdellah Yasser** | `yasser` | `attacks/helpers.py`, `attacks/ecdsa_nonce_reuse.py`, `attacks/ecdsa_malleability.py`, `attacks/replay_attack.py`, `tests/test_attacks.py`, `main.py` | **Phase D (Security & Integration Lead):** Live attacks 1A/1B/2/3 + countermeasures, `DualSchemeBlockchain` integration wrapper, automated attack suite, Linux-style oral defense CLI, and consolidated reporting |

### 1.3 Shared Cryptographic Interface (`crypto/base.py`)

To decouple cryptographic implementation from the blockchain and security layers—allowing all four members to develop in parallel without blocking—the team established a minimal abstract base class in [`crypto/base.py`](../crypto/base.py):

```python
from abc import ABC, abstractmethod
from typing import Tuple

class SignatureScheme(ABC):
    """Shared interface for both ECDSA (secp256k1) and EdDSA (Ed25519)."""

    name: str  # "ECDSA" or "EdDSA"

    @abstractmethod
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Return (private_key_bytes, public_key_bytes)."""

    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Sign raw message bytes and return signature bytes."""

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Return True if signature is valid for (public_key, message), else False."""
```

Because both `ECDSAScheme` and `EdDSAScheme` inherit from `SignatureScheme` and operate strictly on raw `bytes`, `Transaction.sign()` and `Transaction.verify()` remain completely scheme-agnostic: routing is performed dynamically via `tx.scheme_type` (`"ECDSA"` or `"EdDSA"`).

### 1.4 Overall System Architecture

```mermaid
flowchart TD
    BASE["crypto/base.py<br/>SignatureScheme (ABC)<br/>generate_keypair · sign · verify"]

    subgraph CRYPTO["Layer 1 — Cryptographic Layer (Pure Python, From Scratch)"]
        EC["Akram (akram)<br/>secp256k1_curve.py + ecdsa.py<br/>Weierstrass + RFC 6979"]
        ED["Adlane (adlane)<br/>ed25519_curve.py + eddsa.py<br/>Twisted Edwards + RFC 8032"]
    end

    subgraph CHAIN["Layer 2 — Minimal Blockchain Layer (Adem)"]
        TX["blockchain/transaction.py<br/>Transaction + to_bytes()"]
        MT["blockchain/merkle.py<br/>SHA-256 Binary MerkleTree"]
        BLK["blockchain/block.py<br/>Block Header + PoW Mining"]
        CH["blockchain/chain.py<br/>Blockchain Validator"]
    end

    subgraph SEC["Layer 3 — Security Lab, Integration & CLI (Yasser)"]
        HELP["attacks/helpers.py<br/>DualSchemeBlockchain + ECDSA Toggles"]
        ATK["attacks/*.py<br/>Nonce Reuse · Biased · Malleability · Replay"]
        CLI["main.py<br/>Linux-Style Interactive Oral Defense Console"]
        TESTS["tests/*.py<br/>RFC 6979 · RFC 8032 · Attack Suite"]
    end

    BASE --> EC & ED
    EC & ED --> TX
    TX --> MT --> BLK --> CH
    CH --> HELP
    EC & ED --> HELP
    HELP --> ATK & CLI & TESTS
```

---

## 2. Mathematical Foundations — Finite Fields, Elliptic Curves & ECDLP Hardness

### 2.1 Prime Finite Fields $\mathbb{F}_p$ and Modular Arithmetic

Both `secp256k1` and `Ed25519` are defined over a **prime finite field** $\mathbb{F}_p = \mathbb{Z}/p\mathbb{Z} = \{0, 1, \dots, p - 1\}$ where $p$ is a large prime number ($\approx 2^{256}$ or $2^{255}$). Because $p$ is prime, every nonzero element $x \in \mathbb{F}_p^*$ admits a unique multiplicative inverse $x^{-1} \bmod p$ satisfying $x \cdot x^{-1} \equiv 1 \pmod p$.

- **Modular Multiplicative Inverse (`mod_inv`):** Computed in $O(\log p)$ time via the Extended Euclidean Algorithm (`pow(x, -1, p)` in Python 3.8+, which avoids the $O(\log p)$ modular multiplications of Fermat's Little Theorem $x^{p-2} \bmod p$). Attempting to invert $0 \pmod p$ raises `ZeroDivisionError`.
- **Quadratic Residues and the Legendre Symbol:** An element $u \in \mathbb{F}_p^*$ is a *quadratic residue* (square) if there exists $r \in \mathbb{F}_p$ with $r^2 \equiv u \pmod p$. Euler's criterion characterizes this via the Legendre symbol:
  $$\left(\frac{u}{p}\right) \equiv u^{(p-1)/2} \pmod p \in \{+1, -1\}$$
  where $+1$ indicates a square and $-1$ a non-square.
- **Modular Square Roots for Point Decompression:** Both primes were deliberately engineered to make square root extraction (needed to recover the omitted coordinate during point decompression) fast without full Tonelli–Shanks:
  - For **`secp256k1`**, $p = 2^{256} - 2^{32} - 977 \equiv 3 \pmod 4$. Therefore $(p+1)/4$ is an integer, and for any quadratic residue $u$:
    $$r = u^{(p+1)/4} \bmod p \implies r^2 = u^{(p+1)/2} = u \cdot u^{(p-1)/2} \equiv u \cdot 1 \equiv u \pmod p$$
  - For **`Ed25519`**, $p = 2^{255} - 19 \equiv 5 \pmod 8$. Here $-1$ is a quadratic residue with explicit root $\sqrt{-1} \equiv 2^{(p-1)/4} \pmod p$. Computing the single candidate $x_0 = u^{(p+3)/8} \bmod p$ yields either $x_0^2 \equiv u \pmod p$ directly or $x_0^2 \equiv -u \pmod p$, in which case $x = x_0 \cdot \sqrt{-1} \bmod p$ satisfies $x^2 \equiv u \pmod p$.

### 2.2 Two Elliptic Curve Families: Short Weierstrass vs. Twisted Edwards

An elliptic curve over $\mathbb{F}_p$ is an algebraic curve endowed with a commutative (abelian) group law $(E(\mathbb{F}_p), +)$. This project contrasts two major canonical models:

| Geometric Property | Short Weierstrass (`secp256k1`) | Twisted Edwards (`Ed25519`) |
| :--- | :--- | :--- |
| **Affine Equation** | $y^2 \equiv x^3 + ax + b \pmod p$ ($a=0, b=7$) | $ax^2 + y^2 \equiv 1 + dx^2y^2 \pmod p$ ($a=-1$) |
| **Neutral Element $\mathcal{O}$** | Abstract point at infinity (`(None, None)`) | Concrete affine curve point $(0, 1)$ |
| **Additive Inverse $-P$** | Reflection across x-axis: $(x, -y \bmod p)$ | Reflection across y-axis: $(-x \bmod p, y)$ |
| **Group Order $\#E(\mathbb{F}_p)$** | Prime $N$ (cofactor $h = 1$) | $8 \cdot L$ where $L$ is a 253-bit prime (cofactor $h = 8$) |
| **Addition Law** | Separate secant ($P \neq Q$), tangent ($P = Q$), inverse, and identity branches | **Unified and complete** — single exception-free rational formula |

### 2.3 Elliptic Curve Discrete Logarithm Problem (ECDLP) Hardness

The security of both ECDSA and EdDSA reduces to the intractability of the **Elliptic Curve Discrete Logarithm Problem (ECDLP)**:

> Given a cyclic subgroup $\langle G \rangle \subseteq E(\mathbb{F}_p)$ of large prime order $q$ ($q = N \approx 2^{256}$ for `secp256k1`, $q = L \approx 2^{252.5}$ for `Ed25519`) and a public key point $Q = d \cdot G$, recover the unique secret scalar $d \in \{1, \dots, q - 1\}$.

While forward scalar multiplication $d \cdot G$ runs in $O(\log q)$ group operations via double-and-add (at most ~256 doublings and additions), reversing it has **no known sub-exponential classical algorithm** (unlike integer factorization for RSA or index calculus for $\mathbb{F}_p^*$ Diffie–Hellman). The best classical attacks are generic group algorithms:

| Algorithm | Time Complexity | Memory Complexity | Ops on `Ed25519` ($L \approx 2^{252.5}$) | Ops on `secp256k1` ($N \approx 2^{256}$) | Practical Feasibility |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Brute Force** | $O(q)$ | $O(1)$ | $\approx 2^{252}$ additions | $\approx 2^{256}$ additions | Completely infeasible |
| **Baby-Step Giant-Step (BSGS)** | $O(\sqrt{q})$ | $O(\sqrt{q})$ | $\approx 2^{126.3}$ time & RAM | $\approx 2^{128}$ time & RAM | Infeasible (exceeds planetary memory) |
| **Pollard's $\rho$ (Rho)** | $O(\sqrt{q})$ | $O(1)$ | $\approx \sqrt{\pi L/2} \approx 2^{126}$ | $\approx \sqrt{\pi N/2} \approx 2^{128}$ | Best classical attack; ~126–128-bit security |

1. **Shanks' Baby-Step Giant-Step (BSGS):** Sets $m = \lceil \sqrt{q} \rceil$ and expresses the secret key as $d = i \cdot m + j$ ($0 \le i, j < m$). It precomputes and stores a hash table of $m$ *baby steps* $j \cdot G$, then iterates *giant steps* $Q - i(mG)$ until a match occurs. This cuts time to $O(\sqrt{q})$ at the prohibitive cost of $O(\sqrt{q})$ memory.
2. **Pollard's $\rho$ Algorithm:** Defines a deterministic pseudo-random walk on $\langle G \rangle$ maintaining representations $X_t = u_t G + v_t Q$, and applies Floyd's or Brent's cycle detection to find a collision $u_1 G + v_1 Q = u_2 G + v_2 Q$. Whenever $v_1 \not\equiv v_2 \pmod q$, the private key is recovered as:
   $$d \equiv (u_1 - u_2)(v_2 - v_1)^{-1} \pmod q$$
   By the birthday paradox, a collision occurs after $\approx \sqrt{\pi q / 2}$ steps using only **$O(1)$ memory**, and the algorithm parallelizes linearly across hardware via distinguished points.

Because $\sim 2^{126}\text{–}2^{128}$ elliptic-curve operations remain far beyond global classical computing capability, both curves achieve **~128-bit classical security** with **32–33 byte public keys**, whereas achieving equivalent 128-bit classical security in RSA requires **3072-bit (384-byte)** keys.

---

## 3. Cryptographic Layer A — ECDSA on `secp256k1` & RFC 6979 (Benzaid Akram)

*This chapter consolidates Benzaid Akram's individual contribution (branch `akram`), covering `crypto/secp256k1_curve.py`, `crypto/ecdsa.py`, `tests/test_rfc6979.py`, and his technical report.*

### 3.1 Scope and Module Overview

Akram's module implements the entire ECDSA cryptographic stack over `secp256k1` in pure Python with zero external cryptographic dependencies for the mathematical and protocol layers, adhering to `SignatureScheme` from `crypto/base.py`:

| File | Primary Responsibility |
| :--- | :--- |
| [`crypto/secp256k1_curve.py`](../crypto/secp256k1_curve.py) | Finite field $\mathbb{F}_P$ arithmetic, official `secp256k1` domain parameters, short Weierstrass group law, double-and-add scalar multiplication, 33-byte compressed and 65-byte uncompressed point encoding/decoding |
| [`crypto/ecdsa.py`](../crypto/ecdsa.py) | RFC 6979 deterministic nonce derivation (HMAC-SHA256) and `ECDSAScheme(SignatureScheme)` (`derive_public_key`, `generate_keypair`, `sign`, `verify`) |
| [`tests/test_rfc6979.py`](../tests/test_rfc6979.py) | Unit tests for curve axioms and serialization, official RFC 6979 `"Satoshi Nakamoto"` reference vector validation, negative/malleability tests, and live cross-checks against `python-ecdsa` and `cryptography` (OpenSSL) |

### 3.2 Domain Parameters of `secp256k1`

The Koblitz curve `secp256k1` (SEC 2 standard) is defined over $\mathbb{F}_P$ by the short Weierstrass equation:

$$E(\mathbb{F}_P) : \quad y^2 \equiv x^3 + 7 \pmod P \qquad (a = 0,\; b = 7)$$

- **Field prime $P$:**
  $$P = 2^{256} - 2^{32} - 977 = \texttt{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F}$$
  Because $P \equiv 3 \pmod 4$, modular square roots during point decompression reduce to a single exponentiation $y = (y^2)^{(P+1)/4} \bmod P$.
- **Base point (generator) $G = (G_x, G_y)$:**
  - $G_x = \texttt{0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798}$
  - $G_y = \texttt{0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8}$
- **Prime subgroup order $N$ (distinct from $P$):**
  $$N = \texttt{0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141}$$
- **Cofactor:** $h = 1$, meaning every curve point other than $\mathcal{O}$ has prime order $N$ and there are no small-order torsion subgroups.

### 3.3 Group Law, Special Cases, and Scalar Multiplication

Augmented with the point at infinity $\mathcal{O}$ (represented by `IDENTITY = (None, None)`), $E(\mathbb{F}_P)$ forms an abelian group under chord-and-tangent addition, which requires **four explicit branching cases** in affine coordinates:

1. **Identity element:** $P + \mathcal{O} = \mathcal{O} + P = P$ for all $P \in E(\mathbb{F}_P)$.
2. **Additive inverse:** For $P = (x, y)$, its inverse is $-P = (x, -y \bmod P)$, satisfying $P + (-P) = \mathcal{O}$ (vertical line intersecting at infinity).
3. **Point doubling ($2P$):** If $P = (x_1, y_1) \neq \mathcal{O}$ and $y_1 \not\equiv 0 \pmod P$, the tangent slope is:
   $$\lambda = (3x_1^2 + a) \cdot (2y_1)^{-1} \bmod P, \qquad x_3 = (\lambda^2 - 2x_1) \bmod P, \qquad y_3 = (\lambda(x_1 - x_3) - y_1) \bmod P$$
   (If $y_1 \equiv 0 \pmod P$, the tangent is vertical and $2P = \mathcal{O}$.)
4. **Point addition ($P + Q$, $x_1 \not\equiv x_2 \pmod P$):** The secant slope is:
   $$\lambda = (y_2 - y_1) \cdot (x_2 - x_1)^{-1} \bmod P, \qquad x_3 = (\lambda^2 - x_1 - x_2) \bmod P, \qquad y_3 = (\lambda(x_1 - x_3) - y_1) \bmod P$$
5. **Double-and-Add Scalar Multiplication ($k \cdot P$):** Reduces $k \bmod N$ and scans the binary representation of $k$ bit-by-bit in $O(\log_2 k)$ steps (at most 256 doublings and additions).

> **Integration Bugfix Note (Branch `yasser`, commit `93c3dff`):** During cross-module integration testing, we discovered a subtle bug in `scalar_mult(k, point)` for negative scalars (`k < 0`): the original code negated the x-coordinate `(-point[0] % P, point[1] % P)` (the Twisted Edwards negation rule) instead of the Weierstrass inverse `(point[0] % P, (-point[1]) % P)`. While standard ECDSA signing/verification only passes positive scalars $k, u_1, u_2 \in [1, N-1]$, any caller invoking `scalar_mult(-1, G)` received an off-curve point. This 1-line fix was patched and verified (`is_on_curve(scalar_mult(-1, G)) == True`, `point_add(G, scalar_mult(-1, G)) is IDENTITY`, `scalar_mult(-2, G) == scalar_mult(N - 2, G)`) on branch `yasser` and flagged for upstream sync to `akram`/`main`.

### 3.4 ECDSA Algorithm and Mathematical Proof of Correctness

- **Key Generation:** Sample a cryptographically secure random integer $d \in [1, N - 1]$ (32 bytes via `secrets.token_bytes(32)`). Compute the public key $Q = d \cdot G$, serialized in 33-byte compressed SEC 1 format (`0x02` if $Q_y$ is even, `0x03` if $Q_y$ is odd, followed by 32-byte big-endian $Q_x$).
- **Signing (`sign(priv, msg)`):**
  1. Compute $h_1 = \text{SHA-256}(m)$ and $z = \text{bits2int}(h_1, |N|)$.
  2. Derive deterministic ephemeral nonce $k \in [1, N - 1]$ via RFC 6979.
  3. Compute curve point $R = k \cdot G = (x_R, y_R)$ and set $r = x_R \bmod N$.
  4. Compute $s = k^{-1}(z + r \cdot d) \bmod N$. Reject if $r = 0$ or $s = 0$.
  5. Return raw 64-byte signature $r \parallel s$ (each 32 bytes big-endian).
- **Verification (`verify(pub, msg, sig)`):**
  1. Decode public key $Q$ (reject if invalid or off-curve) and verify $r, s \in [1, N - 1]$.
  2. Compute $z = \text{bits2int}(\text{SHA-256}(m), |N|)$ and $w = s^{-1} \bmod N$.
  3. Compute $u_1 = z \cdot w \bmod N$ and $u_2 = r \cdot w \bmod N$.
  4. Compute $P = u_1 \cdot G + u_2 \cdot Q$. Accept if and only if $P \neq \mathcal{O}$ and $x_P \bmod N = r$.

**Proof of Correctness:** Assume $(r, s)$ was honestly generated from private key $d$ (with $Q = d \cdot G$) and nonce $k$ (with $R = k \cdot G$). Expanding $P = u_1 \cdot G + u_2 \cdot Q$:

$$\begin{aligned}
u_1 \cdot G + u_2 \cdot Q &= (z \cdot w) \cdot G + (r \cdot w) \cdot (d \cdot G) \\
&= w \cdot (z + r \cdot d) \cdot G \\
&= s^{-1} \cdot (z + r \cdot d) \cdot G
\end{aligned}$$

Since $s \equiv k^{-1}(z + r \cdot d) \pmod N$, taking inverses modulo $N$ gives $s^{-1} \equiv k \cdot (z + r \cdot d)^{-1} \pmod N$. Substituting into the group equation (where scalar reduction modulo $N$ preserves equality because $N \cdot G = \mathcal{O}$):

$$u_1 \cdot G + u_2 \cdot Q = k \cdot (z + r \cdot d)^{-1} \cdot (z + r \cdot d) \cdot G = k \cdot G = R$$

Therefore $P = R \neq \mathcal{O}$, and its x-coordinate satisfies $x_P \bmod N = x_R \bmod N = r$. $\blacksquare$

### 3.5 Deterministic Nonce Generation (RFC 6979)

In classical randomized ECDSA, reusing $k$ across two distinct messages allows immediate private-key recovery (demonstrated live in Chapter 6). **RFC 6979** eliminates runtime randomness by deriving $k$ deterministically from the private key $x = \text{int2octets}(d)$ and reduced message hash $h_1 = \text{bits2octets}(\text{SHA-256}(m))$ using an HMAC-SHA256 DRBG state machine:

1. Initialize $V = \texttt{0x01}^{32}$ and $K = \texttt{0x00}^{32}$.
2. Update $K \leftarrow \text{HMAC}(K,\, V \parallel \texttt{0x00} \parallel x \parallel h_1)$, then $V \leftarrow \text{HMAC}(K, V)$.
3. Update $K \leftarrow \text{HMAC}(K,\, V \parallel \texttt{0x01} \parallel x \parallel h_1)$, then $V \leftarrow \text{HMAC}(K, V)$.
4. Loop: compute $V \leftarrow \text{HMAC}(K, V)$ and $k_{\text{cand}} = \text{bits2int}(V, 256)$. Return $k_{\text{cand}}$ if $1 \le k_{\text{cand}} < N$; otherwise re-seed $K \leftarrow \text{HMAC}(K,\, V \parallel \texttt{0x00})$, $V \leftarrow \text{HMAC}(K, V)$ and repeat.

### 3.6 Implementation Architecture Tables

#### Module `crypto/secp256k1_curve.py`

| Function | Technical Description |
| :--- | :--- |
| `mod_inv(value)` | Computes multiplicative inverse modulo $P$ via `pow(value, -1, P)`; raises `ZeroDivisionError` if `value % P == 0`. |
| `is_on_curve(point)` | Returns `True` for `IDENTITY`; otherwise checks integers $(x, y)$ satisfy $y^2 - x^3 - ax - b \equiv 0 \pmod P$. |
| `point_double(point)` | Computes $2P$ via tangent slope; returns `IDENTITY` if `point is IDENTITY` or $y_1 \equiv 0 \pmod P$. |
| `point_add(p1, p2)` | Handles `IDENTITY` operands, opposite points (`IDENTITY`), delegates `p1 == p2` to `point_double`, else applies secant law. |
| `scalar_mult(k, point)` | Handles negative $k$ via point inversion, reduces $k \bmod N$, and runs $O(\log_2 k)$ double-and-add loop. |
| `encode_point(point, compressed)` | Rejects `IDENTITY` and off-curve points; produces 33 bytes (`0x02/0x03 \|\| x`) if compressed, or 65 bytes (`0x04 \|\| x \|\| y`). |
| `decode_point(data)` | Validates length and prefix; for compressed points recovers $y = (y^2)^{(P+1)/4} \bmod P$, matches parity bit, and verifies `is_on_curve`. |

#### Module `crypto/ecdsa.py`

| Function / Method | Technical Description |
| :--- | :--- |
| `bits2int(data, qlen)` | Converts big-endian bytes to an integer truncated to its leftmost `qlen` bits (RFC 6979 §2.3.2). |
| `int2octets(value)` | Serializes a non-negative integer into 32 big-endian bytes. |
| `bits2octets(data)` | Reduces a digest modulo $N$ and encodes it as 32 big-endian bytes. |
| `rfc6979_nonce(priv, hash)` | Executes RFC 6979 HMAC-SHA256 initialization and rejection loop to produce deterministic $k \in [1, N-1]$. |
| `ECDSAScheme.derive_public_key(priv)` | Validates 32-byte length and $d \in [1, N-1]$, then returns compressed 33-byte $Q = d \cdot G$. |
| `ECDSAScheme.generate_keypair()` | Samples 32 bytes via `secrets.token_bytes(32)` until $1 \le d < N$ and returns `(priv, pub)`. |
| `ECDSAScheme.sign(priv, message)` | Hashes message with SHA-256, derives RFC 6979 $k$, computes $(r, s)$, rejects $r=0$ or $s=0$, returns 64-byte $r \parallel s$. |
| `ECDSAScheme.verify(pub, message, sig)` | Validates types/lengths, decodes `pub`, verifies $r, s \in [1, N-1]$, computes $P = u_1 G + u_2 Q$, checks $P \neq \mathcal{O}$ and $x_P \bmod N = r$. |

### 3.7 Validation, Reference Cross-Check & High-S Design Note

Running `python tests/test_rfc6979.py` validates four test groups:
1. **`test_curve_group_law_and_serialization`:** Verifies `is_on_curve(G)`, `G + (-G) is IDENTITY`, `N * G is IDENTITY`, doubling vs. `scalar_mult(2, G)`, 33-byte and 65-byte round-trip encoding, and rejection of out-of-field encodings.
2. **`test_rfc6979_vectors_and_nonce_properties`:** Verifies exact deterministic nonce $k$ and signature match on the known `secp256k1` RFC 6979 vector ($d = 1$, `msg = b"Satoshi Nakamoto"`, compressed pubkey `0279be66...f81798`, $r = \texttt{934b1ea1...210ee3d8}$).
3. **`test_ecdsa_scheme_roundtrip_and_rejections`:** Confirms `SignatureScheme` compliance, deterministic signing, byte sizes (32 / 33 / 64 B), and rejection of altered messages, wrong public keys, bit-flipped signatures, $r, s \notin [1, N-1]$, and invalid lengths.
4. **`test_reference_libraries_cross_check`:** Verified live on our environment (`[PASS] Cross-checked against 2 reference library(ies)`), confirming exact public key match and mutual signature verification with both **`python-ecdsa` (0.19.2)** and **`cryptography` (51.0.1 / OpenSSL)** via DER encoding.

**Deliberate High-$s$ Behavior for Attack 2:** `ECDSAScheme.sign()` intentionally does *not* enforce BIP-62 `low-s` normalization ($s \le \lfloor N/2 \rfloor$) by default. For the `"Satoshi Nakamoto"` vector, raw RFC 6979 produces the high-$s$ value $N - s_{\text{low}}$, and `test_rfc6979.py` explicitly verifies that *both* `(r, high_s)` and `(r, low_s)` return `True` under unpatched `verify()`. This faithfully preserves the exact ECDSA malleability vulnerability later exploited and remediated with `enforce_low_s=True` in Chapter 6.

---

## 4. Cryptographic Layer B — Twisted Edwards Curves & EdDSA on `Ed25519` (Hadjmoussa Adlane)

*This chapter consolidates Hadjmoussa Adlane's individual contribution (branch `adlane`), covering `crypto/ed25519_curve.py`, `crypto/eddsa.py`, `tests/test_rfc8032.py`, and his theoretical study and diagrams.*

### 4.1 Twisted Edwards Curve Theory (`Ed25519`)

Ed25519 operates over the prime field $\mathbb{F}_p$ with:

$$p = 2^{255} - 19$$

Bernstein et al. selected $p = 2^{255} - 19$ for two decisive algebraic properties:
1. **Ultra-fast modular reduction:** Because $2^{255} \equiv 19 \pmod p$, reducing a 512-bit product in 64-bit hardware requires only multiplying the high half by $19$ and adding it to the low half.
2. **Congruence $p \equiv 5 \pmod 8$:** Guarantees $-1$ is a quadratic residue ($\sqrt{-1} \equiv 2^{(p-1)/4} \pmod p$), enabling deterministic square-root extraction in a single exponentiation $x_0 = u^{(p+3)/8} \bmod p$ plus an optional multiplication by $\sqrt{-1}$.

The RFC 8032 **Twisted Edwards curve equation** fixes $a = -1 \equiv p - 1 \pmod p$ and $d = -121665 \cdot 121666^{-1} \bmod p$:

$$-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$$

- **Identity (neutral) element:** Concrete affine point $\mathcal{O} = (0, 1)$, since $-0^2 + 1^2 = 1 = 1 + 0$.
- **Point inverse:** For $P = (x, y)$, $-P = (-x \bmod p, y)$, since $(-x)^2 = x^2$.
- **Official Base Point $B = (B_x, B_y)$:** $B_y = 4 \cdot 5^{-1} \bmod p$, and $B_x$ is the even positive root satisfying the curve equation (`encode_point(B)` = `58666666...66666666`).

### 4.2 Completeness Theorem: Unified & Exception-Free Addition

Given any two curve points $P_1 = (x_1, y_1)$ and $P_2 = (x_2, y_2)$, the Twisted Edwards addition law is:

$$x_3 \equiv \frac{x_1 y_2 + y_1 x_2}{1 + d x_1 x_2 y_1 y_2} \pmod p, \qquad y_3 \equiv \frac{y_1 y_2 + x_1 x_2}{1 - d x_1 x_2 y_1 y_2} \pmod p$$

**Bernstein–Lange Completeness Theorem:** On $ax^2 + y^2 = 1 + dx^2y^2$ over $\mathbb{F}_p$, if $a$ is a **square** and $d$ is a **non-square** in $\mathbb{F}_p$, then the denominators $1 \pm d x_1 x_2 y_1 y_2$ are **never zero** for any pair $(P_1, P_2) \in E(\mathbb{F}_p)^2$:
- Since $p \equiv 5 \pmod 8$, $a = -1$ is a square in $\mathbb{F}_p$.
- Checking Euler's criterion confirms $d^{(p-1)/2} \equiv -1 \pmod p$, so $d$ is non-square in $\mathbb{F}_p$.

Consequently, a **single unified formula** handles general addition ($P_1 \neq P_2$), doubling ($P_1 = P_2$), identity addition ($P_1 + (0, 1)$), and inverse cancellation ($P_1 + (-P_1) = (0, 1)$) with **zero `if/else` exception branches**—eliminating both edge-case implementation bugs and secret-dependent control-flow leaks.

### 4.3 Group Order, Cofactor ($h = 8$), Small-Order Subgroups & Clamping

The full rational point group of Ed25519 has order $N = 8 \cdot L$, decomposing as $E(\mathbb{F}_p) \cong \mathbb{Z}_8 \times \mathbb{Z}_L$, where:
- **Prime subgroup order $L$:** $L = 2^{252} + 27742317777372353535851937790883648493$ (253-bit prime; $L \cdot B = (0, 1)$).
- **Cofactor $h = 8$:** Introduces an 8-element **small-order torsion subgroup** $\mathcal{E}[8]$ containing points of order $1$ ($(0,1)$), order $2$ ($(0,-1)$), order $4$ ($(\pm\sqrt{-1}, 0)$), and order $8$ (4 additional points).

If an attacker submits a malicious point $T \in \mathcal{E}[8]$ (or perturbs a legitimate point $P + T$), multiplying by a secret scalar $a$ would leak $a \bmod 8$ unless $a$ is divisible by $8$. RFC 8032 Section 5.1.5 expands a 32-byte random seed via `h = SHA-512(seed)` (64 bytes) and applies **three clamping bitmasks** to the lower 32 bytes (little-endian scalar $a$) while reserving the upper 32 bytes as the deterministic nonce `prefix`:

| Bitmask | Mathematical Effect on Scalar $a$ | Security Purpose |
| :--- | :--- | :--- |
| `h[0] &= 248` (`0xF8`) | Clears bits 0, 1, 2 $\implies a \equiv 0 \pmod 8$ | Guarantees $a \cdot T = \mathcal{O}$ for every torsion point $T \in \mathcal{E}[8]$, neutralizing small-subgroup key leakage. |
| `h[31] &= 127` (`0x7F`) | Clears bit 255 $\implies a < 2^{255}$ | Keeps $a$ strictly below $2^{255}$. |
| `h[31] |= 64` (`0x40`) | Sets bit 254 $\implies 2^{254} \le a < 2^{255}$ | Fixes the exact bit-length of $a$ to 255 bits, mitigating variable-length scalar-multiplication timing leaks. |

### 4.4 EdDSA Algorithm (RFC 8032), Correctness Proof & 32-Byte Compression

```mermaid
flowchart LR
    S["seed (32 B)"] --> H["SHA-512(seed)"] --> CL["Clamp h[0..31] -> a<br/>h[32..63] -> prefix"]
    CL --> PK["A = encode(a * B) (32 B)"]
    CL --> RN["r = SHA-512(prefix || M) mod L<br/>R = encode(r * B) (32 B)"]
    RN --> CH["k = SHA-512(R || A || M) mod L"]
    CH --> SIG["S = (r + k*a) mod L<br/>sig = R || S_LE (64 B)"]
```

**Signing (`sign(sk, M)`):**
1. Expand `sk` $\to (a, \text{prefix})$ and compute public key bytes $\underline{A} = \text{encode}(a \cdot B)$.
2. Deterministic nonce: $r = \text{int}_{\text{LE}}(\text{SHA-512}(\text{prefix} \parallel M)) \bmod L$.
3. Commitment point: $R = r \cdot B$, encoded as 32-byte $\underline{R}$.
4. Challenge scalar: $k = \text{int}_{\text{LE}}(\text{SHA-512}(\underline{R} \parallel \underline{A} \parallel M)) \bmod L$.
5. Response scalar: $S = (r + k \cdot a) \bmod L$ (**zero modular inversions required!**).
6. Output 64-byte signature $\sigma = \underline{R} \parallel \text{bytes}_{\text{LE}}(S)$.

**Verification (`verify(pk, M, sig)`):** Reject immediately if `len(pk) != 32`, `len(sig) != 64`, or **$S \ge L$** (canonical malleability guard). Decode $\underline{A} \to A$ and $\underline{R} \to R$ (rejecting non-canonical $y \ge p$, negative zero, or off-curve points), recompute $k$, and check:

$$S \cdot B \stackrel{?}{=} R + k \cdot A$$

**Mathematical Proof of Correctness:** By definition $S \equiv r + k \cdot a \pmod L$, so there exists $q \in \mathbb{Z}$ with $S = (r + k \cdot a) - q \cdot L$. Multiplying both sides by base point $B$:

$$S \cdot B = ((r + k \cdot a) - q \cdot L) \cdot B = r \cdot B + k \cdot (a \cdot B) - q \cdot (L \cdot B)$$

Because $B$ has exact order $L$, $L \cdot B = \mathcal{O} = (0, 1)$, so $q \cdot (L \cdot B) = \mathcal{O}$. Substituting $R = r \cdot B$ and $A = a \cdot B$:

$$S \cdot B = R + k \cdot A \qquad \blacksquare$$

**32-Byte Point Compression (`encode_point` / `decode_point`):** Since $y < p = 2^{255} - 19$ uses at most 255 bits, bit 255 of the 32-byte little-endian representation stores the parity `x & 1`. Decompression recovers $x^2 \equiv (y^2 - 1)(dy^2 + 1)^{-1} \pmod p$, computes $x = (x^2)^{(p+3)/8} \bmod p$ (multiplying by $\sqrt{-1}$ if needed), rejects non-canonical $y \ge p$ and negative zero (`x == 0` with `sign_bit == 1`), and flips $x \leftarrow p - x$ if parity disagrees.

### 4.5 Algorithmic Optimizations in `crypto/ed25519_curve.py` & `crypto/eddsa.py`

Beyond the baseline double-and-add specification, Adlane implemented three classic high-speed elliptic-curve optimizations in pure Python:

1. **Extended Projective Coordinates $(X, Y, Z, T)$ (Hisil–Wong–Carter–Dawson / RFC 8032 §5.1.4):** Represents affine $(x, y)$ as $(X : Y : Z : T)$ with $x = X/Z$, $y = Y/Z$, and $x \cdot y = T/Z$. This eliminates **all modular inversions** during intermediate additions (`ext_point_add`) and doublings (`ext_point_double`), deferring inversion to a single `to_affine` call at the very end—and avoiding inversion altogether during verification via projective equality `ext_point_equal`:
   $$X_1 Z_2 \equiv X_2 Z_1 \pmod p \quad \text{and} \quad Y_1 Z_2 \equiv Y_2 Z_1 \pmod p$$
2. **Precomputed 4-Bit Base Table (`_BASE_TABLE`, 64×16 extended points):** Precomputes $(d \cdot 16^i) \cdot B$ for $i \in [0, 63]$ and $d \in [0, 15]$ at module import time. Computing $a \cdot B$ or $r \cdot B$ (`scalar_mult_base`) processes 4 bits per step, requiring at most 64 projective additions and **zero doublings** (~4× fewer operations than binary double-and-add).
3. **Shamir's Trick (`shamir_double_scalar_mult`):** Rewrites the verification equation $S \cdot B = R + k \cdot A$ as $S \cdot B + k \cdot (-A) = R$, scanning the bits of $S$ and $k$ simultaneously in a **single shared doubling loop** (cutting ~255 doublings from two passes down to one).

*(Note for Phase E fairness: as analyzed in Chapter 7, these three optimizations make our pure-Python Ed25519 ~7–30× faster than Akram's pure-Python affine `secp256k1` implementation; our benchmarks carefully separate this implementation-level speedup from the intrinsic C-level curve advantage.)*

### 4.6 RFC 8032 Validation & Reference Cross-Verification

Running `python tests/test_rfc8032.py` validates every layer and passes all checks:
- **Layer 1 & 2:** Curve constants, $\sqrt{-1}^2 \equiv -1 \pmod p$, group identity, $L \cdot B = (0, 1)$, Shamir double-scalar equivalence, 32-byte encode/decode round-trip, and rejection of $y \ge p$, negative zero, and non-curve points.
- **Layer 3:** Clamping invariants (`a % 8 == 0`, `a.bit_length() == 255`, `(a >> 254) == 1`) across random seeds and seed-length rejection.
- **RFC 8032 Section 7.1 Official Test Vectors:** Exact byte-for-byte match for derived public keys and 64-byte signatures on **TEST 1** (empty message `""`), **TEST 2** (`0x72`), and **TEST 3** (`0xaf82`).
- **Negative & Malleability Checks:** Bit-flipped messages, wrong keys, bit-flipped $R$ or $S$, non-canonical $S \ge L$ ($S + L$ and $L$), invalid compressed points, and malformed lengths all return `False`.
- **Live Reference Cross-Checks:** Byte-for-byte signature identity and bidirectional verification verified live against both **`PyNaCl` (1.6.2 / libsodium)** and **`cryptography` (51.0.1 / OpenSSL)**.

---

## 5. Minimal Dual-Scheme Blockchain Architecture & Integration (Djini Adem & Integration Lead)

*This chapter documents the minimal blockchain implemented in `blockchain/` by Djini Adem (`transaction.py`, `merkle.py`, `block.py`, `chain.py`), together with the dual-scheme integration layer (`attacks/helpers.py`) and interactive oral-defense CLI (`main.py`) built by Mokdad Abdellah Yasser.*

### 5.1 Transaction Data Model and Deterministic Serialization (`blockchain/transaction.py`)

Each transaction models a value transfer between an authenticated sender (identified directly by their raw compressed public key bytes) and a recipient string:

| Field | Type | Purpose & Validation Rules (`Transaction.is_valid()`) |
| :--- | :--- | :--- |
| `sender` | `bytes` | Non-empty sender public key (33 bytes for ECDSA compressed; 32 bytes for EdDSA) |
| `recipient` | `str` | Non-empty recipient identifier / address string |
| `amount` | `float` / `int` | Finite, strictly positive number (`amount > 0`, rejecting `bool`, `NaN`, `Inf`) |
| `account_nonce` | `int` | Non-negative integer (`>= 0`, rejecting `bool`) preventing replay attacks |
| `timestamp` | `float` / `int` | Non-negative finite UNIX timestamp |
| `scheme_type` | `str` | Strictly `"ECDSA"` or `"EdDSA"` — governs verification routing |
| `signature` | `bytes \| None` | Initially `None`; populated by `tx.sign(private_key, scheme)` (64 raw bytes) |

**Critical Serialization Separation:** `Transaction` enforces a clean separation between two deterministic canonical JSON representations (both using `sort_keys=True`, `separators=(",", ":")`, `allow_nan=False`, UTF-8 encoding):
1. **`to_bytes()` (Unsigned Signing Payload):** Excludes `signature` so the exact same canonical byte string is hashed and signed by `tx.sign()` and re-derived during `tx.verify()`. Because `account_nonce`, `amount`, `recipient`, `sender`, `timestamp`, and `scheme_type` are all inside `to_bytes()`, tampering with *any* field invalidates the cryptographic signature.
2. **`to_full_bytes()` (Merkle Leaf / `txid` Payload):** Includes `signature` (hex-encoded) via `to_dict()`. Consequently, the transaction identifier $\text{txid} = \text{SHA-256}(\texttt{tx.to\_full\_bytes()})$ commits to both the payload *and* the exact signature bytes—the exact property exploited in Attack 2 (ECDSA malleability).

### 5.2 SHA-256 Binary Merkle Tree (`blockchain/merkle.py`)

A **Merkle Tree** summarizes an arbitrary list of transactions $[T_0, T_1, \dots, T_{m-1}]$ into a single fixed 32-byte commitment (`merkle_root`) stored in the block header:

1. **Empty Block (e.g., Genesis):** If `transactions` is empty, `root = SHA-256(b"")`.
2. **Leaf Hashing:** Each transaction $T_i$ is hashed to a 32-byte leaf $H_i = \text{SHA-256}(T_i.\texttt{to\_full\_bytes()})$.
3. **Bottom-Up Pairwise Reduction:** While the current level contains more than one node:
   - If the number of nodes is **odd**, duplicate the last hash (`level.append(level[-1])`), matching Bitcoin's binary Merkle construction.
   - Hash each adjacent pair $(H_{2j}, H_{2j+1}) \mapsto \text{SHA-256}(H_{2j} \parallel H_{2j+1})$ to form the parent level.
4. **Root:** The final single 32-byte digest becomes `block.merkle_root` (stored as a 64-character hex string).

Modifying even a single bit in any transaction's amount, nonce, or signature cascades up $O(\log_2 m)$ hashes to produce a completely different `merkle_root`, which in turn invalidates `block.block_hash` and every subsequent block's `prev_hash` link.

```mermaid
flowchart TB
    ROOT["Merkle Root = SHA-256(H01 || H22)"]
    H01["H01 = SHA-256(H0 || H1)"]
    H22["H22 = SHA-256(H2 || H2)"]
    H0["H0 = SHA-256(Tx0.to_full_bytes)<br/>[ECDSA]"]
    H1["H1 = SHA-256(Tx1.to_full_bytes)<br/>[EdDSA]"]
    H2["H2 = SHA-256(Tx2.to_full_bytes)<br/>[ECDSA]"]
    H2D["H2 (duplicated for odd leaf count)"]

    ROOT --> H01 & H22
    H01 --> H0 & H1
    H22 --> H2 & H2D
```

### 5.3 Block Structure and Proof of Work (`blockchain/block.py`)

Each `Block` encapsulates five header fields committed to by `calculate_hash()` plus the list of transactions:
- `index`: Sequential integer height (`0` for Genesis, `1, 2, ...` for mined blocks).
- `timestamp`: Block creation timestamp.
- `merkle_root`: Hex digest of `MerkleTree(transactions).get_root()`.
- `prev_hash`: Hex digest of the preceding block (`"0"` for Genesis).
- `pow_nonce`: 32/64-bit integer counter incremented during Proof-of-Work mining.
- `block_hash`: `SHA-256(canonical_json({index, timestamp, merkle_root, prev_hash, pow_nonce}))`.

**Proof of Work (`mine_block(difficulty)`):** Validates `1 <= difficulty <= 64`, sets `target = "0" * difficulty`, and loops `pow_nonce += 1` until `block_hash.startswith(target)`. Because each hex nibble represents 4 bits of entropy, finding a valid block requires an expected **$16^{\text{difficulty}}$ SHA-256 evaluations** (e.g., 256 for difficulty 2; 4,096 for difficulty 3; 65,536 for difficulty 4), while verifying a mined block requires just **1 hash evaluation**.

### 5.4 Full Chain Validation & Dual-Scheme Integration (`chain.py` + `DualSchemeBlockchain`)

Adem's base `Blockchain` class in [`blockchain/chain.py`](../blockchain/chain.py) enforces structural integrity across the entire ledger:
- Mines the **Genesis block** (`index = 0`, `transactions = []`, `prev_hash = "0"`) at initialization.
- In `validate_chain()`, verifies for every block $i \in [0, |C|-1]$: (1) `current.index == i`, (2) `current.block_hash == current.calculate_hash()`, (3) `block_hash.startswith("0" * difficulty)`, (4) recomputed `MerkleTree(current.transactions)` matches `current.merkle_root`, (5) Genesis invariants (`prev_hash == "0"`, no txs) or chain linkage (`current.prev_hash == chain[i-1].block_hash`), and (6) non-empty signed valid transactions.

**Integration Layer (`attacks/helpers.py` :: `DualSchemeBlockchain`):** Because Adem's `blockchain/chain.py` on `main` does not yet dispatch `tx.verify()` or track `account_nonce` (and `block.py`/`chain.py` use bare imports), Yasser's `DualSchemeBlockchain(Blockchain)` subclasses Adem's real `Blockchain` without altering teammate-owned files, adding three production-critical invariants:
1. **Atomic Pre-Mining Validation:** Rejects any block containing an invalid signature or stale `account_nonce` before mining or mutating ledger state (using staged copies `pending_nonces` and `pending_balances`).
2. **Dynamic Dual-Scheme Routing:** Inspects `tx.scheme_type` and routes `"ECDSA"` to Akram's `ECDSAScheme` (with optional strict BIP-62 `enforce_low_s=True` gate) and `"EdDSA"` to Adlane's `EdDSAScheme`.
3. **Replay Protection & Accounting:** Maintains `expected_nonces[sender_pubkey_hex]` (strictly `0, 1, 2, ...` when `enforce_nonces=True`, toggleable to `False` to demonstrate Attack 3) and updates account balances deterministically. Re-checking the entire chain in `validate_chain()` replays nonce sequences and re-verifies every cryptographic signature from Block 1 onward.

### 5.5 Interactive Linux-Style Oral Defense CLI (`main.py`)

To support the required **15–20 minute live oral defense**, [`main.py`](../main.py) integrates every module in the repository into a zero-dependency, pure-ASCII, ANSI-colorized Linux-style console (`armo@blockchain:~$`). On startup, it pre-populates a rich live network (**8 wallets**: 4 ECDSA + 4 EdDSA; **5 mined dual-scheme blocks** containing **15 mixed transactions** plus Genesis; and **6 pending mempool transactions**), with `--empty` to start clean and full `argparse` automation flags (`-h`, `--demo-all`, `--attack {1a,1b,1,2,3,all}`, `--tests`, `--bench`, `--no-color`). Interactive menus `[1]`–`[7]` cover Wallet/Key Management, Transactions & Mempool, Blockchain Mining & Live Tamper Simulation, Security Attacks Lab, Automated Test Suite Runner, Performance Benchmarks, and a 6-Step Full Walkthrough.

---

## 6. Security Analysis — Live Exploits, Countermeasures & EdDSA Resistance (Mokdad Abdellah Yasser)

*This chapter consolidates Mokdad Abdellah Yasser's Phase D security analysis (`attacks/*.py`, `tests/test_attacks.py`, and `report/yasser_security_report.md`), updated with live verified outputs executed directly against the team's merged `crypto/ecdsa.py`, `crypto/eddsa.py`, and `blockchain/` modules.*

### 6.1 Two-Layer Threat Model & Disambiguating the Three "Nonces"

A dual-scheme blockchain must enforce invariants across **two distinct layers**. Compromising either layer allows theft even when the other layer is mathematically flawless:

| Layer | Security Guarantee | Analyzed Attacks | Countermeasure |
| :--- | :--- | :--- | :--- |
| **Cryptographic Layer** (`crypto/`) | Unforgeability, canonical uniqueness, side-channel resistance | **Attack 1A/1B:** ECDSA nonce reuse, biased & weak-PRNG nonces<br>**Attack 2:** ECDSA $(r, s)$ signature malleability | RFC 6979 / RFC 8032 deterministic nonces; canonical `low-s` / `S < L` checks; unified complete formulas & clamping |
| **Protocol / Ledger Layer** (`blockchain/`) | Transaction uniqueness, ordering, history awareness | **Attack 3:** Transaction replay attack (affects *both* ECDSA & EdDSA) | Per-sender strictly incrementing `account_nonce` inside `tx.to_bytes()` (+ `chain_id` in production) |

**Disambiguating Three Unrelated "Nonces":**
1. **Ephemeral signing nonce** ($k$ in ECDSA, $r$ in EdDSA): **Secret**, per-signature algebraic mask inside `sign()`. Reusing or biasing it exposes the private key.
2. **Account nonce** (`tx.account_nonce`): **Public** per-sender sequence counter (`0, 1, 2, ...`) inside `tx.to_bytes()` to stop replays.
3. **Proof-of-Work nonce** (`block.pow_nonce`): **Public** throwaway counter searched by miners to meet the PoW hash target.

### 6.2 Attack 1A — ECDSA Nonce Reuse: Exact Private-Key Recovery (`attacks/ecdsa_nonce_reuse.py`)

If a faulty ECDSA wallet signs two distinct messages $M_1 \neq M_2$ (hashes $z_1 \neq z_2$) using the **same ephemeral nonce $k$**, both signatures compute the exact same commitment $R = k \cdot G$ and publish the **identical $r = x_R \bmod N$** on the public blockchain—making detection trivial for any passive observer.

Multiplying the two signing equations $s_i \equiv k^{-1}(z_i + r \cdot d) \pmod N$ by $k$ yields a $2 \times 2$ linear system modulo $N$:

$$k \cdot s_1 \equiv z_1 + r \cdot d \pmod N \tag{1}$$
$$k \cdot s_2 \equiv z_2 + r \cdot d \pmod N \tag{2}$$

Subtracting $(2)$ from $(1)$ eliminates $r \cdot d$ and exposes $k$; substituting $k$ back into $(1)$ immediately yields the victim's private key $d$:

$$\boxed{k = (z_1 - z_2) \cdot (s_1 - s_2)^{-1} \bmod N} \qquad \Longrightarrow \qquad \boxed{d = (s_1 \cdot k - z_1) \cdot r^{-1} \bmod N}$$

**Worked Toy Example ($N = 23$):** Suppose $d = 7$, reused $k = 5$ ($5^{-1} \equiv 14 \pmod{23}$), $r = 9$, and hashes $z_1 = 4$, $z_2 = 10$:
- Published signatures: $s_1 = 14(4 + 63) \bmod 23 = 18$; $s_2 = 14(10 + 63) \bmod 23 = 10$.
- Attacker recovers: $k = (4 - 10)(18 - 10)^{-1} \bmod 23 = 17 \cdot 3 \bmod 23 = \mathbf{5}$, then $d = (18 \cdot 5 - 4) \cdot 9^{-1} \bmod 23 = 17 \cdot 18 \bmod 23 = \mathbf{7}$.

**Real-World Precedents:** This exact flaw broke **Sony PlayStation 3** firmware signing (2010, constant $k$ leaked the master signing key) and drained **Android Bitcoin wallets** (2013, broken `SecureRandom` caused duplicate $r$ values across transactions).

### 6.3 Attack 1B — Biased & Weak-PRNG Nonces (Single-Signature & HNP/LLL Context)

Even without exact nonce reuse, partial entropy loss breaks ECDSA completely:
1. **Partially Leaked / Biased Nonce (Single Signature):** If $k = k_{\text{prefix}} + \delta$ with $b$ unknown low bits ($0 \le \delta < 2^b$), an attacker computes $P_0 = k_{\text{prefix}} \cdot G$ once and steps $P_\delta = P_{\delta - 1} + G$ in **$O(1)$ one point addition per candidate** until $x(P_\delta) \bmod N = r$, immediately solving $d = (s k - z) r^{-1} \bmod N$.
2. **Predictable PRNG (31-bit LCG):** If a wallet derives $k$ from an insecure LCG `state = (1103515245 * state + 12345) & 0x7FFFFFFF` seeded with a guessable timestamp, iterating forward recovers $k$ and $d$ from a single signature.
3. **Multi-Signature Small Bias (Hidden Number Problem):** Even leaking just **1 to 4 bits** of $k$ per signature via cache/timing side-channels across ~60–100 signatures reduces ECDSA key recovery to the **Hidden Number Problem (HNP)**, solved efficiently by **LLL / BKZ lattice reduction** (as demonstrated in real-world Minerva and TPM-Fail attacks).

**Live Verified Terminal Output (`python attacks/ecdsa_nonce_reuse.py`):**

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
```

**Countermeasure:** **RFC 6979** (for ECDSA) and **RFC 8032** (for EdDSA) eliminate runtime RNG failures by deriving nonces deterministically via HMAC-SHA256 / SHA-512 from the private key and message hash.

### 6.4 Attack 2 — ECDSA $(r, s)$ Signature Malleability & `low-s` Fix (`attacks/ecdsa_malleability.py`)

On the Weierstrass curve $y^2 \equiv x^3 + 7 \pmod P$, every point $R = (x_R, y_R)$ and its reflection $-R = (x_R, -y_R \bmod P)$ share the **exact same x-coordinate**. Because ECDSA verification only checks $x_P \bmod N = r$, any passive third party—**without knowing the private key**—can mutate any valid signature $(r, s)$ into a distinct valid twin:

$$s' = (N - s) \equiv -s \pmod N$$

Inside `verify()`, $w' = (s')^{-1} \equiv -w \pmod N$, hence $u_1' \equiv -u_1$, $u_2' \equiv -u_2$, and $P' = u_1' G + u_2' Q = -(u_1 G + u_2 Q) = -R = (x_R, -y_R \bmod P)$. Since $x(P') \bmod N = x_R \bmod N = r$, **`verify()` returns `True`**.

**Blockchain Impact (`txid` & Merkle Root Mutation):** Because `MerkleTree.hash_transaction()` computes $\text{SHA-256}(\texttt{tx.to\_full\_bytes()})$ *including* the signature field, swapping $(r, s) \to (r, N - s)$ mutates both the transaction ID (`txid`) and the block's **Merkle root** while preserving sender, recipient, amount, and signature validity. In pre-SegWit Bitcoin (infamously abused during the 2014 Mt. Gox collapse), malleability broke unconfirmed child transaction chains and allowed attackers to trick naive exchange accounting into re-issuing withdrawals.

**Countermeasure (`low-s` Enforcement — BIP 62 / BIP 146):** Because $N$ is odd, every pair $\{s, N - s\}$ contains exactly one canonical *low-$s$* element ($1 \le s \le \lfloor N/2 \rfloor$) and one *high-$s$* element ($s > \lfloor N/2 \rfloor$). Normalizing $s \leftarrow \min(s, N - s)$ when signing and enforcing `1 <= s <= N // 2` (`enforce_low_s=True`) during verification eliminates the twin signature completely.

**Live Verified Terminal Output (`python attacks/ecdsa_malleability.py`):**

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

### 6.5 Attack 3 — Transaction Replay Attack & `account_nonce` Fix (`attacks/replay_attack.py`)

Unlike Attacks 1 and 2, a **replay attack** targets the **ledger protocol layer**, meaning it succeeds identically against **both ECDSA and EdDSA**:

1. Alice legitimately signs a single transaction `tx_legit` (`Alice -> Bob`, amount `30.0`, `account_nonce = 0`).
2. `tx_legit` is mined in Block 1 (`Alice: 100.0 -> 70.0`, `Bob: 0.0 -> 30.0`).
3. Because a cryptographic signature only proves *"Alice signed these exact bytes"*—carrying **no ledger history**—an attacker copies `tx_legit` verbatim and broadcasts it again in Blocks 2 and 3. Without state tracking (`enforce_nonces=False`), every replayed block validates as `True` and drains Alice's balance **3×** (`100.0 -> 10.0`).

**Countermeasure (`account_nonce` State Machine):** With `enforce_nonces=True`, the blockchain tracks `expected_nonces[sender_hex]` starting at `0`. After Block 1 accepts `nonce = 0`, `expected_nonces[Alice]` advances to `1`:
- Replaying `tx_legit` (`nonce = 0 != 1`) is immediately blocked.
- Editing `tx_legit.account_nonce = 1` without Alice's private key modifies `tx.to_bytes()`, causing signature verification to return `False`.
- Only a genuinely fresh transaction signed by Alice with `account_nonce = 1` succeeds.
*(In multi-chain ecosystems like Ethereum, **EIP-155** additionally embeds `chain_id` inside the signed payload to prevent cross-chain/fork replays.)*

**Live Verified Terminal Output (`python attacks/replay_attack.py` — Both Schemes):**

```text
ATTACK 3 — TRANSACTION REPLAY ATTACK (EdDSA & ECDSA Summary)
------------------------------------------------------------------------
[EdDSA | VULNERABLE enforce_nonces=False] 3 blocks mined -> Chain valid: True
  Final balances: Alice=10.0, Bob=90.0   <-- DRAINED 3x FROM 1 SIGNATURE!
[EdDSA | PROTECTED  enforce_nonces=True]
  Replay (nonce=0)   : Blocked=True (expected 1, got 0)
  Tampered (nonce=1) : Blocked=True (Invalid EdDSA transaction signature)
  Fresh tx (nonce=1) : Accepted -> Chain valid: True | Alice=40.0, Bob=60.0

[ECDSA | VULNERABLE enforce_nonces=False] 3 blocks mined -> Chain valid: True
  Final balances: Alice=10.0, Bob=90.0   <-- DRAINED 3x FROM 1 SIGNATURE!
[ECDSA | PROTECTED  enforce_nonces=True]
  Replay (nonce=0)   : Blocked=True (expected 1, got 0)
  Tampered (nonce=1) : Blocked=True (Invalid ECDSA transaction signature)
  Fresh tx (nonce=1) : Accepted -> Chain valid: True | Alice=40.0, Bob=60.0
```

### 6.6 Why EdDSA (`Ed25519`) Resists Nonce, Malleability & Side-Channel Flaws

1. **Mandatory Deterministic Nonces:** RFC 8032 mandates $r = \text{SHA-512}(\text{prefix} \parallel M) \bmod L$ with zero runtime PRNG calls. *(Algebraic nuance: if a buggy implementation deliberately violated RFC 8032 and reused $r$ across two messages $k_1 \neq k_2$, subtracting $S_1 = r + k_1 a$ and $S_2 = r + k_2 a$ would still expose $a = (S_1 - S_2)(k_1 - k_2)^{-1} \bmod L$. EdDSA's strength is baking deterministic derivation directly into the standard rather than bolting it on years later.)*
2. **Built-In Malleability Prevention:** EdDSA verifies full point equality $S \cdot B = R + k \cdot A$ (including the sign bit of $x_R$), so negating $S \mapsto L - S$ produces $-S \cdot B = -(R + k \cdot A) \neq R + k \cdot A$. Meanwhile, the explicit `if s >= L: return False` guard blocks wrap-around twins $(R, S + L)$, and `decode_point()` rejects non-canonical $y \ge p$ and negative zero.
3. **Side-Channel & Cofactor Resistance:** Unified complete Twisted Edwards addition removes secret-dependent `if/else` special-case branches; clamping sets `h[0] &= 248` (clearing the cofactor-8 torsion subgroup) and `h[31] |= 64` (fixing a constant 255-bit scalar length).

> **Honest Pure-Python vs. C Implementation Caveat:** While Ed25519's algebraic design makes constant-time execution vastly simpler and safer in production C libraries (`libsodium`, `OpenSSL`), **pure Python is not hardware constant-time**: Python arbitrary-precision integers run in variable time, and performance shortcuts such as `if nibble:` in precomputed window lookups introduce minor control-flow branches. Production deployments must always use audited native constant-time libraries.

### 6.7 Automated Security Test Verification (`tests/test_attacks.py`)

Running `python tests/test_attacks.py` verifies all six exploit and countermeasure suites automatically:

```text
[PASS] Attack 1A: ECDSA nonce reuse key recovery, forgery & deterministic fixes
[PASS] Attack 1B: Biased & weak-PRNG single-signature ECDSA key recovery
[PASS] Attack 2A: ECDSA (r, N-s) malleability, txid/Merkle change & low-s rejection
[PASS] Attack 2B: EdDSA rejects mutated (R, L-S) and non-canonical (R, S+L)
[PASS] Attack 3: Replay exploit drains 3x unprotected; account_nonce blocks it (EdDSA & ECDSA)
[PASS] DualSchemeBlockchain: mixed ECDSA+EdDSA block valid; tampering detected

All Phase D security attack tests passed!
```

---

## 7. Experimental Evaluation & Performance Benchmarks (Phase E)

### 7.1 Experimental Methodology and Testbed Specification

To fulfill Phase E of the project specification objectively, we executed a reproducible benchmark suite directly against the team's integrated codebase on branch `yasser`, comparing our from-scratch Python implementations against both pure-Python and native C reference libraries on identical hardware:

| Environment Parameter | Measured Specification |
| :--- | :--- |
| **Processor (CPU)** | Intel® Core™ i5-8365U @ 1.60 GHz (4 physical cores / 8 logical threads, 15W mobile TDP) |
| **System Memory (RAM)** | 16 GB (15.78 GiB usable) |
| **Operating System** | Windows 11 (`Windows-11-10.0.26300-SP0`, x86_64) |
| **Python Runtime** | CPython `3.14.4` (64-bit, MSC v.1944) |
| **Reference Libraries** | `ecdsa 0.19.2` (Pure Python), `cryptography 51.0.1` (OpenSSL C), `PyNaCl 1.6.2` (libsodium C) |
| **Timing Methodology** | `time.perf_counter()` after warm-up iterations: 40 runs (Custom ECDSA), 50 runs (`python-ecdsa`), 200 runs (Custom EdDSA), 1,000 runs (C libraries) |

### 7.2 Primitive Latency Comparison: Keygen, Sign & Verify

| Implementation | Language / Optimizations | Keygen Mean (ms) | Sign Mean (ms) | Verify Mean (ms) | Verify Throughput (ops/s) | Speedup vs. Custom ECDSA (Verify) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Custom ECDSA (`secp256k1`)** | Pure Python (affine + RFC 6979) | 19.027 | 17.065 | 27.303 | 36.6 | 1.0× |
| **`python-ecdsa` (`secp256k1`)** | Pure Python ref (Jacobian + table) | 1.080 | 0.872 | 3.825 | 261.5 | 7.1× |
| **Custom EdDSA (`Ed25519`)** | Pure Python (ext. proj. + 4-bit table + Shamir) | 0.630 | 1.025 | 3.794 | 263.6 | 7.2× |
| **`cryptography` ECDSA (`secp256k1`)** | OpenSSL C (native) | 0.694 | 0.656 | 0.569 | 1,758.4 | 48.0× |
| **`cryptography` EdDSA (`Ed25519`)** | OpenSSL C (native) | 0.052 | 0.057 | 0.156 | 6,422.7 | 175.4× |
| **`PyNaCl` EdDSA (`Ed25519`)** | libsodium C / ASM (native) | **0.045** | **0.050** | **0.142** | **7,030.4** | **192.0×** |

### 7.3 Key, Signature, and Serialized Transaction Sizes

| Artifact | ECDSA (`secp256k1`) | EdDSA (`Ed25519`) | Difference / Notes |
| :--- | :---: | :---: | :--- |
| **Private Key / Seed** | 32 bytes | 32 bytes | Identical secret size |
| **Compressed Public Key** | **33 bytes** (`0x02/0x03 \|\| x`) | **32 bytes** (`y \|\| sign(x)`) | EdDSA saves 1 byte per key (fits sign bit in unused bit 255) |
| **Uncompressed Public Key** | 65 bytes (`0x04 \|\| x \|\| y`) | N/A (always 32 B) | EdDSA never needs a 65-byte legacy format |
| **Raw Signature** | 64 bytes (`r \|\| s`) | 64 bytes (`R \|\| S`) | Identical raw wire size |
| **DER-Encoded Signature (OpenSSL)** | 70–72 bytes (70 B measured) | N/A (fixed 64 B) | ASN.1 DER adds 6–8 bytes & historical parsing bugs |
| **Unsigned `Transaction.to_bytes()`** | 176 bytes | 174 bytes | 2 hex characters shorter for EdDSA (`32 B` vs `33 B` pubkey) |
| **Signed `Transaction.to_full_bytes()`** | 319 bytes | 317 bytes | Canonical JSON payload hashed as Merkle leaf |

### 7.4 Block Validation Throughput (50 / 100 / 500 Transactions)

Each benchmark builds a complete block of signed transactions, computes its SHA-256 Merkle tree, mines it (at `difficulty = 1` to isolate validation from PoW variance), and measures end-to-end `DualSchemeBlockchain.validate_chain()`—covering block header hashing, PoW check, full Merkle root recomputation, every transaction's cryptographic signature verification, and per-sender `account_nonce` sequencing:

| Block Composition | Tx Count | Batch Signing Time (ms) | Merkle Build Time (ms) | Total Block Validation Time (ms) | Validation Throughput (tx/sec) | Avg Time per Tx (ms) | Merkle Share of Validation |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Pure EdDSA (`Ed25519`)** | 50 | 71.74 | 0.65 | 174.06 | **287.3** | 3.48 | 0.37% |
| **Pure EdDSA (`Ed25519`)** | 100 | 103.10 | 1.31 | 369.74 | **270.5** | 3.70 | 0.35% |
| **Pure EdDSA (`Ed25519`)** | 500 | 628.43 | 8.30 | 2,499.19 | **200.1** | 5.00 | 0.33% |
| **Mixed 50/50 Dual-Scheme** | 50 | 1,115.58 | 0.81 | 1,026.87 | 48.7 | 20.54 | 0.08% |
| **Mixed 50/50 Dual-Scheme** | 100 | 942.48 | 2.07 | 2,331.06 | 42.9 | 23.31 | 0.09% |
| **Mixed 50/50 Dual-Scheme** | 500 | 5,000.35 | 7.12 | 10,455.35 | 47.8 | 20.91 | 0.07% |
| **Pure ECDSA (`secp256k1`)** | 50 | 1,610.52 | 1.67 | 3,963.89 | 12.6 | 79.28 | 0.04% |
| **Pure ECDSA (`secp256k1`)** | 100 | 5,315.33 | 3.54 | 10,031.54 | 10.0 | 100.32 | 0.04% |
| **Pure ECDSA (`secp256k1`)** | 500 | 18,307.15 | 8.18 | 25,413.18 | 19.7 | 50.83 | 0.03% |

### 7.5 Proof-of-Work Mining Scaling

| PoW Difficulty ($N$ hex zeros) | Expected Hashes ($16^N$) | Measured Trials | Average Hashes Tested | Average Mining Time (ms) | Effective Hash Rate (H/s) |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **1** | 16 | 20 | 10.6 | 0.33 ms | ~32,391 H/s |
| **2** | 256 | 20 | 250.6 | 8.27 ms | ~30,278 H/s |
| **3** | 4,096 | 10 | 4,720.0 | 103.79 ms | ~45,477 H/s |
| **4** | 65,536 | 5 | 32,423.6 | 497.52 ms | ~65,171 H/s |

### 7.6 Critical Performance Analysis (Python vs. C & Bottleneck Breakdown)

Four major engineering conclusions emerge directly from our empirical measurements:

1. **Separating Coordinate Optimizations from Curve Choice (Pure Python):** Our from-scratch `EdDSAScheme` verifies **7.2× faster** (`3.79 ms` vs. `27.30 ms`), signs **16.6× faster** (`1.03 ms` vs. `17.07 ms`), and generates keys **30.2× faster** (`0.63 ms` vs. `19.03 ms`) than our from-scratch `ECDSAScheme`. Crucially, comparing against `python-ecdsa` (`3.82 ms` verify, `0.87 ms` sign — a pure-Python `secp256k1` library using Jacobian projective coordinates and base precomputation) proves that **nearly the entire Python-level gap stems from avoiding per-step modular inversions (`mod_inv`) in affine coordinates**, plus Adlane's 4-bit base table and Shamir's trick!
2. **Intrinsic Curve Advantage in Optimized C Libraries:** Comparing production native C implementations eliminates coordinate-representation bias. Inside `cryptography` (OpenSSL), **Ed25519 still outperforms `secp256k1` by 13.3× in keygen (`0.052 ms` vs. `0.694 ms`), 11.4× in signing (`0.057 ms` vs. `0.656 ms`), and 3.65× in verification (`0.156 ms` vs. `0.569 ms`)**, while `PyNaCl` (`libsodium`) reaches **7,030 verifications/sec** (`0.142 ms`) and **20,189 signatures/sec** (`0.050 ms`). This intrinsic advantage comes from: (a) Ed25519 signing requires **zero modular inversions** (whereas ECDSA requires $k^{-1} \bmod N$), (b) fast reduction modulo $2^{255}-19$, and (c) faster extended Twisted Edwards addition formulas.
3. **Why C Outperforms Pure Python by 24–192×:** Native C/assembly libraries avoid CPython bytecode dispatch, heap-allocated big-integer objects, and dynamic type checks, representing 255/256-bit field elements in fixed-size 64-bit CPU register limbs (e.g., 5×51-bit limbs for `Fe25519`) with constant-time SIMD/assembly execution.
4. **Signature Verification Dominates Block Validation (>99.6%):** Across a 500-transaction block, building the entire SHA-256 Merkle tree takes only **`7.1–8.3 ms`**, accounting for **0.33%** of EdDSA validation time and **0.03%** of ECDSA validation time. Elliptic-curve signature verification is overwhelmingly the throughput bottleneck—explaining why high-TPS chains like Solana choose Ed25519 and leverage **batch verification** (checking $\sum c_i S_i B = \sum c_i R_i + \sum c_i k_i A_i$ with a single multi-scalar multiplication) and GPU/SIMD parallelism. *(Note: On our 15W mobile i5-8365U laptop, CPU turbo boost and thermal throttling explain the modest throughput variance between the 50-, 100-, and 500-tx ECDSA runs.)*

---

## 8. Critical Comparison (ECDSA vs. EdDSA), Limitations & Conclusion

### 8.1 Comprehensive Critical Comparison Matrix

| Criterion | ECDSA (`secp256k1` / RFC 6979) | EdDSA (`Ed25519` / RFC 8032) |
| :--- | :--- | :--- |
| **Curve Family & Equation** | Short Weierstrass: $y^2 \equiv x^3 + 7 \pmod p$ | Twisted Edwards: $-x^2 + y^2 \equiv 1 + dx^2y^2 \pmod p$ |
| **Field Prime $p$** | $2^{256} - 2^{32} - 977$ ($p \equiv 3 \pmod 4$) | $2^{255} - 19$ ($p \equiv 5 \pmod 8$) |
| **Prime Subgroup Order** | 256-bit prime $N$ | 253-bit prime $L$ |
| **Classical ECDLP Security** | ~128 bits (Pollard's $\rho \approx 2^{128}$) | ~126–128 bits (Pollard's $\rho \approx 2^{126}$) |
| **Cofactor $h$** | $h = 1$ (no torsion subgroup) | $h = 8$ (neutralized by clamping `h[0] &= 248`) |
| **Identity Element** | Abstract point at infinity $\mathcal{O}$ | Concrete affine point $(0, 1)$ |
| **Addition Formulas** | Branching special cases (`O`, `-P`, `P=Q`) | **Unified & complete** (zero special cases) |
| **Modular Inversion in Sign** | **Required** ($k^{-1} \bmod N$) | **Not required** ($S = (r + ka) \bmod L$) |
| **Private / Public / Sig Sizes** | 32 B / 33 B comp. (65 B uncomp.) / 64 B raw (70–72 B DER) | 32 B seed / **32 B** / **64 B** fixed |
| **Nonce Derivation** | Random CSPRNG originally; **RFC 6979** recommended add-on | **Mandatory deterministic SHA-512** built into RFC 8032 |
| **Signature Malleability** | Inherently malleable $(r, N-s)$; requires BIP-62 `low-s` fix | Blocked natively by `S < L` + canonical point decoding |
| **Hash Function** | SHA-256 (in this project & Bitcoin) | SHA-512 |
| **Side-Channel Posture** | Harder to make constant-time from scratch | Designed for constant-time (unified law + fixed 255-bit clamping) |
| **Blockchain Replay Risk** | Vulnerable without ledger `account_nonce` | Vulnerable without ledger `account_nonce` |
| **Custom Python Verify** | 27.30 ms (36.6 ops/s — affine) | **3.79 ms (263.6 ops/s — proj.+table+Shamir)** |
| **Native C Verify (OpenSSL/NaCl)** | 0.569 ms (1,758 ops/s — OpenSSL) | **0.142–0.156 ms (6,423–7,030 ops/s)** |
| **Major Production Adoption** | Bitcoin, Ethereum, Litecoin, EVM ecosystem | Solana, Cardano, Stellar, Polkadot, SSH/TLS 1.3 |

### 8.2 Engineering Limitations and Future Perspectives

While our prototype fulfills every mathematical, architectural, security, and experimental objective of the ARMO M1 SSI specification, several natural engineering extensions stand out for future work:
- **Upstream Synchronization:** Syncing branch `yasser`'s `scalar_mult` negative-scalar fix back into `akram`/`main`, adding native `k=`/`enforce_low_s=` kwargs to `ECDSAScheme`, fixing relative imports and dual-scheme routing directly inside Adem's `blockchain/chain.py`, and retiring the slim `attacks/helpers.py` adapter.
- **Curve Optimization Parity:** Upgrading `crypto/secp256k1_curve.py` from affine to Jacobian projective coordinates with a precomputed generator table and Shamir's trick would accelerate pure-Python ECDSA by ~7×, matching `python-ecdsa`.
- **Protocol Hardening & Scale:** Adding **Ed25519 batch verification**, **EIP-155 `chain_id`** cross-chain replay protection, full balance/insufficient-funds checks, a persistent database, and a P2P gossip networking layer.
- **Post-Quantum Horizon:** Both ECDSA and EdDSA rely on ECDLP and are broken in polynomial time by Shor's algorithm on a cryptographically relevant quantum computer; future blockchain layers are actively evaluating NIST post-quantum signatures (ML-DSA / Dilithium, SLH-DSA / SPHINCS+).

### 8.3 General Conclusion

This project demonstrated end-to-end how modular arithmetic over finite fields translates directly into real-world distributed ledger security. Although `secp256k1` ECDSA and `Ed25519` EdDSA sit at the same ~128-bit classical security level against ECDLP, our from-scratch implementations, live exploits, and empirical benchmarks reveal a decisive engineering asymmetry: **nearly all historical ECDSA failures arose from implementation pitfalls**—broken random nonces, omitted `low-s` canonicalization, DER parsing quirks, and branchy Weierstrass edge cases—rather than weaknesses in the discrete logarithm problem itself. EdDSA systematically closes these footguns at the standard level through mandatory SHA-512 deterministic nonces, strict `S < L` verification, cofactor clamping, and complete unified Twisted Edwards formulas, while simultaneously delivering **3.6×–13× higher native C performance** and smaller public keys. At the same time, **Attack 3** proved that even optimal cryptography cannot defend a ledger alone: stateful protocol-layer invariants such as per-sender incrementing `account_nonce` remain indispensable regardless of the underlying signature scheme.

---

## 9. Appendix A — Verification Transcripts, CLI Guide & Oral Defense Q&A

### A.1 Reproducible Verification & Oral Defense Commands

All commands run directly from the repository root (`ecdsa-eddsa-blockchain/`) using Python 3.10+:

```bash
# 1. Automated Verification Test Suites (All passing with reference cross-checks)
python tests/test_rfc6979.py     # Akram  — secp256k1, RFC 6979 vector, ecdsa & OpenSSL cross-checks
python tests/test_rfc8032.py     # Adlane — Ed25519, RFC 8032 §7.1 vectors, PyNaCl & OpenSSL cross-checks
python tests/test_attacks.py     # Yasser — Attacks 1A, 1B, 2A, 2B, 3 (EdDSA & ECDSA) & DualSchemeBlockchain

# 2. Live Oral Defense Interactive Console & Direct CLI Runners
python main.py                   # Interactive Linux-style console (8 wallets, 5 mined blocks / 15 txs, 6 mempool txs)
python main.py --empty           # Start interactive console empty (Genesis only)
python main.py -h                # Full flag and command reference
python main.py --demo-all        # Non-interactive 6-step full walkthrough
python main.py --attack all      # Run Attacks 1A, 1B, 2, and 3 sequentially
python main.py --tests           # Run all test suites with consolidated PASS/FAIL table
python main.py --bench           # Run ECDSA vs. EdDSA performance preview
```

### A.2 Consolidated Verified Test Output Transcript

```text
=== python tests/test_rfc6979.py ===
[PASS] Cross-checked against 2 reference library(ies)
All secp256k1 / ECDSA / RFC 6979 tests passed!

=== python tests/test_rfc8032.py ===
[PASS] Layers 1 & 2: Curve constants, group law, encoding/decoding
[PASS] Layer 3: Key expansion & RFC 8032 clamping
[PASS] Layer 4: Keygen, sign, verify roundtrip & deterministic signing
[PASS] Layer 4: All negative & malleability checks rejected
[PASS] RFC 8032 Section 7.1 official test vectors (TEST 1, TEST 2, TEST 3)
[PASS] Cross-verification with PyNaCl
[PASS] Cross-verification with cryptography
All Ed25519 tests passed!

=== python tests/test_attacks.py ===
[PASS] Attack 1A: ECDSA nonce reuse key recovery, forgery & deterministic fixes
[PASS] Attack 1B: Biased & weak-PRNG single-signature ECDSA key recovery
[PASS] Attack 2A: ECDSA (r, N-s) malleability, txid/Merkle change & low-s rejection
[PASS] Attack 2B: EdDSA rejects mutated (R, L-S) and non-canonical (R, S+L)
[PASS] Attack 3: Replay exploit drains 3x unprotected; account_nonce blocks it (EdDSA & ECDSA)
[PASS] DualSchemeBlockchain: mixed ECDSA+EdDSA block valid; tampering detected
All Phase D security attack tests passed!
```

### A.3 Technical Oral Defense Q&A Quick Reference

- **Q1 (Akram / Math): Why is modular square root decompression so fast on `secp256k1`?**  
  Because $P \equiv 3 \pmod 4$, so $(P+1)/4$ is an integer and $y = (x^3 + 7)^{(P+1)/4} \bmod P$ directly yields a square root without Tonelli–Shanks.
- **Q2 (Adlane / Curve): Why does Ed25519 need no `if/else` special cases in `point_add`?**  
  By the Bernstein–Lange completeness theorem, since $a = -1$ is a square and $d$ is a non-square modulo $p = 2^{255}-19$, denominators $1 \pm d x_1 x_2 y_1 y_2$ can never vanish for any pair of curve points.
- **Q3 (Adlane / Cofactor): What do the three RFC 8032 clamping masks accomplish?**  
  `h[0] &= 248` forces $8 \mid a$ to annihilate the 8-torsion subgroup $\mathcal{E}[8]$; `h[31] &= 127` keeps $a < 2^{255}$; `h[31] |= 64` fixes a constant 255-bit scalar length.
- **Q4 (Adem / Blockchain): Why does `Transaction` have both `to_bytes()` and `to_full_bytes()`?**  
  `to_bytes()` omits `signature` so it is the deterministic input signed and verified; `to_full_bytes()` includes `signature` so the Merkle leaf (`txid`) commits to the complete signed transaction.
- **Q5 (Yasser / Security): How is ECDSA nonce reuse detected on a live blockchain, and why doesn't EdDSA prevent Attack 3?**  
  Nonce reuse is detected by matching identical $r$ values across two distinct transactions from the same sender ($r = x(k \cdot G) \bmod N$). Attack 3 (replay) bypasses *both* ECDSA and EdDSA because digital signatures authenticate message bytes without ledger memory—requiring a stateful incrementing `account_nonce`.
- **Q6 (Phase E / Benchmarks): Why is our Python Ed25519 7× faster than our Python ECDSA, and does Ed25519 still win in C?**  
  In pure Python, most of the 7–30× gap reflects Adlane's extended projective coordinates, 4-bit base table, and Shamir's trick versus affine `mod_inv` per step (`python-ecdsa` closes the gap to `3.82 ms`). In native C (`OpenSSL`/`libsodium`), Ed25519 still genuinely wins by **3.65×–4.0× on verify** and **11.4×–13.3× on sign** due to inversion-free signing and fast $2^{255}-19$ reduction.

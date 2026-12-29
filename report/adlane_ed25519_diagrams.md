# Ed25519 (EdDSA) — Diagrams

Author: Hadjmoussa Adlane · Branch: `adlane`

## 1. Module Architecture

```mermaid
flowchart TD
    BASE["crypto/base.py<br/>SignatureScheme (ABC)<br/>generate_keypair · sign · verify"]

    subgraph EDDSA["crypto/eddsa.py — Layers 3 & 4"]
        EXP["expand_private_key(seed)<br/>SHA-512 + RFC 8032 clamping"]
        SCHEME["class EdDSAScheme(SignatureScheme)"]
        GEN["generate_keypair()"]
        DER["derive_public_key()"]
        SIGN["sign(private_key, message)"]
        VER["verify(public_key, message, signature)"]
    end

    subgraph CURVE["crypto/ed25519_curve.py — Layers 1 & 2"]
        CONST["Constants<br/>P · L · D · B · IDENTITY · SQRT_M1"]
        FIELD["mod_inv · is_on_curve"]
        GROUP["point_add (unified & complete)<br/>scalar_mult · ext_point_add/double"]
        FAST["Precomputed base table<br/>scalar_mult_base · Shamir double-scalar"]
        CODEC["encode_point · decode_point<br/>32-byte compression"]
    end

    subgraph TESTS["tests/test_rfc8032.py"]
        TV["RFC 8032 §7.1 test vectors"]
        NEG["Negative & malleability tests"]
        XREF["Cross-check vs PyNaCl / cryptography"]
    end

    BASE -->|implements| SCHEME
    SCHEME --> GEN & DER & SIGN & VER
    GEN --> DER
    DER --> EXP
    SIGN --> EXP
    SIGN --> FAST
    SIGN --> CODEC
    VER --> CODEC
    VER --> FAST
    VER --> GROUP
    EXP -.-> CONST
    FAST --> GROUP
    GROUP --> FIELD
    CODEC --> FIELD
    CODEC --> CONST
    TESTS --> SCHEME
    TESTS --> CURVE
```

## 2. Key Generation

```mermaid
flowchart LR
    S["secrets.token_bytes(32)<br/>32-byte seed"] --> H["SHA-512(seed)<br/>64-byte digest"]
    H --> CL["Clamp first 32 bytes<br/>h[0] &= 248<br/>h[31] &= 127<br/>h[31] |= 64"]
    CL --> A["scalar a<br/>255-bit, a ≡ 0 mod 8"]
    A --> SM["scalar_mult_base(a)<br/>a · B"]
    SM --> ENC["encode_point<br/>y LE || (x & 1) at bit 255"]
    ENC --> PK["public key (32 bytes)"]
    S --> OUT["private key = seed (32 bytes)"]
```

## 3. Signing (deterministic, RFC 8032 §5.1.6)

```mermaid
flowchart TD
    M["message M"] --> SIGN
    SK["private seed sk (32 B)"] --> EXP["expand_private_key(sk)"]
    EXP --> A["a (clamped scalar)"]
    EXP --> P["prefix (upper 32 B)"]

    P --> RH["SHA-512(prefix || M)"]
    M --> RH
    RH --> R["r = int_LE(...) mod L"]

    A --> AP["A = encode_point(a · B)"]
    R --> RP["R = encode_point(r · B)"]

    RP --> KH["SHA-512(R || A || M)"]
    AP --> KH
    M --> KH
    KH --> K["k = int_LE(...) mod L"]

    A --> SSUM
    R --> SSUM
    K --> SSUM["S = (r + k·a) mod L"]
    RP --> SIG["signature = R (32 B) || S LE (32 B) = 64 B"]
    SSUM --> SIG
```

## 4. Verification (with every rejection path)

```mermaid
flowchart TD
    IN["verify(pk, M, sig)"] --> LEN{"pk = 32 B?<br/>sig = 64 B?"}
    LEN -- no --> F["return False"]
    LEN -- yes --> SPLIT["R = sig[0:32]<br/>S = int_LE(sig[32:64])"]
    SPLIT --> SOK{"S < L?"}
    SOK -- no --> F
    SOK -- yes --> DEC{"decode_point(pk) → A<br/>decode_point(R) → R"}
    DEC -- invalid point --> F
    DEC -- ok --> KH["k = int_LE(SHA-512(R || pk || M)) mod L"]
    KH --> CMP{"S · B == R + k · A ?"}
    CMP -- yes --> OK["return True"]
    CMP -- no --> F
```

## 5. Security Properties → Code

```mermaid
flowchart LR
    ROOT["Ed25519 security"]
    ROOT --> COF["Cofactor h = 8"]
    COF --> SSA["Small-subgroup attacks"]
    SSA --> M1["h[0] and 248 → a multiple of 8<br/>a · T = O for all 8-torsion T"]
    ROOT --> LEN["Scalar shape"]
    LEN --> M2["h[31] and 127 → a less than 2^255"]
    LEN --> M3["h[31] or 64 → fixed 255-bit length<br/>no timing leak"]
    ROOT --> MAL["Malleability"]
    MAL --> M4["verify rejects S ≥ L<br/>no S + m·L twin signature"]
    ROOT --> NONCE["Nonce safety"]
    NONCE --> M5["r = SHA-512(prefix || M) mod L<br/>deterministic, no RNG dependency<br/>no ECDSA-style k-reuse recovery"]
    ROOT --> ADD["Complete addition"]
    ADD --> M6["a = -1 square, d non-square mod p<br/>denominators never zero<br/>one branchless formula"]
    ROOT --> ECDLP["ECDLP hardness"]
    ECDLP --> M7["Pollard's Rho O(√L) ≈ 2^126<br/>128-bit classical security<br/>32-byte keys"]
```

## 6. Signature Correctness (the one-line proof)

```mermaid
flowchart LR
    S["S = (r + k·a) mod L"] --> Q["S = r + k·a − q·L"]
    Q --> MUL["S·B = (r + k·a)·B − q·(L·B)"]
    MUL --> ORD["L·B = O  (B has exact order L)"]
    ORD --> RES["S·B = r·B + k·(a·B)"]
    RES --> FIN["S·B = R + k·A ✓"]
```

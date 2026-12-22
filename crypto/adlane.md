# Hadjmoussa Adlane — Twisted Edwards + EdDSA (Ed25519)

**Branch:** `adlane`  
**Interface:** Implements `SignatureScheme` from `crypto/base.py` (`generate_keypair`, `sign`, `verify`)

---

## File Plan

- `ed25519_curve.py` — **Layers 1 & 2** (Field/curve constants, unified `point_add`, `scalar_mult`, 32-byte point compression/decompression)
- `eddsa.py` — **Layers 3 & 4** (SHA-512 key expansion, private key clamping, `EdDSAScheme` implementing RFC 8032)
- `tests/test_rfc8032.py` — Unit tests, official RFC 8032 test vectors, and cross-checks against `PyNaCl` / `cryptography`

---

## Step 0 — Team Unblock (Optional, 10 min)

- [x] Inspect `crypto/base.py` to confirm exact method signatures and return types (`bytes` for keys & signatures)
- [x] Confirm with team whether final modules are imported from `crypto/` (avoid importing from hyphenated `adlane-eddsa/`)
- [x] _(If Adem/Yasser need EdDSA before math is finished)_ Provide temporary `PyNaCl` reference wrapper in `crypto/mock_or_ref.py`

---

## Layer 1 — Finite Field & Twisted Edwards Curve (`ed25519_curve.py`)

- [x] Define RFC 8032 constants:
  - `P = 2**255 - 19` (field prime)
  - `L = 2**252 + 27742317777372353535851937790883648493` (prime-order subgroup size)
  - `D = (-121665 * pow(121666, -1, P)) % P` (non-square curve constant)
  - `IDENTITY = (0, 1)` (neutral element)
  - `B = (Bx, By)` (official RFC 8032 base point)
  - `SQRT_M1 = pow(2, (P - 1) // 4, P)` ($\sqrt{-1} \bmod p$, needed for decompression)
- [x] Implement `mod_inv(x)` using `pow(x, P - 2, P)` (or `pow(x, -1, P)`)
- [x] Implement `is_on_curve(point)` checking `(-x*x + y*y - 1 - D*x*x*y*y) % P == 0`
- [x] **Sanity check:** `is_on_curve(IDENTITY) == True` and `is_on_curve(B) == True`

---

## Layer 2 — Group Operations & Compression (`ed25519_curve.py`)

- [x] Implement unified & complete `point_add(p1, p2)` (no `if/else` branches needed for doubling or identity)
- [x] Implement `scalar_mult(k, point)` using **Double-and-Add** starting from `result = IDENTITY`
- [x] Implement `encode_point(point) -> bytes` (32-byte little-endian `y` + `x & 1` parity stored in bit 255)
- [x] Implement `decode_point(data: bytes) -> tuple[int, int] | None`:
  - Check `len(data) == 32`, extract `sign_bit` from bit 255, clear bit 255 to get `y`, reject if `y >= P`
  - Compute `x2 = ((y*y - 1) * mod_inv(D*y*y + 1)) % P`
  - Compute candidate `x = pow(x2, (P + 3) // 8, P)` and handle the `SQRT_M1` branch
  - Reject if no valid root exists, or if `x == 0` and `sign_bit == 1`
  - Flip `x = P - x` if `(x & 1) != sign_bit`
- [x] **Sanity checks:**
  - `point_add(B, IDENTITY) == B`
  - `scalar_mult(L, B) == IDENTITY` (proves `B` has exact order `L`)
  - `decode_point(encode_point(B)) == B`

---

## Layer 3 — Key Expansion & Clamping (`eddsa.py`)

- [x] Implement `expand_private_key(seed: bytes) -> tuple[int, bytes]`:
  - Verify `len(seed) == 32`
  - Compute `h = bytearray(hashlib.sha512(seed).digest())` (64 bytes)
  - Clamp first 32 bytes (little-endian):
    - `h[0] &= 248` (clear bottom 3 bits → multiple of cofactor $h = 8$)
    - `h[31] &= 127` (clear bit 255 → $a < 2^{255}$)
    - `h[31] |= 64` (set bit 254 → fixed 255-bit length against timing leaks)
  - Parse `a = int.from_bytes(h[:32], "little")` and `prefix = bytes(h[32:])`
- [x] **Sanity check:** `a % 8 == 0` and `a.bit_length() == 255` for any random 32-byte seed

---

## Layer 4 — RFC 8032 Signing & Verification (`eddsa.py`)

- [x] Create `class EdDSAScheme(SignatureScheme)` inheriting from `crypto/base.py`
- [x] Implement `generate_keypair() -> tuple[bytes, bytes]`:
  - Generate `seed = secrets.token_bytes(32)`
  - Expand `a, _ = expand_private_key(seed)`
  - Compute `pubkey = encode_point(scalar_mult(a, B))`
  - Return `(seed, pubkey)`
- [x] Implement `sign(private_key: bytes, message: bytes) -> bytes`:
  - Expand `a, prefix = expand_private_key(private_key)`
  - Derive compressed `A_bytes = encode_point(scalar_mult(a, B))`
  - Deterministic nonce: `r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % L`
  - Commitment: `R_bytes = encode_point(scalar_mult(r, B))`
  - Challenge hash (compressed `R`, compressed `A`, raw `message`): `k = int.from_bytes(hashlib.sha512(R_bytes + A_bytes + message).digest(), "little") % L`
  - Response scalar: `S = (r + k * a) % L`
  - Return `R_bytes + S.to_bytes(32, "little")` (64 bytes)
- [x] Implement `verify(public_key: bytes, message: bytes, signature: bytes) -> bool`:
  - Check `len(public_key) == 32` and `len(signature) == 64`
  - Split `R_bytes, S_bytes = signature[:32], signature[32:]`
  - Malleability check: reject immediately if `S >= L`
  - Decompress `A = decode_point(public_key)` and `R = decode_point(R_bytes)` (return `False` if either is `None`)
  - Recompute `k = int.from_bytes(hashlib.sha512(R_bytes + public_key + message).digest(), "little") % L`
  - Return `scalar_mult(S, B) == point_add(R, scalar_mult(k, A))`

---

## Testing & Verification (`tests/test_rfc8032.py`)

- [x] Test valid `generate_keypair` → `sign` → `verify` returns `True`
- [x] Test deterministic signing: signing the same message twice outputs the exact same 64-byte signature
- [x] Test negative cases (all must return `False`):
  - Modified message (1 bit flipped)
  - Wrong public key
  - Modified signature / `S >= L` (malleability)
  - Corrupted/invalid compressed point bytes
- [x] Pass official **RFC 8032 Section 7.1 test vectors** (TEST 1 empty message, TEST 2 `0x72`, TEST 3 `0xaf82`)
- [x] Cross-verify against reference library (`PyNaCl` or `cryptography`):
  - Sign with custom `EdDSAScheme` → verify with reference library
  - Sign with reference library → verify with custom `EdDSAScheme`
- [x] _(Optional speed upgrade after tests pass)_ Switch `point_add`/`scalar_mult` to Extended Projective Coordinates `(X, Y, Z, T)` if benchmarks are slow

---

## Layer 5 & Report Section (For Final Deliverable + Oral Defense)

- [ ] **Twisted Edwards Curve Theory:** Finite field $\mathbb{F}_p$, $-x^2 + y^2 \equiv 1 + d x^2 y^2 \pmod p$, why $d$ non-square guarantees unified & complete addition
- [ ] **Cofactor & Security:** $N = 8 \cdot L$ ($h = 8$), small-order subgroup attacks, and how the 3 clamping masks neutralize cofactor leaks & timing leaks
- [ ] **EdDSA Correctness Proof:** Step-by-step proof of $S \cdot B = (r + ka) \cdot B = R + k \cdot A$, deterministic nonce vs. ECDSA nonce reuse, and 32-byte point compression
- [ ] **ECDLP Hardness Analysis:** Complexity table comparing Brute Force $O(L)$, Baby-Step Giant-Step $O(\sqrt{L})$ time / $O(\sqrt{L})$ RAM, and Pollard's Rho $O(\sqrt{L})$ time / $O(1)$ RAM ($\approx 2^{126}$ ops on Ed25519)

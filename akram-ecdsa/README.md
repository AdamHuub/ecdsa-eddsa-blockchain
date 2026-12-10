# Benzaid Akram — Finite Fields + ECDSA (`secp256k1`)

**Branch:** `akram`

## Checklist
- [ ] `math_utils.py`: Modular arithmetic helpers (`mod_inv`, `mod_sqrt`, Legendre symbol)
- [ ] `secp256k1.py`: Weierstrass curve ($y^2 = x^3 + 7 \pmod p$), point-at-infinity, point addition, doubling, `double-and-add`
- [ ] `ecdsa.py`: Implements `SignatureScheme` from `crypto/base.py` (`generate_keypair`, `sign`, `verify`)
- [ ] Extra hooks for Yasser's attacks:
  - `sign_with_nonce(private_key, message, k) -> (r, s)`
  - `verify_raw(public_key, message, r, s, enforce_low_s=False) -> bool`
- [ ] Unit tests passing **RFC 6979** test vectors + comparison with reference library (`ecdsa` / `cryptography`)
- [ ] Report section: $\mathbb{F}_p$, Weierstrass math, ECDSA correctness proof

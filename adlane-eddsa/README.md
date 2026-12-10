# Hadjmoussa Adlane — Twisted Edwards + EdDSA (`Ed25519`)

**Branch:** `adlane`

## Checklist
- [ ] `ed25519_curve.py`: Twisted Edwards curve ($-x^2 + y^2 = 1 + d x^2 y^2 \pmod p$, $p = 2^{255}-19$), unified/complete point addition, `double-and-add`
- [ ] `eddsa.py`: Implements `SignatureScheme` from `crypto/base.py` (`generate_keypair`, `sign`, `verify`) following **RFC 8032** (clamping, SHA-512, 32-byte point encoding/decoding)
- [ ] Unit tests passing **RFC 8032** test vectors + comparison with reference library (`PyNaCl` / `cryptography`)
- [ ] Report section: Twisted Edwards math, EdDSA correctness proof, ECDLP hardness (Pollard's rho, BSGS), cofactor ($h=8$) & small-order subgroups

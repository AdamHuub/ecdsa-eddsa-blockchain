# Mokdad Abdellah Yasser — Security Attacks + Integration Lead (Phase D)

**Branch:** `yasser`

## Checklist
- [ ] `ecdsa_nonce_reuse.py`: Demonstrate ECDSA nonce reuse & biased nonce attack (recover private key $d$ and forge a transaction)
- [ ] `ecdsa_malleability.py`: Demonstrate $(r, s) \to (r, n - s)$ malleability + `low-s` countermeasure
- [ ] `replay_attack.py`: Demonstrate transaction replay attack on the blockchain + `account_nonce` protection
- [ ] `main.py` (at repo root when integrated): CLI demo runner for the 15–20 min oral defense
- [ ] Report section: Security analysis of all 3 attacks, EdDSA's resistance to nonce/side-channel flaws, critical comparison

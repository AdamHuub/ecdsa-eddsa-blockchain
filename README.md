# ecdsa-eddsa-blockchain

A minimal blockchain implemented in Python featuring **ECDSA (`secp256k1`)** and **EdDSA (`Ed25519`)** digital signatures. Includes elliptic curve cryptography from scratch, signed transactions, block validation, proof of work, security analysis, and performance comparisons between both signature schemes.

**Module:** ARMO (Arithmétique Modulaire) — M1 SSI  


---

## Project Structure

```text
ARMO PROJECT/
├── crypto/
│   ├── __init__.py
│   ├── base.py                
│   ├── ed25519_curve.py       
│   ├── eddsa.py                
│   ├── secp256k1_curve.py      
│   └── ecdsa.py                
├── blockchain/
│   ├── __init__.py
│   ├── transaction.py          
│   ├── merkle.py               
│   ├── block.py                
│   └── chain.py                
├── attacks/
│   ├── __init__.py
│   ├── ecdsa_nonce_reuse.py   
│   ├── ecdsa_malleability.py   
│   └── replay_attack.py        
├── benchmarks/
│   └── run_benchmarks.py       
├── tests/
│   ├── test_rfc8032.py         
│   ├── test_rfc6979.py         
│   ├── test_blockchain.py     
│   └── test_attacks.py         
├── main.py                     
├── .gitignore
└── README.md
```

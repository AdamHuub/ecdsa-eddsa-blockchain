"""Tests unitaires et croisés pour secp256k1, ECDSA et RFC 6979."""

import hashlib
import sys
from pathlib import Path

# Ajoute la racine du projet au PYTHONPATH pour importer `crypto.*`.
ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import crypto.secp256k1_curve as curve
from crypto.base import SignatureScheme
from crypto.ecdsa import ECDSAScheme, rfc6979_nonce

# Imports optionnels : les tests restent exécutables sans installer ces librairies.
try:
    import ecdsa as ref_ecdsa  # type: ignore[import-not-found]

    HAS_REF_ECDSA = True
except ImportError:
    HAS_REF_ECDSA = False

try:
    from cryptography.hazmat.primitives import hashes as crypto_hashes
    from cryptography.hazmat.primitives import serialization as crypto_serialization
    from cryptography.hazmat.primitives.asymmetric import ec as crypto_ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


def test_curve_group_law_and_serialization() -> None:
    """Vérifie les axiomes de groupe (identité, inverse, ordre N) et l'encodage 33/65 octets."""
    # Élément neutre (point à l'infini) et générateur G doivent appartenir à secp256k1.
    assert curve.is_on_curve(curve.IDENTITY)
    assert curve.is_on_curve(curve.G)

    # L'inverse de G est (x, -y mod P) ; G + (-G) = IDENTITY et N*G = IDENTITY.
    neg_g = (curve.G[0], (-curve.G[1]) % curve.P)
    assert curve.is_on_curve(neg_g)
    assert curve.point_add(curve.G, curve.IDENTITY) == curve.G
    assert curve.point_add(curve.IDENTITY, curve.G) == curve.G
    assert curve.point_add(curve.G, neg_g) is curve.IDENTITY
    assert curve.point_double(curve.G) == curve.scalar_mult(2, curve.G)
    assert curve.scalar_mult(curve.N, curve.G) is curve.IDENTITY

    # Sérialisation compressée (33 octets) et non compressée (65 octets).
    comp = curve.encode_point(curve.G, compressed=True)
    uncomp = curve.encode_point(curve.G, compressed=False)
    assert len(comp) == 33 and comp[0] in (0x02, 0x03)
    assert len(uncomp) == 65 and uncomp[0] == 0x04
    assert curve.decode_point(comp) == curve.G
    assert curve.decode_point(uncomp) == curve.G

    # Rejet des encodages invalides ou hors corps F_P.
    assert curve.decode_point(b"") is None
    assert curve.decode_point(b"\x02" + curve.P.to_bytes(32, "big")) is None
    assert curve.decode_point(b"\x04" + b"\x00" * 64) is None


def test_rfc6979_vectors_and_nonce_properties() -> None:
    """Valide RFC 6979 sur un vecteur connu et documente le choix high-S vs low-S."""
    priv_hex = "0000000000000000000000000000000000000000000000000000000000000001"
    priv = bytes.fromhex(priv_hex)
    d = int.from_bytes(priv, "big")

    msg_a = b"Satoshi Nakamoto"
    h_a = hashlib.sha256(msg_a).digest()
    z_a = int.from_bytes(h_a, "big")

    # Vecteur de référence (r, low-S).
    # Choix actuel : ECDSAScheme.sign() ne force pas low-S (s <= N/2), donc il produit
    # high-S = N - low_s_ref. À garder ainsi si l'attaque de malléabilité est démontrée
    # ailleurs ; sinon, normaliser s dans sign() et attendre low_s_ref.
    r_ref = int("934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8", 16)
    low_s_ref = int("2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5", 16)
    high_s_ref = curve.N - low_s_ref
    k_ref = ((z_a + r_ref * d) * pow(high_s_ref, -1, curve.N)) % curve.N

    # Déterminisme : même (clé, hash) => même nonce ; message différent => nonce différent.
    k_1 = rfc6979_nonce(priv, h_a)
    k_2 = rfc6979_nonce(priv, h_a)
    assert k_1 == k_ref
    assert k_1 == k_2

    h_b = hashlib.sha256(b"autre message").digest()
    assert rfc6979_nonce(priv, h_b) != k_1

    # Dérivation de clé publique compressée, signature et vérification.
    scheme = ECDSAScheme()
    pub = scheme.derive_public_key(priv)
    assert pub.hex() == "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

    sig = scheme.sign(priv, msg_a)
    assert sig == r_ref.to_bytes(32, "big") + high_s_ref.to_bytes(32, "big")
    assert scheme.verify(pub, msg_a, sig) is True

    # Preuve explicite de malléabilité : la contrepartie low-S (r, N - s) reste valide ici.
    malleable_sig = r_ref.to_bytes(32, "big") + low_s_ref.to_bytes(32, "big")
    assert scheme.verify(pub, msg_a, malleable_sig) is True


def test_ecdsa_scheme_roundtrip_and_rejections() -> None:
    """Vérifie l'interface SignatureScheme, le déterminisme et le rejet des signatures invalides."""
    scheme = ECDSAScheme()
    assert isinstance(scheme, SignatureScheme)
    assert scheme.name == "ECDSA"

    priv, pub = scheme.generate_keypair()
    msg = b"Transaction ARMO M1 SSI"
    sig = scheme.sign(priv, msg)

    assert len(priv) == 32
    assert len(pub) == 33
    assert len(sig) == 64
    assert scheme.verify(pub, msg, sig) is True
    assert scheme.sign(priv, msg) == sig

    # Rejet si le message ou la clé publique change.
    assert scheme.verify(pub, msg + b"\x00", sig) is False
    _, other_pub = scheme.generate_keypair()
    assert scheme.verify(other_pub, msg, sig) is False

    # Rejet des altérations de bits, bornes [1, N-1] et mauvaises longueurs.
    tampered = bytearray(sig)
    tampered[-1] ^= 0x01
    assert scheme.verify(pub, msg, bytes(tampered)) is False

    for bad_sig in (
        b"\x00" * 64,
        curve.N.to_bytes(32, "big") + (1).to_bytes(32, "big"),
        (1).to_bytes(32, "big") + curve.N.to_bytes(32, "big"),
        b"\x00" * 63,
        b"\x00" * 65,
    ):
        assert scheme.verify(pub, msg, bad_sig) is False


def test_reference_libraries_cross_check() -> None:
    """Compare optionnellement clé publique et signature avec `ecdsa` et/ou `cryptography`."""
    scheme = ECDSAScheme()
    priv, pub = scheme.generate_keypair()
    msg = b"cross-check secp256k1"
    sig = scheme.sign(priv, msg)
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")

    checked = 0
    if HAS_REF_ECDSA:
        vk = ref_ecdsa.SigningKey.from_string(priv, curve=ref_ecdsa.SECP256k1).verifying_key
        assert vk.to_string("compressed") == pub
        assert vk.verify(
            sig, msg, hashfunc=hashlib.sha256, sigdecode=ref_ecdsa.util.sigdecode_string
        )
        checked += 1

    if HAS_CRYPTOGRAPHY:
        priv_key = crypto_ec.derive_private_key(
            int.from_bytes(priv, "big"), crypto_ec.SECP256K1()
        )
        pub_bytes = priv_key.public_key().public_bytes(
            crypto_serialization.Encoding.X962,
            crypto_serialization.PublicFormat.CompressedPoint,
        )
        assert pub_bytes == pub
        der_sig = encode_dss_signature(r, s)
        priv_key.public_key().verify(der_sig, msg, crypto_ec.ECDSA(crypto_hashes.SHA256()))
        checked += 1

    if checked == 0:
        print("[SKIP] Neither python-ecdsa nor cryptography is installed")
    else:
        print(f"[PASS] Cross-checked against {checked} reference library(ies)")


if __name__ == "__main__":
    test_curve_group_law_and_serialization()
    test_rfc6979_vectors_and_nonce_properties()
    test_ecdsa_scheme_roundtrip_and_rejections()
    test_reference_libraries_cross_check()
    print("All secp256k1 / ECDSA / RFC 6979 tests passed!")
"""RFC 6979 and secp256k1/ECDSA tests."""

import hashlib
import sys
from pathlib import Path
import crypto.secp256k1_curve as curve
from crypto.ecdsa import ECDSAScheme, rfc6979_nonce

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)




def test_curve_constants_and_group_law() -> None:
    assert curve.is_on_curve(curve.G)
    assert curve.is_on_curve(curve.IDENTITY) is True
    assert curve.point_add(curve.G, curve.IDENTITY) == curve.G
    assert curve.point_add(curve.G, (curve.G[0], (-curve.G[1]) % curve.P)) is curve.IDENTITY
    assert curve.scalar_mult(curve.N, curve.G) is curve.IDENTITY

    encoded = curve.encode_point(curve.G, compressed=True)
    assert len(encoded) == 33
    assert encoded.hex().startswith(("02", "03"))
    assert curve.decode_point(encoded) == curve.G
    assert curve.decode_point(curve.encode_point(curve.G, compressed=False)) == curve.G


def test_keypair_sign_verify_and_negative_cases() -> None:
    scheme = ECDSAScheme()
    assert scheme.name == "ECDSA"

    private_key, public_key = scheme.generate_keypair()
    assert len(private_key) == 32
    assert len(public_key) == 33

    message = b"ARMO M1 SSI secp256k1"
    signature = scheme.sign(private_key, message)
    assert len(signature) == 64
    assert scheme.verify(public_key, message, signature)
    assert scheme.sign(private_key, message) == signature

    bad_message = message + b"!"
    assert not scheme.verify(public_key, bad_message, signature)
    _, other_public_key = scheme.generate_keypair()
    assert not scheme.verify(other_public_key, message, signature)

    bad_signature = bytearray(signature)
    bad_signature[0] ^= 1
    assert not scheme.verify(public_key, message, bytes(bad_signature))
    assert not scheme.verify(public_key, message, b"\x00" * 64)
    assert not scheme.verify(b"\x00" * 33, message, signature)


def test_rfc6979_determinism() -> None:
    private_key = bytes.fromhex(
        "0000000000000000000000000000000000000000000000000000000000000001"
    )
    message_hash = hashlib.sha256(b"RFC 6979 secp256k1 test").digest()
    nonce = rfc6979_nonce(private_key, message_hash)
    assert 1 <= nonce < curve.N
    assert rfc6979_nonce(private_key, message_hash) == nonce


if __name__ == "__main__":
    test_curve_constants_and_group_law()
    test_keypair_sign_verify_and_negative_cases()
    test_rfc6979_determinism()
    print("All secp256k1 and RFC 6979 tests passed!")

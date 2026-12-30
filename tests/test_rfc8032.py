# Plain Python tests and speed benchmark for Ed25519

import secrets
import sys
import time
from pathlib import Path

ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

import crypto.ed25519_curve as curve
from crypto.base import SignatureScheme
from crypto.eddsa import EdDSAScheme, expand_private_key

try:
    import nacl.signing

    HAS_PYNACL = True
except ImportError:
    HAS_PYNACL = False

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False


# Check layer 1 & 2 curve math, group law, and point encoding/decoding
def test_layers_1_and_2() -> None:
    assert curve.is_on_curve(curve.IDENTITY)
    assert curve.is_on_curve(curve.B)
    assert (curve.SQRT_M1 * curve.SQRT_M1) % curve.P == curve.P - 1

    assert curve.point_add(curve.B, curve.IDENTITY) == curve.B
    assert curve.point_add(curve.B, curve.B) == curve.scalar_mult(2, curve.B)
    assert curve.to_affine(curve.ext_point_double(curve.EXT_B)) == curve.point_add(curve.B, curve.B)
    assert curve.scalar_mult(curve.L, curve.B) == curve.IDENTITY
    assert curve.scalar_mult_base(curve.L) == curve.IDENTITY
    assert curve.to_affine(
        curve.shamir_double_scalar_mult(7, curve.EXT_B, 11, curve.EXT_B)
    ) == curve.scalar_mult(18, curve.B)
    assert curve.point_add(curve.B, curve.scalar_mult(-1, curve.B)) == curve.IDENTITY

    encoded_b = curve.encode_point(curve.B)
    assert encoded_b.hex() == "5866666666666666666666666666666666666666666666666666666666666666"
    assert curve.decode_point(encoded_b) == curve.B

    assert curve.decode_point(b"") is None
    assert curve.decode_point(curve.P.to_bytes(32, "little")) is None
    assert curve.decode_point((1 | (1 << 255)).to_bytes(32, "little")) is None

    non_curve_y = next(
        cand
        for cand in range(2, 20)
        if curve.decode_point(cand.to_bytes(32, "little")) is None
    )
    assert curve.decode_point(non_curve_y.to_bytes(32, "little")) is None
    print("[PASS] Layers 1 & 2: Curve constants, group law, encoding/decoding")


# Check layer 3 SHA-512 key expansion and RFC 8032 clamping bits
def test_layer_3_key_expansion() -> None:
    for _ in range(10):
        seed = secrets.token_bytes(32)
        a, prefix = expand_private_key(seed)
        assert a % 8 == 0
        assert a.bit_length() == 255
        assert (a >> 254) == 1
        assert len(prefix) == 32
        assert expand_private_key(seed) == (a, prefix)

    for bad_seed in (b"", b"\x00" * 31, b"\x00" * 33):
        try:
            expand_private_key(bad_seed)
            raise AssertionError(f"Expected ValueError for seed length {len(bad_seed)}")
        except ValueError:
            pass
    print("[PASS] Layer 3: Key expansion & RFC 8032 clamping")


# Check layer 4 keygen, sign/verify roundtrip, and deterministic signing
def test_layer_4_roundtrip_and_determinism() -> None:
    scheme = EdDSAScheme()
    assert isinstance(scheme, SignatureScheme)
    assert scheme.name == "EdDSA"

    priv, pub = scheme.generate_keypair()
    assert len(priv) == 32
    assert len(pub) == 32

    for msg in (b"", b"hello blockchain", b"x" * 1024):
        sig = scheme.sign(priv, msg)
        assert len(sig) == 64
        assert scheme.verify(pub, msg, sig) is True

    msg = b"deterministic RFC 8032 check"
    assert scheme.sign(priv, msg) == scheme.sign(priv, msg)
    print("[PASS] Layer 4: Keygen, sign, verify roundtrip & deterministic signing")


# Check tampered messages/sigs, wrong keys, S >= L, and bad point encodings are rejected
def test_layer_4_negative_cases() -> None:
    scheme = EdDSAScheme()
    priv, pub = scheme.generate_keypair()
    msg = b"ARMO M1 SSI transaction"
    sig = scheme.sign(priv, msg)

    # 1-bit flipped in message
    bad_msg = bytearray(msg)
    bad_msg[0] ^= 1
    assert scheme.verify(pub, bytes(bad_msg), sig) is False

    # Wrong public key
    _, other_pub = scheme.generate_keypair()
    assert scheme.verify(other_pub, msg, sig) is False

    # 1-bit flipped in R and in S
    bad_r = bytearray(sig)
    bad_r[0] ^= 1
    assert scheme.verify(pub, msg, bytes(bad_r)) is False

    bad_s = bytearray(sig)
    bad_s[32] ^= 1
    assert scheme.verify(pub, msg, bytes(bad_s)) is False

    # Malleability: S >= L
    s_val = int.from_bytes(sig[32:], "little")
    if s_val + curve.L < (1 << 256):
        assert scheme.verify(pub, msg, sig[:32] + (s_val + curve.L).to_bytes(32, "little")) is False
    assert scheme.verify(pub, msg, sig[:32] + curve.L.to_bytes(32, "little")) is False

    # Invalid compressed points in public_key and R
    non_curve_y = next(
        cand
        for cand in range(2, 20)
        if curve.decode_point(cand.to_bytes(32, "little")) is None
    )
    for bad_pt in (
        curve.P.to_bytes(32, "little"),
        (1 | (1 << 255)).to_bytes(32, "little"),
        non_curve_y.to_bytes(32, "little"),
    ):
        assert scheme.verify(bad_pt, msg, sig) is False
        assert scheme.verify(pub, msg, bad_pt + sig[32:]) is False

    # Invalid lengths
    for bad_len in (31, 33):
        assert scheme.verify(b"\x00" * bad_len, msg, sig) is False
    for bad_sig_len in (63, 65):
        assert scheme.verify(pub, msg, b"\x00" * bad_sig_len) is False

    print("[PASS] Layer 4: All negative & malleability checks rejected")


# Check against official RFC 8032 section 7.1 test vectors (TEST 1, 2, 3)
def test_rfc8032_vectors() -> None:
    scheme = EdDSAScheme()
    vectors = [
        (
            "TEST 1 (empty message)",
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "TEST 2 (0x72)",
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "TEST 3 (0xaf82)",
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]

    for label, sk_hex, pk_hex, msg_hex, sig_hex in vectors:
        sk = bytes.fromhex(sk_hex)
        pk = bytes.fromhex(pk_hex)
        msg = bytes.fromhex(msg_hex)
        expected_sig = bytes.fromhex(sig_hex)
        assert scheme.derive_public_key(sk) == pk, f"{label}: pubkey mismatch"
        assert scheme.sign(sk, msg) == expected_sig, f"{label}: signature mismatch"
        assert scheme.verify(pk, msg, expected_sig) is True, f"{label}: verify failed"

    print("[PASS] RFC 8032 Section 7.1 official test vectors (TEST 1, TEST 2, TEST 3)")


# Cross-check signatures against PyNaCl and cryptography if installed
def test_cross_verify_reference_libs() -> None:
    scheme = EdDSAScheme()
    seed, pub = scheme.generate_keypair()
    msg = b"cross-check with reference libraries"
    custom_sig = scheme.sign(seed, msg)

    if HAS_PYNACL:
        nacl_sk = nacl.signing.SigningKey(seed)
        nacl_vk = nacl.signing.VerifyKey(pub)
        assert bytes(nacl_sk.verify_key) == pub
        assert custom_sig == nacl_sk.sign(msg).signature
        nacl_vk.verify(msg, custom_sig)
        assert scheme.verify(pub, msg, nacl_sk.sign(msg).signature) is True
        print("[PASS] Cross-verification with PyNaCl")
    else:
        print("[SKIP] PyNaCl not installed")

    if HAS_CRYPTOGRAPHY:
        crypto_sk = Ed25519PrivateKey.from_private_bytes(seed)
        crypto_pk = Ed25519PublicKey.from_public_bytes(pub)
        assert custom_sig == crypto_sk.sign(msg)
        crypto_pk.verify(custom_sig, msg)
        assert scheme.verify(pub, msg, crypto_sk.sign(msg)) is True
        print("[PASS] Cross-verification with cryptography")
    else:
        print("[SKIP] cryptography not installed")


# Run fn a bunch of times and return average time in ms
def _measure_ms(fn, iterations: int) -> float:
    t0 = time.perf_counter()
    for _ in range(iterations):
        fn()
    return ((time.perf_counter() - t0) / iterations) * 1000.0


# Compare our Python Ed25519 speed against PyNaCl and OpenSSL
def benchmark_speed() -> None:
    scheme = EdDSAScheme()
    msg = b"ARMO M1 SSI Ed25519 speed comparison benchmark"
    seed, pub = scheme.generate_keypair()
    sig = scheme.sign(seed, msg)

    custom_iters = 50
    lib_iters = 500

    results = []

    custom_kg = _measure_ms(scheme.generate_keypair, custom_iters)
    custom_sign = _measure_ms(lambda: scheme.sign(seed, msg), custom_iters)
    custom_verify = _measure_ms(lambda: scheme.verify(pub, msg, sig), custom_iters)
    results.append(("Custom EdDSA (Python)", custom_kg, custom_sign, custom_verify))

    if HAS_PYNACL:
        nacl_sk = nacl.signing.SigningKey(seed)
        nacl_vk = nacl.signing.VerifyKey(pub)
        results.append((
            "PyNaCl (libsodium C)",
            _measure_ms(nacl.signing.SigningKey.generate, lib_iters),
            _measure_ms(lambda: nacl_sk.sign(msg), lib_iters),
            _measure_ms(lambda: nacl_vk.verify(msg, sig), lib_iters),
        ))

    if HAS_CRYPTOGRAPHY:
        crypto_sk = Ed25519PrivateKey.from_private_bytes(seed)
        crypto_pk = Ed25519PublicKey.from_public_bytes(pub)
        results.append((
            "cryptography (OpenSSL)",
            _measure_ms(Ed25519PrivateKey.generate, lib_iters),
            _measure_ms(lambda: crypto_sk.sign(msg), lib_iters),
            _measure_ms(lambda: crypto_pk.verify(sig, msg), lib_iters),
        ))

    print("\n" + "=" * 86)
    print("Ed25519 SPEED COMPARISON (Extended Projective + 4-bit Base Table + Shamir)")
    print("=" * 86)
    print(
        f"{'Implementation':<25} | {'Keygen (ms)':>11} | {'Sign (ms)':>10} | "
        f"{'Verify (ms)':>11} | {'Verify ops/s':>12} | {'vs Custom':>10}"
    )
    print("-" * 86)

    for name, kg_ms, s_ms, v_ms in results:
        ops_s = 1000.0 / v_ms
        ratio = custom_verify / v_ms
        speed_label = "1.0x" if name.startswith("Custom") else f"{ratio:.1f}x faster"
        print(
            f"{name:<25} | {kg_ms:>11.4f} | {s_ms:>10.4f} | "
            f"{v_ms:>11.4f} | {ops_s:>12.1f} | {speed_label:>10}"
        )

    print("=" * 86)
    print(
        f"Sizes -> Private seed: {len(seed)} bytes | "
        f"Public key: {len(pub)} bytes | Signature: {len(sig)} bytes"
    )


if __name__ == "__main__":
    test_layers_1_and_2()
    test_layer_3_key_expansion()
    test_layer_4_roundtrip_and_determinism()
    test_layer_4_negative_cases()
    test_rfc8032_vectors()
    test_cross_verify_reference_libs()
    print("\nAll Ed25519 tests passed!")
    benchmark_speed()

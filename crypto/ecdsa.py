import hashlib
import hmac
import secrets
from typing import Tuple

from .base import SignatureScheme
from .secp256k1_curve import G, IDENTITY, N, decode_point, encode_point, scalar_mult

from .secp256k1_curve import point_add

# Convertit un tableau d'octets en entier big-endian tronqué à qlen bits (RFC 6979).
def bits2int(data: bytes, qlen: int) -> int:
    value = int.from_bytes(data, "big")
    excess = len(data) * 8 - qlen
    if excess > 0:
        value >>= excess
    return value

# Sérialise un entier en 32 octets big-endian.
def int2octets(value: int) -> bytes:
    return value.to_bytes(32, "big")

# Réduit un hash d'octets modulo N et le retourne encodé sur 32 octets.
def bits2octets(data: bytes) -> bytes:
    return int2octets(bits2int(data, 256) % N)

# Génère le nonce déterministe k in [1, N-1] via HMAC-SHA256 selon la RFC 6979.
def rfc6979_nonce(private_key: bytes, message_hash: bytes) -> int:
    if not isinstance(private_key, (bytes, bytearray, memoryview)):
        raise TypeError("private key must be bytes")
    private_key = bytes(private_key)
    if len(private_key) != 32:
        raise ValueError("ECDSA private key must be exactly 32 bytes")

    d = int.from_bytes(private_key, "big")
    if not 1 <= d < N:
        raise ValueError("Private key is outside the valid secp256k1 range")
    if not isinstance(message_hash, (bytes, bytearray, memoryview)):
        raise TypeError("message_hash must be bytes")
    h1 = bytes(message_hash)

    x = int2octets(d)
    h1 = bits2octets(h1)
    # RFC 6979 seeds its HMAC state with the private key and reduced message hash.
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()

    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < N:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


# Public aliases useful to tests and downstream code.
generate_rfc6979_nonce = rfc6979_nonce
rfc6979 = rfc6979_nonce


class ECDSAScheme(SignatureScheme):
    name: str = "ECDSA"
    # Valide d in [1, N-1] et retourne la clé publique compressée Q = d*G (33 octets).
    def derive_public_key(self, private_key: bytes) -> bytes:
        if not isinstance(private_key, (bytes, bytearray, memoryview)):
            raise TypeError("private key must be bytes")
        private_key = bytes(private_key)
        if len(private_key) != 32:
            raise ValueError("ECDSA private key must be exactly 32 bytes")
        d = int.from_bytes(private_key, "big")
        if not 1 <= d < N:
            raise ValueError("Private key is outside the valid secp256k1 range")
        return encode_point(scalar_mult(d, G), compressed=True)
    
    # Génère aléatoirement une clé privée d in [1, N-1] et dérive sa clé publique associée
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        while True:
            private_key = secrets.token_bytes(32)
            d = int.from_bytes(private_key, "big")
            if 1 <= d < N:
                return private_key, self.derive_public_key(private_key)

    # Signe message (SHA-256) avec nonce RFC 6979 et retourne r || s sur 64 octets.
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        if not isinstance(private_key, (bytes, bytearray, memoryview)):
            raise TypeError("private key must be bytes")
        private_key = bytes(private_key)
        if len(private_key) != 32:
            raise ValueError("ECDSA private key must be exactly 32 bytes")
        if not isinstance(message, (bytes, bytearray, memoryview)):
            raise TypeError("message must be bytes or bytearray")
        message_hash = hashlib.sha256(bytes(message)).digest()

        d = int.from_bytes(private_key, "big")
        if not 1 <= d < N:
            raise ValueError("Private key is outside the valid secp256k1 range")

        k = rfc6979_nonce(bytes(private_key), message_hash)
        r_point = scalar_mult(k, G)
        # ECDSA: r is the x-coordinate of kG; s = k^-1(z + r*d) mod N.
        r = r_point[0] % N
        z = bits2int(message_hash, N.bit_length())
        s = (pow(k, -1, N) * (z + r * d)) % N
        if r == 0 or s == 0:
            raise ValueError("ECDSA signature computation produced an invalid value")
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    # Vérifie la signature (r, s) : calcule u1*G + u2*Q et contrôle que x mod N == r.
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if (
            not isinstance(public_key, (bytes, bytearray, memoryview))
            or not isinstance(message, (bytes, bytearray, memoryview))
            or not isinstance(signature, (bytes, bytearray, memoryview))
            or len(signature) != 64
        ):
            return False

        pub = decode_point(bytes(public_key))
        if pub is None:
            return False
        sig = bytes(signature)
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False

        message_hash = hashlib.sha256(bytes(message)).digest()
        z = bits2int(message_hash, N.bit_length())
        w = pow(s, -1, N)
        u1 = z * w % N
        u2 = r * w % N
        

        point = point_add(scalar_mult(u1, G), scalar_mult(u2, pub))
        return point is not IDENTITY and point[0] % N == r

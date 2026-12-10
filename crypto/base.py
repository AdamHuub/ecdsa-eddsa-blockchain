from abc import ABC, abstractmethod
from typing import Tuple


class SignatureScheme(ABC):
    """Shared interface for both ECDSA (secp256k1) and EdDSA (Ed25519)."""

    name: str  # "ECDSA" or "EdDSA"

    @abstractmethod
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """Return (private_key_bytes, public_key_bytes)."""
        raise NotImplementedError

    @abstractmethod
    def sign(self, private_key: bytes, message: bytes) -> bytes:
        """Sign raw message bytes and return signature bytes."""
        raise NotImplementedError

    @abstractmethod
    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Return True if signature is valid for (public_key, message), else False."""
        raise NotImplementedError

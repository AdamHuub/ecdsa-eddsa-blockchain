
import json
import math
from crypto.base import SignatureScheme


class Transaction:

    def __init__(
        self,
        sender: bytes,
        recipient: str,
        amount: float,
        account_nonce: int,
        timestamp: float,
        scheme_type: str
    ):
        self.sender = sender
        self.recipient = recipient
        self.amount = amount
        self.account_nonce = account_nonce
        self.timestamp = timestamp
        self.scheme_type = scheme_type
        self.signature: bytes | None = None

    def is_valid(self) -> bool:

        if not isinstance(self.sender, bytes) or not self.sender:
            return False

        if not isinstance(self.recipient, str) or not self.recipient:
            return False

        if (
            isinstance(self.amount, bool)
            or not isinstance(self.amount, (int, float))
            or not math.isfinite(self.amount)
            or self.amount <= 0
        ):
            return False

        if (
            isinstance(self.account_nonce, bool)
            or not isinstance(self.account_nonce, int)
            or self.account_nonce < 0
        ):
            return False

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or not math.isfinite(self.timestamp)
            or self.timestamp < 0
        ):
            return False

        if self.scheme_type not in ("ECDSA", "EdDSA"):
            return False

        return True

    def to_bytes(self) -> bytes:
        data = {
            "sender": self.sender.hex(),
            "recipient": self.recipient,
            "amount": self.amount,
            "account_nonce": self.account_nonce,
            "timestamp": self.timestamp,
            "scheme_type": self.scheme_type
        }

        return json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        ).encode("utf-8")

    def to_dict(self) -> dict:
        return {
            "sender": self.sender.hex(),
            "recipient": self.recipient,
            "amount": self.amount,
            "account_nonce": self.account_nonce,
            "timestamp": self.timestamp,
            "scheme_type": self.scheme_type,
            "signature": (
                self.signature.hex()
                if self.signature is not None
                else None
            )
        }

    def to_full_bytes(self) -> bytes:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        ).encode("utf-8")

    def sign(
        self,
        private_key: bytes,
        scheme: SignatureScheme
    ) -> None:

        if not self.is_valid():
            raise ValueError("Invalid transaction")

        if scheme.name != self.scheme_type:
            raise ValueError("Signature scheme mismatch")

        if self.signature is not None:
            raise ValueError("Transaction is already signed")

        self.signature = scheme.sign(
            private_key,
            self.to_bytes()
        )

    def verify(self, scheme: SignatureScheme) -> bool:

        if not self.is_valid():
            return False

        if self.signature is None:
            return False

        if scheme.name != self.scheme_type:
            return False

        return scheme.verify(
            self.sender,
            self.to_bytes(),
            self.signature
        )

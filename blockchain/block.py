
import hashlib
import json
import time

# Support both package import (from repo root) and direct script import (inside blockchain/)
try:
    from .merkle import MerkleTree
except ImportError:
    from merkle import MerkleTree


class Block:

    def __init__(
        self,
        index: int,
        transactions: list,
        prev_hash: str
    ):
        self.index = index
        self.timestamp = time.time()
        self.transactions = transactions

        self.merkle_root = (
            MerkleTree(transactions).get_root().hex()
        )

        self.prev_hash = prev_hash
        self.pow_nonce = 0
        self.block_hash = self.calculate_hash()

    def calculate_hash(self) -> str:

        block_data = {
            "index": self.index,
            "timestamp": self.timestamp,
            "merkle_root": self.merkle_root,
            "prev_hash": self.prev_hash,
            "pow_nonce": self.pow_nonce
        }

        encoded_data = json.dumps(
            block_data,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False
        ).encode("utf-8")

        return hashlib.sha256(encoded_data).hexdigest()

    def mine_block(self, difficulty: int) -> None:

        if not 1 <= difficulty <= 64:
            raise ValueError(
                "Difficulty must be between 1 and 64"
            )

        target = "0" * difficulty

        while not self.block_hash.startswith(target):
            self.pow_nonce += 1
            self.block_hash = self.calculate_hash()

    def to_dict(self) -> dict:

        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": [
                tx.to_dict()
                for tx in self.transactions
            ],
            "merkle_root": self.merkle_root,
            "prev_hash": self.prev_hash,
            "pow_nonce": self.pow_nonce,
            "block_hash": self.block_hash
        }

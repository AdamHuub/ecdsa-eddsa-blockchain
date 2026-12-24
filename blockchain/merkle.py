
import hashlib


class MerkleTree:

    def __init__(self, transactions):
        self.transactions = transactions
        self.root = None
        self.build_tree()

    def hash_transaction(self, transaction):
        return hashlib.sha256(
            transaction.to_full_bytes()
        ).digest()

    def hash_pair(self, hash1, hash2):
        return hashlib.sha256(
            hash1 + hash2
        ).digest()

    def build_tree(self):

        # Empty tree root
        if not self.transactions:
            self.root = hashlib.sha256(b"").digest()
            return

        # Hash every transaction
        level = [
            self.hash_transaction(tx)
            for tx in self.transactions
        ]

        # Build the tree
        while len(level) > 1:

            if len(level) % 2 == 1:
                level.append(level[-1])

            next_level = []

            for i in range(0, len(level), 2):
                combined_hash = self.hash_pair(
                    level[i],
                    level[i + 1]
                )

                next_level.append(combined_hash)

            level = next_level

        self.root = level[0]

    def get_root(self):
        return self.root

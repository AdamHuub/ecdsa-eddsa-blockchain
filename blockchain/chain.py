
# Support both package import (from repo root) and direct script import (inside blockchain/)
try:
    from .block import Block
    from .merkle import MerkleTree
except ImportError:
    from block import Block
    from merkle import MerkleTree


class Blockchain:

    def __init__(self, difficulty: int = 3):

        if not 1 <= difficulty <= 64:
            raise ValueError(
                "Difficulty must be between 1 and 64"
            )

        self.chain: list[Block] = []
        self.difficulty = difficulty

        self.create_genesis_block()

    def create_genesis_block(self):

        genesis = Block(
            index=0,
            transactions=[],
            prev_hash="0"
        )

        genesis.mine_block(self.difficulty)

        self.chain.append(genesis)

    def get_latest_block(self) -> Block:
        return self.chain[-1]

    def add_block(self, transactions: list) -> Block:

        if not transactions:
            raise ValueError(
                "A regular block needs transactions"
            )

        for tx in transactions:

            if not tx.is_valid():
                raise ValueError("Invalid transaction")

            if tx.signature is None:
                raise ValueError(
                    "Transaction must be signed"
                )

        previous_block = self.get_latest_block()

        new_block = Block(
            index=len(self.chain),
            transactions=transactions,
            prev_hash=previous_block.block_hash
        )

        new_block.mine_block(self.difficulty)

        self.chain.append(new_block)

        return new_block

    def validate_chain(self) -> bool:

        if not self.chain:
            return False

        for i, current in enumerate(self.chain):

            # Index validation
            if current.index != i:
                return False

            # Hash integrity
            if current.block_hash != current.calculate_hash():
                return False

            # Proof of Work
            if not current.block_hash.startswith(
                "0" * self.difficulty
            ):
                return False

            # Merkle root validation
            calculated_root = (
                MerkleTree(current.transactions)
                .get_root()
                .hex()
            )

            if current.merkle_root != calculated_root:
                return False

            # Genesis block
            if i == 0:

                if current.prev_hash != "0":
                    return False

                if current.transactions:
                    return False

            # Remaining blocks
            else:

                previous = self.chain[i - 1]

                if current.prev_hash != previous.block_hash:
                    return False

                if not current.transactions:
                    return False

                for tx in current.transactions:

                    if not tx.is_valid():
                        return False

                    if tx.signature is None:
                        return False

        return True

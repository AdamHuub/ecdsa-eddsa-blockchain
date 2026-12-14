import hashlib


class MerkleTree:

    def __init__(self, transactions):
        self.transactions = transactions
        self.root = None
        self.build_tree()                      # build the tree right away

    def hash_transaction(self, transaction):
        # one transaction -> one hash
        return hashlib.sha256(transaction.to_bytes()).digest()

    def hash_pair(self, hash1, hash2):
        # two hashes -> one hash
        return hashlib.sha256(hash1 + hash2).digest()

    def build_tree(self):
        if not self.transactions:
            raise ValueError("Need at least one transaction")

        # Bottom level: hash every transaction
        level = [self.hash_transaction(tx) for tx in self.transactions]

        # Combine pairs until one hash remains
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])        # duplicate last if odd

            next_level = []
            for i in range(0, len(level), 2):
                next_level.append(self.hash_pair(level[i], level[i + 1]))

            level = next_level

        self.root = level[0]                   # save the root on the object

    def get_root(self):
        return self.root


# __init__()          Receives and stores transactions, builds the tree
# hash_transaction()  Converts one transaction into a SHA-256 hash
# hash_pair()         Combines two hashes and hashes the result
# build_tree()        Builds all levels until only one hash remains
# get_root()          Returns the final Merkle Root

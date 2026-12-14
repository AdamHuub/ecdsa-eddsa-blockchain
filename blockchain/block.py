import hashlib
import json
import time
from merkle import MerkleTree

class Block:

    def __init__(
        self,
        index: int,
        timestamp: float,
        transactions: list,
        prev_hash: str,
    ):

        self.index: int = index
        self.timestamp: float = timestamp
        self.transactions: list = transactions
        self.merkle_root: str = MerkleTree(transactions).get_root().hex()
        self.prev_hash: str = prev_hash
        self.pow_nonce: int = 0
        self.block_hash: str = self.calculate_hash()


    def calcualte_hash(self):

        block_data = {
                "index": self.index,
                "timestamp": self.timestamp,
                "merkle_root": self.merkle_root,
                "prev_hash": self.prev_hash,
                "pow_nonce": self.pow_nonce
        }

        encoded_data = json.dumps(block_data,sort_keys=True).encode()

        # Calculate SHA-256
        return hashlib.sha256(encoded_data).hexdigest()
    
    # hadi proof of work 
    def mine_block():






 
    # mine_block()	Searches for a valid hash according to difficulty. proof of work
    # to_dict()	Converts block information into a dictionary.

from chain import Blockchain

blockchain = Blockchain(difficulty=2)

print("Genesis created:")
print(blockchain.get_latest_block().to_dict())

print("Chain valid:", blockchain.validate_chain())

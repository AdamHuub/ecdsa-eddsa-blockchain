import json



class Transaction:

    def __init__(
        self,
        sender,
        recipient,
        amount,
        account_nonce,
        timestamp,
        scheme_type
    ):
        self.sender = sender
        self.recipient = recipient
        self.amount = amount
        self.account_nonce = account_nonce
        self.timestamp = timestamp
        self.scheme_type = scheme_type
        self.signature = None

    
    def to_bytes(self):
     data = {
        "sender": self.sender,
        "recipient": self.recipient,
        "amount": self.amount,
        "account_nonce": self.account_nonce,
        "timestamp": self.timestamp,
        "scheme_type": self.scheme_type
    }

     return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":")
     ).encode("utf-8")


    def is_valid(self):

        if not self.sender or not self.recipient:
            return False

        if self.amount <= 0:
            return False

        if self.account_nonce < 0:
            return False

        if self.scheme_type not in ["ECDSA", "EdDSA"]:
            return False

        return True

   

    # Sign transaction using ECDSA or EdDSA
    def sign(self, private_key, scheme):

        if not self.is_valid():
            raise ValueError("Invalid transaction")

        message = self.to_bytes()

        self.signature = scheme.sign(private_key, message)
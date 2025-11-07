# hashing.py
from passlib.context import CryptContext

# Configure passlib with bcrypt
pwd_cxt = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=12  # Optional: set number of rounds
)

class Hash():
    @staticmethod
    def bcrypt(password: str):
        # Truncate password if it exceeds bcrypt's 72-byte limit
        if len(password.encode('utf-8')) > 72:
            password = password[:72]
        return pwd_cxt.hash(password)
    
    @staticmethod
    def verify(plain_password: str, hashed_password: str):
        # Truncate password if it exceeds bcrypt's 72-byte limit
        if len(plain_password.encode('utf-8')) > 72:
            plain_password = plain_password[:72]
        return pwd_cxt.verify(plain_password, hashed_password)
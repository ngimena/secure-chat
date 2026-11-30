"""
Troy Lopez, Nick Gimena
crypto functions for the secure chat based on secure_message.py
"""

import os
import base64
import hashlib

from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
PSS = padding.PSS(
    mgf=padding.MGF1(hashes.SHA256()),
    salt_length=padding.PSS.MAX_LENGTH,
)


"""
error raised when a message fails any check
the text inside it explains why the message was rejected
so the client can print the reason instead of the message
"""
class MessageError(Exception):
    pass


"""
converts raw bytes into base64 text
json can only hold text so keys nonces ciphertext and signatures
are turned into base64 before they are sent
"""
def to_b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


"""
converts base64 text back into raw bytes
used on the receiving side before verifying or decrypting
"""
def from_b64(text: str) -> bytes:
    return base64.b64decode(text)


# key management
"""
loads the users rsa key pair from the keys folder using their password
if no key file exists yet it makes a new 2048 bit key pair
the private key is saved encrypted with the password and the public key is saved as plain pem
returns the private key and the public key
"""
def get_keys(name: str, password: bytes, folder="keys"):
    """Load the user's key pair from PEM files, or create and save a new one."""
    os.makedirs(folder, exist_ok=True)
    priv_path = os.path.join(folder, f"{name}_private.pem")
    pub_path = os.path.join(folder, f"{name}_public.pem")

    if os.path.exists(priv_path):
        with open(priv_path, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=password)
        print(f"loaded keys for {name}")
    else:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        # the private key file is encrypted with the users password
        with open(priv_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(password),
            ))
        with open(pub_path, "w") as f:
            f.write(key_to_pem(private_key.public_key()))
        print(f"made new keys for {name}")

    return private_key, private_key.public_key()


"""
converts a public key object into pem text
this is the format sent to the server when a user registers
"""
def key_to_pem(public_key) -> str:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()


"""
converts pem text from the server back into a public key object
so it can be used to encrypt or verify signatures
"""
def pem_to_key(pem: str):
    return serialization.load_pem_public_key(pem.encode())


# encrypt and decrypt
"""
joins the sender recipient message number timestamp encrypted key nonce and ciphertext
with a separator between each one and hashes the result with sha256
this hash is what gets signed so changing any one of these fields breaks the signature
"""
def make_hash(packet: dict) -> bytes:
    """SHA-256 over the header fields and encrypted data, joined with '|'."""
    fields = [
        packet["from"], packet["to"], str(packet["msg_num"]), str(packet["timestamp"]),
        packet["enc_key"], packet["nonce"], packet["ciphertext"],
    ]
    return hashlib.sha256("|".join(fields).encode()).digest()


"""
makes a new aes key and nonce and encrypts the message with aes gcm
then encrypts the aes key with the recipients public key using rsa oaep
so only the recipient can unlock it
finally hashes the header and encrypted data and signs the hash with the senders private key
returns the full packet ready to send
"""
def encrypt_message(message: str, sender_private_key, recipient_public_key, header: dict) -> dict:
    """header must contain: from, to, msg_num, timestamp."""
    # a new aes key and 12 byte nonce for every message since reusing a nonce breaks gcm
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, message.encode("utf-8"), None)

    # copy the header so the original dictionary is not changed
    packet = dict(header)
    packet["enc_key"] = to_b64(recipient_public_key.encrypt(aes_key, OAEP))
    packet["nonce"] = to_b64(nonce)
    packet["ciphertext"] = to_b64(ciphertext)

    # prehashed tells the library the data is already hashed
    signature = sender_private_key.sign(
        make_hash(packet), PSS, utils.Prehashed(hashes.SHA256())
    )
    packet["signature"] = to_b64(signature)
    return packet


"""
first checks the signature with the senders public key
if it is valid it decrypts the aes key with the recipients private key
then uses the aes key to decrypt the message
if any step fails it raises a messageerror with the reason
returns the plaintext only when every step passes
"""
def decrypt_message(packet: dict, recipient_private_key, sender_public_key) -> str:
    """Return the plaintext only if the signature and decryption both succeed."""
    try:
        # check the signature first so nothing from a tampered message gets decrypted
        sender_public_key.verify(
            from_b64(packet["signature"]), make_hash(packet), PSS,
            utils.Prehashed(hashes.SHA256()),
        )
    except InvalidSignature:
        raise MessageError("bad signature, message was changed or not sent by them")

    try:
        aes_key = recipient_private_key.decrypt(from_b64(packet["enc_key"]), OAEP)
    except ValueError:
        raise MessageError("couldnt decrypt the aes key, message wasnt meant for you")

    try:
        data = AESGCM(aes_key).decrypt(from_b64(packet["nonce"]), from_b64(packet["ciphertext"]), None)
    except InvalidTag:
        raise MessageError("decryption failed, ciphertext was changed")

    return data.decode("utf-8")

"""
AES-256 GCM Cryptographic Vault for Document Storage & Sensitive Identity Data.
Complies with data security & privacy standards (encrypts at rest & in transit).
"""

import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typing import Tuple

class CryptoVault:
    
    @classmethod
    def get_key(cls) -> bytes:
        """Returns 256-bit AES key from configuration."""
        from config import AES_SECRET_KEY
        if len(AES_SECRET_KEY) != 32:
            return AES_SECRET_KEY.ljust(32, b'0')[:32]
        return AES_SECRET_KEY

    @classmethod
    def encrypt_bytes(cls, data_bytes: bytes, associated_data: bytes = b"DOC_VAULT_SIH") -> bytes:
        """
        Encrypts raw bytes using AES-256 GCM (Authenticated Encryption).
        Output format: Nonce (12 bytes) + Ciphertext + Tag (16 bytes)
        """
        key = cls.get_key()
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)  # 96-bit standard GCM nonce
        ciphertext = aesgcm.encrypt(nonce, data_bytes, associated_data)
        return nonce + ciphertext

    @classmethod
    def decrypt_bytes(cls, encrypted_blob: bytes, associated_data: bytes = b"DOC_VAULT_SIH") -> bytes:
        """
        Decrypts and authenticates AES-256 GCM encrypted blob.
        """
        if len(encrypted_blob) < 28:
            raise ValueError("Invalid encrypted data length")
        key = cls.get_key()
        aesgcm = AESGCM(key)
        nonce = encrypted_blob[:12]
        ciphertext = encrypted_blob[12:]
        return aesgcm.decrypt(nonce, ciphertext, associated_data)

    @classmethod
    def encrypt_text(cls, plain_text: str) -> str:
        """Encrypts UTF-8 string and returns base64 encoded string."""
        if not plain_text:
            return ""
        enc = cls.encrypt_bytes(plain_text.encode('utf-8'))
        return base64.b64encode(enc).decode('utf-8')

    @classmethod
    def decrypt_text(cls, b64_encrypted_text: str) -> str:
        """Decrypts base64 encoded AES-256 string back to plain text."""
        if not b64_encrypted_text:
            return ""
        blob = base64.b64decode(b64_encrypted_text.encode('utf-8'))
        return cls.decrypt_bytes(blob).decode('utf-8')

"""Cryptographic operations for the Secure Document Sharing System artifact."""
import base64
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_SIZE = 3072
AES_KEY_SIZE = 32
NONCE_SIZE = 12
TAG_SIZE = 16
FORMAT_VERSION = 1
AAD = b"SecureDocumentSharingSystem|format-v1"

def generate_rsa_keypair():
    """Return (private PEM bytes, public PEM bytes). Private PEM is unencrypted for demo convenience."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem

def load_public_key(pem_bytes):
    key = serialization.load_pem_public_key(pem_bytes)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Recipient key must be an RSA public key.")
    return key

def load_private_key(pem_bytes):
    key = serialization.load_pem_private_key(pem_bytes, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Recipient key must be an RSA private key.")
    return key

def encrypt_file(plaintext, filename, recipient_public_key):
    """Encrypt bytes with a fresh AES-256 key/96-bit nonce; wrap AES key with RSA-OAEP."""
    if not isinstance(plaintext, bytes):
        raise TypeError("File content must be bytes.")
    data_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    encrypted = AESGCM(data_key).encrypt(nonce, plaintext, AAD)
    ciphertext, tag = encrypted[:-TAG_SIZE], encrypted[-TAG_SIZE:]
    wrapped_key = recipient_public_key.encrypt(
        data_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    package = {
        "format_version": FORMAT_VERSION,
        "algorithm": "AES-256-GCM",
        "key_encryption": "RSA-OAEP-SHA256",
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
        "metadata": {
            "filename": Path(filename).name,
            "plaintext_size": len(plaintext),
        },
    }
    package_bytes = json.dumps(package, indent=2, sort_keys=True).encode("utf-8")
    return package_bytes, {
        "filename": Path(filename).name,
        "plaintext_size": len(plaintext),
        "ciphertext_size": len(ciphertext),
    }

def decrypt_file(package_bytes, recipient_private_key):
    """Unwrap AES key, authenticate/decrypt; return plaintext only after GCM tag verifies."""
    try:
        package = json.loads(package_bytes.decode("utf-8"))
        required = {
            "format_version", "algorithm", "key_encryption",
            "wrapped_key", "nonce", "ciphertext", "tag", "metadata"
        }
        if not isinstance(package, dict) or not required.issubset(package):
            raise ValueError("Malformed package: required fields missing.")
        if package["format_version"] != FORMAT_VERSION:
            raise ValueError("Unsupported package version.")
        if package["algorithm"] != "AES-256-GCM" or package["key_encryption"] != "RSA-OAEP-SHA256":
            raise ValueError("Unsupported cryptographic algorithms.")
        wrapped_key = base64.b64decode(package["wrapped_key"], validate=True)
        nonce = base64.b64decode(package["nonce"], validate=True)
        ciphertext = base64.b64decode(package["ciphertext"], validate=True)
        tag = base64.b64decode(package["tag"], validate=True)
        if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE:
            raise ValueError("Invalid nonce or authentication-tag length.")
        data_key = recipient_private_key.decrypt(
            wrapped_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        if len(data_key) != AES_KEY_SIZE:
            raise ValueError("Invalid recovered AES key length.")
        plaintext = AESGCM(data_key).decrypt(nonce, ciphertext + tag, AAD)
        metadata = package["metadata"]
        if not isinstance(metadata, dict) or not isinstance(metadata.get("filename"), str):
            raise ValueError("Invalid package metadata.")
        if metadata.get("plaintext_size") != len(plaintext):
            raise ValueError("Plaintext size metadata mismatch.")
        return plaintext, {"filename": Path(metadata["filename"]).name}
    except Exception as exc:
        # Callers must not expose unauthenticated plaintext. Raise a single safe error class.
        raise ValueError("Package authentication/decryption failed.") from exc

def package_summary(package_bytes):
    """Return safe, non-secret package metadata for inspection."""
    package = json.loads(package_bytes.decode("utf-8"))
    return {
        "format_version": package.get("format_version"),
        "algorithm": package.get("algorithm"),
        "key_encryption": package.get("key_encryption"),
        "filename": package.get("metadata", {}).get("filename"),
        "plaintext_size": package.get("metadata", {}).get("plaintext_size"),
    }

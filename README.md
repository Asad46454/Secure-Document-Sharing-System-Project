# Secure Document Sharing System

**Artifact:** 1 — Secure Document Sharing System  
**Course:** Introduction to Cryptography, BS Semester VII  
**Implementation:** Python, Streamlit, `cryptography`

## 1. Scope

A sender encrypts a file for an intended recipient. AES-256-GCM provides file confidentiality and authentication/integrity. RSA-OAEP with SHA-256 protects the randomly generated AES data-encryption key for the recipient. The recipient uses the corresponding RSA private key to recover the AES key and authenticate/decrypt the file.

This is an educational prototype, not a production-ready secure file-transfer service.

## 2. Requirements

- Python 3.10 or later
- Internet access for installing dependencies (not required to run after installation)

## 3. Setup

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

## 4. Run

```bash
streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`).

## 5. Usage

1. In the sidebar, generate a recipient RSA key pair.
2. Download the public key and send it to the sender through a trusted channel.
3. Keep the private key secret; download and store it securely.
4. Sender opens **Encrypt file**, uploads the recipient public key and selects a file.
5. Download the `.sds` encrypted package and transfer it to the recipient.
6. Recipient opens **Decrypt file**, uploads their private key and the `.sds` package.
7. The application releases a downloadable plaintext file only after AES-GCM authentication succeeds.

## 6. Cryptographic design

- Fresh 256-bit AES key for each file encryption.
- Fresh 96-bit nonce for each AES-GCM encryption.
- AES-GCM authentication tag: 128 bits.
- RSA key pair: 3072 bits, public exponent 65537.
- RSA-OAEP uses SHA-256 for both OAEP digest and MGF1.
- Fixed associated data binds the ciphertext to this package format version.
- The private key is never embedded in the exported package.

Never reuse an AES-GCM nonce with the same key. This implementation creates a fresh random key and nonce for each encryption operation.

## 7. Package format

The `.sds` file is UTF-8 JSON with the following fields:

| Field | Meaning |
|---|---|
| `format_version` | Package schema version (`1`) |
| `algorithm` | `AES-256-GCM` |
| `key_encryption` | `RSA-OAEP-SHA256` |
| `wrapped_key` | Base64 RSA-OAEP-encrypted AES key |
| `nonce` | Base64 12-byte GCM nonce |
| `ciphertext` | Base64 encrypted file bytes |
| `tag` | Base64 16-byte GCM authentication tag |
| `metadata.filename` | Basename of original file |
| `metadata.plaintext_size` | Original file size in bytes |

The package contains no recipient private key. Metadata is descriptive, not proof of sender or recipient identity.

## 8. Tests

Run:

```bash
pytest -v
```

The test suite checks correct round-trip recovery, wrong private-key rejection, ciphertext/tag/nonce tampering, malformed packages, empty files, and larger binary files. See `docs/test_evidence.md` for the recorded test evidence and interpretation.

## 9. Security limitations and trust assumptions

- The sender must obtain the genuine recipient public key. This prototype does not provide a certificate authority, identity verification, or a trusted public-key directory.
- A compromised sender or recipient endpoint can expose plaintext or private keys.
- The demo exports the private key without a passphrase for ease of classroom demonstration. Do not use this setting for real private-key storage.
- Private-key backup and loss recovery are outside this prototype. Losing the private key makes previously encrypted packages unrecoverable.
- A recipient who has downloaded plaintext can keep or redistribute it; key deletion cannot retract that copy.
- The app does not provide secure transport, access control, malware scanning, revocation, audit infrastructure, or production-grade key management.
- AES-GCM authentication protects ciphertext and associated data, but the descriptive filename is not authenticated as trusted identity metadata.
- Use only synthetic or authorized data. Do not test against real accounts, networks, or third-party systems without permission.

## 10. Artifact 1 coverage

This implementation covers the Artifact 1 functional requirements, suggested architecture, implementation plan, minimum test plan, and required deliverables in the supplied project brief. It does not implement optional extensions such as multiple recipients, metadata privacy, key rotation, or simulated revocation.

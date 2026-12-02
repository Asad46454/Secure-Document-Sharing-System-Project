import json
import streamlit as st
from pathlib import Path
from crypto_utils import (
    generate_rsa_keypair, load_public_key, load_private_key,
    encrypt_file, decrypt_file, package_summary, KEY_SIZE
)

st.set_page_config(page_title="Secure Document Sharing", page_icon="🔐", layout="wide")
st.title("🔐 Secure Document Sharing System")
st.caption("Educational prototype — AES-GCM file protection + RSA-OAEP key protection")

st.warning(
    "Classroom prototype only. Use synthetic or authorized files. "
    "Protect private keys carefully; this app does not provide production-grade identity verification, "
    "secure key distribution, endpoint protection, or backup management."
)

with st.sidebar:
    st.header("Key management")
    st.write(f"RSA key size: {KEY_SIZE} bits")
    st.write("Generate a recipient key pair, then share only the public key with the sender.")
    if st.button("Generate new recipient key pair"):
        private_pem, public_pem = generate_rsa_keypair()
        st.session_state["generated_private"] = private_pem
        st.session_state["generated_public"] = public_pem
        st.success("Key pair generated in this session.")

    if "generated_public" in st.session_state:
        st.download_button(
            "Download public key (shareable)",
            st.session_state["generated_public"],
            file_name="recipient_public.pem",
            mime="application/x-pem-file"
        )
        st.download_button(
            "Download private key (keep secret)",
            st.session_state["generated_private"],
            file_name="recipient_private.pem",
            mime="application/x-pem-file"
        )

tab_encrypt, tab_decrypt, tab_format = st.tabs(["Encrypt file", "Decrypt file", "Package format"])

with tab_encrypt:
    st.subheader("Sender: encrypt for the intended recipient")
    public_upload = st.file_uploader("Recipient public key (.pem)", type=["pem"], key="enc_pub")
    source_upload = st.file_uploader("Choose a file to encrypt", key="source_file")
    if st.button("Encrypt and create package", type="primary", disabled=(public_upload is None or source_upload is None)):
        try:
            public_key = load_public_key(public_upload.getvalue())
            package_bytes, details = encrypt_file(source_upload.getvalue(), source_upload.name, public_key)
            st.success("File encrypted and package authenticated successfully.")
            st.json({
                "original_filename": details["filename"],
                "original_size_bytes": details["plaintext_size"],
                "ciphertext_size_bytes": details["ciphertext_size"],
                "algorithm": "AES-256-GCM",
                "key_protection": "RSA-OAEP (SHA-256)",
                "nonce_bytes": 12,
                "authentication_tag_bytes": 16
            })
            st.download_button(
                "Download encrypted package",
                data=package_bytes,
                file_name=source_upload.name + ".sds",
                mime="application/json"
            )
        except Exception as exc:
            st.error(f"Encryption failed: {exc}")

with tab_decrypt:
    st.subheader("Recipient: recover and authenticate the original file")
    private_upload = st.file_uploader("Your private key (.pem)", type=["pem"], key="dec_priv")
    package_upload = st.file_uploader("Encrypted package (.sds / .json)", type=["sds", "json"], key="enc_package")
    if st.button("Authenticate and decrypt", disabled=(private_upload is None or package_upload is None)):
        try:
            private_key = load_private_key(private_upload.getvalue())
            plaintext, metadata = decrypt_file(package_upload.getvalue(), private_key)
            st.success("Authentication succeeded. The original file is ready.")
            st.write(f"Original filename: **{metadata['filename']}**")
            st.write(f"Recovered bytes: **{len(plaintext)}**")
            st.download_button(
                "Download decrypted original",
                data=plaintext,
                file_name=Path(metadata["filename"]).name,
                mime="application/octet-stream"
            )
        except Exception:
            st.error(
                "Decryption rejected. The private key may be incorrect, the package may be malformed, "
                "or its ciphertext/nonce/tag may have been modified. No plaintext was released."
            )

with tab_format:
    st.subheader("Documented encrypted package format")
    st.markdown(
        """
        The exported `.sds` file is UTF-8 JSON containing:
        - `format_version`: package format version
        - `algorithm`: authenticated-encryption algorithm identifier
        - `key_encryption`: RSA key-wrapping algorithm identifier
        - `wrapped_key`: RSA-OAEP-protected AES data key (Base64)
        - `nonce`: AES-GCM nonce (Base64)
        - `ciphertext`: encrypted file bytes (Base64)
        - `tag`: AES-GCM authentication tag (Base64)
        - `metadata`: original filename and plaintext byte count

        The recipient's private key is **never** placed in the package. The filename is descriptive
        metadata and should not be treated as trusted identity information.
        """
    )

"""
Exercise 06 - Secure Medical Document Exchange
Educational demonstration only. Uses fictional data, not real patient records.
Run: python exercise06.py
"""

import base64
import json
import os
import getpass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

BASE_DIR = Path(__file__).resolve().parent
KEY_DIR = BASE_DIR / "keys"
PACKAGE_FILE = BASE_DIR / "medical_package.json"
SOURCE_FILE = BASE_DIR / "medical_report.txt"
DECRYPTED_FILE = BASE_DIR / "decrypted_medical_report.txt"


def b64encode(data):
    return base64.b64encode(data).decode("ascii")


def b64decode(data):
    return base64.b64decode(data.encode("ascii"))


def generate_key_pair(person, passphrase):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_path = KEY_DIR / f"{person.lower()}_private.pem"
    public_path = KEY_DIR / f"{person.lower()}_public.pem"

    # Demo keys are stored locally. Never commit private keys to GitHub.
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase)
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )

    private_path.write_bytes(private_bytes)
    public_path.write_bytes(public_bytes)
    return private_key, private_key.public_key()


def load_private_key(person, passphrase):
    path = KEY_DIR / f"{person.lower()}_private.pem"
    return serialization.load_pem_private_key(path.read_bytes(), password=passphrase)


def load_public_key(person):
    path = KEY_DIR / f"{person.lower()}_public.pem"
    return serialization.load_pem_public_key(path.read_bytes())


def ensure_keys():
    KEY_DIR.mkdir(exist_ok=True)
    alice_private = KEY_DIR / "alice_private.pem"
    bob_private = KEY_DIR / "bob_private.pem"

    passphrase = getpass.getpass("Create/enter a passphrase to protect the local private keys: ").encode("utf-8")
    if len(passphrase) < 8:
        raise ValueError("Use a passphrase of at least 8 characters.")

    if not alice_private.exists() or not bob_private.exists():
        print("[1] Generating RSA key pairs for Dr. Alice and Dr. Bob...")
        generate_key_pair("Alice", passphrase)
        generate_key_pair("Bob", passphrase)
    else:
        print("[1] Existing Alice and Bob RSA key pairs found.")

    # Load trusted public keys and decrypt local private-key files.
    return (
        load_private_key("Alice", passphrase),
        load_public_key("Alice"),
        load_private_key("Bob", passphrase),
        load_public_key("Bob")
    )


def create_test_document():
    if not SOURCE_FILE.exists():
        SOURCE_FILE.write_text(
            "FICTIONAL MEDICAL REPORT\n"
            "Patient: Example Patient\n"
            "Patient ID: TEST-0001\n"
            "Observation: Routine fictional examination.\n"
            "Result: No real patient information is included.\n",
            encoding="utf-8"
        )
    return SOURCE_FILE.read_bytes()


def alice_sign_document(document, alice_private):
    return alice_private.sign(
        document,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )


def encrypt_document(document, bob_public, signature):
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)  # 96-bit nonce
    encrypted_payload = aesgcm.encrypt(nonce, document, None)

    wrapped_key = bob_public.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    package = {
        "encrypted_document": b64encode(encrypted_payload),
        "nonce": b64encode(nonce),
        "wrapped_aes_key": b64encode(wrapped_key),
        "alice_signature": b64encode(signature)
    }
    PACKAGE_FILE.write_text(json.dumps(package, indent=4), encoding="utf-8")
    return package


def bob_receive_and_verify(package, bob_private, alice_public):
    wrapped_key = b64decode(package["wrapped_aes_key"])
    nonce = b64decode(package["nonce"])
    encrypted_payload = b64decode(package["encrypted_document"])
    signature = b64decode(package["alice_signature"])

    aes_key = bob_private.decrypt(
        wrapped_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    print("AES key recovered successfully.")

    plaintext = AESGCM(aes_key).decrypt(nonce, encrypted_payload, None)
    DECRYPTED_FILE.write_bytes(plaintext)
    print("Document decrypted successfully.")

    try:
        alice_public.verify(
            signature,
            plaintext,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")
    except InvalidSignature:
        print("Signature verification: INVALID")

    return plaintext


def demonstrate_tampering(package, bob_private):
    print("\n--- Tampering test ---")
    altered = dict(package)
    encrypted = bytearray(b64decode(altered["encrypted_document"]))
    encrypted[0] ^= 1
    altered["encrypted_document"] = b64encode(bytes(encrypted))

    try:
        bob_receive_without_signature_check(altered, bob_private)
        print("ERROR: tampering was not detected.")
    except InvalidTag:
        print("Tampering detected: AES-GCM authentication failed (InvalidTag).")


def bob_receive_without_signature_check(package, bob_private):
    aes_key = bob_private.decrypt(
        b64decode(package["wrapped_aes_key"]),
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    return AESGCM(aes_key).decrypt(
        b64decode(package["nonce"]),
        b64decode(package["encrypted_document"]),
        None
    )


def main():
    print("=== Secure Medical Document Exchange ===")
    print("Educational simulation with fictional data only.\n")

    alice_private, alice_public, bob_private, bob_public = ensure_keys()

    document = create_test_document()
    print("[2] Original fictional medical document loaded.")

    signature = alice_sign_document(document, alice_private)
    print("[3] Digital signature created by Dr. Alice (RSA-PSS with SHA-256).")

    package = encrypt_document(document, bob_public, signature)
    print("[4] Document encrypted with AES-256-GCM.")
    print("[5] AES key encrypted with Dr. Bob's RSA public key (RSA-OAEP/SHA-256).")
    print(f"[6] Secure package saved: {PACKAGE_FILE.name}")

    print("\n--- Recipient side: Dr. Bob ---")
    bob_receive_and_verify(package, bob_private, alice_public)

    demonstrate_tampering(package, bob_private)
    print("\nFinished. Keep private keys local and do not share them.")


if __name__ == "__main__":
    main()

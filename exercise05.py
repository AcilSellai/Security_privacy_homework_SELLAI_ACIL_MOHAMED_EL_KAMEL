"""
Exercise 05 - Secure Password and File Integrity Manager
Uses Python standard-library modules only.
Run: python exercise05.py
"""

import hashlib
import secrets
import hmac
import json
import os
import getpass

PASSWORD_DB = "password_record.json"
FILE_MANIFEST = "file_manifest.json"
ITERATIONS = 600_000
CHUNK_SIZE = 64 * 1024


def derive_password_hash(password, salt, iterations=ITERATIONS):
    """Derive a password hash using PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations
    )


def register_password():
    password = getpass.getpass("Enter a TEST password: ")
    if not password:
        print("Password cannot be empty.")
        return

    salt = secrets.token_bytes(16)
    digest = derive_password_hash(password, salt)
    record = {
        "salt": salt.hex(),
        "hash": digest.hex(),
        "iterations": ITERATIONS
    }

    with open(PASSWORD_DB, "w", encoding="utf-8") as file:
        json.dump(record, file, indent=4)

    print("Password registered. Only salt, hash, and iteration count were saved.")


def verify_password():
    if not os.path.exists(PASSWORD_DB):
        print("No password record found. Register a password first.")
        return

    with open(PASSWORD_DB, "r", encoding="utf-8") as file:
        record = json.load(file)

    password = getpass.getpass("Enter the password to verify: ")
    salt = bytes.fromhex(record["salt"])
    expected_hash = bytes.fromhex(record["hash"])
    actual_hash = derive_password_hash(
        password, salt, int(record["iterations"])
    )

    if hmac.compare_digest(actual_hash, expected_hash):
        print("Password verification: SUCCESS")
    else:
        print("Password verification: FAILED")


def sha256_file(path):
    """Hash a file in chunks so large files need not fit in memory."""
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def calculate_file_hash():
    path = input("Enter the path of a TEST file: ").strip().strip('"')
    if not os.path.isfile(path):
        print("File not found. Check the path and try again.")
        return

    digest = sha256_file(path)
    manifest = {
        "filename": os.path.basename(path),
        "sha256": digest
    }
    with open(FILE_MANIFEST, "w", encoding="utf-8") as file:
        json.dump(manifest, file, indent=4)

    print("SHA-256:", digest)
    print("Reference hash saved in", FILE_MANIFEST)


def verify_file_integrity():
    if not os.path.exists(FILE_MANIFEST):
        print("No manifest found. Calculate a reference hash first.")
        return

    with open(FILE_MANIFEST, "r", encoding="utf-8") as file:
        manifest = json.load(file)

    path = input(
        "Enter the file path to verify "
        f"(reference: {manifest['filename']}): "
    ).strip().strip('"')

    if not os.path.isfile(path):
        print("File not found. Check the path and try again.")
        return

    current_hash = sha256_file(path)
    print("Reference SHA-256:", manifest["sha256"])
    print("Current   SHA-256:", current_hash)

    if hmac.compare_digest(current_hash, manifest["sha256"]):
        print("Integrity check: UNCHANGED")
    else:
        print("Integrity check: MODIFIED")


def demonstrate_avalanche_effect():
    message1 = "Medical document A"
    message2 = "Medical document B"  # One character differs.

    hash1 = hashlib.sha256(message1.encode("utf-8")).digest()
    hash2 = hashlib.sha256(message2.encode("utf-8")).digest()
    different_bits = sum(
        (byte1 ^ byte2).bit_count() for byte1, byte2 in zip(hash1, hash2)
    )

    print("Message 1:", message1)
    print("SHA-256 1:", hash1.hex())
    print("Message 2:", message2)
    print("SHA-256 2:", hash2.hex())
    print("Different bits:", different_bits, "out of", len(hash1) * 8)


def main():
    while True:
        print("\n=== Secure Password and File Integrity Manager ===")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate avalanche effect")
        print("0. Exit")

        choice = input("Choose an option: ").strip()
        if choice == "1":
            register_password()
        elif choice == "2":
            verify_password()
        elif choice == "3":
            calculate_file_hash()
        elif choice == "4":
            verify_file_integrity()
        elif choice == "5":
            demonstrate_avalanche_effect()
        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid choice. Please select 0, 1, 2, 3, 4, or 5.")


if __name__ == "__main__":
    main()

# Lab 2 — Exercises 05 and 06

**Module:** Security and Privacy  
**Specialty:** Medicine — Big Data  
**University:** Sétif 1 University

## Tools
- Python 3
- Visual Studio Code
- Git and a GitHub account
- `cryptography` Python package (Exercise 06 only)

## Exercise 05 — Secure Password and File Integrity Manager
Run:
```bash
python exercise05.py
```
Menu:
1. Register a test password (PBKDF2-HMAC-SHA256, random salt, 600,000 iterations).
2. Verify a password using `hmac.compare_digest`.
3. Calculate a file's SHA-256 hash and save a JSON manifest.
4. Recalculate and compare the file hash.
5. Compare SHA-256 digests for two messages differing by one character.

Use only a test password and test file. The JSON record does not contain the password.

## Exercise 06 — Secure Medical Document Exchange
Install the dependency:
```bash
python -m pip install -r requirements.txt
```
Run:
```bash
python exercise06.py
```
The program creates RSA key pairs for fictional Dr. Alice and Dr. Bob, signs a fictional report using RSA-PSS/SHA-256, encrypts it using AES-256-GCM, wraps the AES key using RSA-OAEP/SHA-256, packages the data as JSON, decrypts it as Dr. Bob, verifies Alice's signature, and demonstrates tamper detection.

## Important security note
This is a classroom prototype, not a hospital-ready system. The generated private keys are encrypted with a passphrase and stored in the local `keys/` directory. `.gitignore` excludes that directory and generated sensitive files. Choose a passphrase of at least 8 characters and remember it; it is not recoverable by the program. Never upload private keys, real passwords, or real patient data to GitHub. In real deployment, private keys must be protected with appropriate access controls and key management.

## Exercise 05 discussion questions
1. A cryptographic hash is one-way because computing a digest is easy, but recovering the original input from the digest is computationally infeasible.
2. Plaintext passwords expose accounts immediately if the password database is accessed.
3. A salt is random data added before password hashing. A unique salt prevents identical passwords from producing identical stored hashes and frustrates precomputed hash attacks.
4. PBKDF2 is deliberately computationally expensive, making large-scale password guessing slower than a single SHA-256 operation.
5. The avalanche effect means a tiny input change causes a large, unpredictable change in the digest.
6. File modification is detected by comparing its newly calculated SHA-256 digest with the saved reference digest.
7. If an attacker can change both the file and its manifest, the attacker can replace both hashes. The manifest must be protected, for example with a digital signature or a trusted remote system.

## Exercise 06 discussion questions
1. Hybrid encryption uses fast symmetric AES for the document and RSA to protect the small AES key. RSA is not suitable for encrypting large documents directly.
2. AES-GCM's authentication tag detects modification and forgery of the encrypted data.
3. Alice signs the original document so Bob can verify the document's authenticity after decryption.
4. Bob's private key unwraps the AES key. Alice's public key verifies a signature made by Alice's private key.
5. A modified encrypted payload causes AES-GCM authentication to fail; decryption raises an authentication error.
6. Replacing Alice's public key could make a forged signature appear valid. The application must obtain Alice's public key through a trusted authenticated channel or certificate infrastructure and validate its identity.
7. A real hospital system also needs secure key management, identity verification, access control, audit logs, secure transport, backups, operational monitoring, legal/privacy compliance, and professional security review.

# CryptoSafe — Hybrid Cryptography Application

## Title & Description
CryptoSafe is a compact, production-minded implementation of a hybrid cryptography toolkit and PKI demonstrator. It provides a CLI-driven flow for:
- initializing a two-level PKI (root CA + subordinate CA),
- registering users (RSA keypair + password-protected private key + certificate issuance),
- securely sending files (sign → hybrid-encrypt → mailbox),
- receiving files (retrieve → hybrid-decrypt → verify signature → save).

The implementation focuses on clear separation of responsibilities, auditable cryptographic operations, and reproducible integration tests suitable for portfolio presentation.

## Architecture & Technical Implementation
High-level architecture:
- LogicOrchestrator (orchestration layer)
	- Coordinates Domain Flows: `register_user`, `pki_setup`, `send_file`, `receive_file`, `check_mailbox`.
	- Enforces sequence, credentials checks, and cross-service integration.
- Service Layer (single-responsibility services)
	- `CryptoService`: cryptographic primitives and key lifecycle utilities.
		- Password hashing: PBKDF2-HMAC-SHA256, 600k iterations, 32-byte derived key.
		- Asymmetric keys: RSA 2048-bit generation for signing and key-encapsulation operations.
		- Signatures: RSA-PSS with SHA-256 (private_key.sign / public_key.verify).
		- Hybrid encryption: AES-GCM (32-byte session key) + RSA-OAEP (SHA-256) for session-key encapsulation.
		- Private key encryption: PKCS8 with `BestAvailableEncryption(password)` for on-disk protection.
	- `PKIService`: X.509 certificate lifecycle and verification.
		- Root CA self-signed certificate creation and subordinate CA issuance.
		- User certificate issuance: subordinate CA signs user certificates with BasicConstraints and KeyUsage set appropriately.
		- Certificate chain verification: temporal validity checks, signature validation (subCA signed by root, user cert signed by subCA), and BasicConstraints enforcement.
	- `DatabaseService`: thin SQLite3 wrapper
		- Stores `username` (TEXT PRIMARY KEY), `salt` (BLOB), `hashed_pass` (BLOB).
		- Ensures uniqueness and encapsulates DB access to respect NFRs about layered access.
	- `FileSystemManager` (data manager)
		- Simulates server-side storage in `server_storage/` for: CA keys/certificates, user credentials, and mailboxes.
		- Provides deterministic read/write primitives for integration tests and local usage.

Data wire format:
- Encrypted messages are encapsulated in an `EncryptedPackage` dataclass containing:
	- `encrypted_session_key` (RSA-OAEP),
	- `iv_nonce` (AES-GCM nonce),
	- `tag` (AES-GCM authentication tag),
	- `ciphertext` (AES-GCM ciphertext without tag),
	- `sender_certificate` (PEM bytes),
	- `signature` (RSA-PSS over original plaintext).
- Packages are serialized using Python `pickle` for compactness and deterministic tests.

Operational flow (send):
1. Authenticate sender via account password using stored salt+PBKDF2 hash.
2. Decrypt sender's private key (password-protected PEM).
3. Sign plaintext with sender's private key (RSA-PSS).
4. Obtain recipient certificate and verify certificate chain (PKIService).
5. Hybrid encrypt: generate ephemeral AES-256-GCM session key, encrypt plaintext to ciphertext+tag, encrypt session key with recipient RSA public key (OAEP).
6. Package fields + sender certificate + signature → serialize → upload to recipient mailbox.

Operational flow (receive):
1. Authenticate recipient via database stored hash.
2. Decrypt recipient's private key using the user-supplied password.
3. Download serialized package and deserialize (pickle).
4. Decrypt session key with recipient private key (OAEP), reconstruct AES-GCM ciphertext+tag, decrypt and authenticate (AES-GCM verifies tag).
5. Verify sender certificate chain and extract public key.
6. Verify RSA-PSS signature against plaintext.
7. If checks pass, persist plaintext locally.

Security & threat-model notes in implementation:
- Private keys are stored on-disk encrypted (PKCS8 + password). The application loads and decrypts keys on-demand.
- Passwords are stored only as PBKDF2-derived hashes + salts (no plaintext retention).
- Certificate chain verification is explicitly implemented to validate trust before using a public key.
- The file-exchange pattern enforces both confidentiality (hybrid encryption) and authenticity (digital signature).

Known limitations and recommended mitigations (code-level):
- Current serialization uses `pickle`. `pickle` deserialization occurs before signature verification, which is a potential RCE vector if the mailbox is controlled by a hostile actor. Recommended fix:
	- Replace `pickle` with a safe serialization format (e.g., CBOR/MessagePack or explicit binary format) and verify signatures/MACs before deserializing complex objects, or
	- Encrypt-and-authenticate the serialized blob with AES-GCM and only decrypt/deserialize after validating authenticity.
- The implementation uses in-process password prompts and memory objects for private keys. For higher-assurance builds, integrate zeroing of decrypted key material and consider OS-level protected key stores (e.g., hardware-backed stores, OS keystore).
- No network server is used; mailboxes and PKI are file-system backed intentionally to enable deterministic tests. For production, replace with a networked, authenticated server and secure transport.

## Tech Stack
- Language: Python 3.9+ (idiomatic)
- Crypto libraries: cryptography==43.0.0
- CLI: click==8.3.0
- DB: sqlite3 (built-in)
- Test: Python's `unittest`
- Dev tooling: standard venv, pip

## Key Challenges & Learnings
1. PKI Chain Construction & Trust Verification
	 - Challenge: Implementing a deterministic, two-level CA chain that supports automated issuance while preserving correct X.509 semantics (BasicConstraints, KeyUsage, SAN).
	 - Solution: Implemented `CertificateAuthority` helper that creates CA-appropriate extensions, produces a self-signed root certificate, and signs a subordinate CA. `PKIService.verify_certificate_chain()` performs temporal checks, signature verification using the parent public key, and extension validation using the cryptography primitives to ensure a proper chain before accepting any key for cryptographic use.

2. Secure Hybrid Encryption with End-to-End Signature Validation
	 - Challenge: Combining authenticated encryption (AES-GCM) for bulk data with public-key encapsulation for session key transport, while ensuring authenticity via detached signatures.
	 - Solution: The orchestrator uses a hybrid approach: AES-GCM provides confidentiality and integrity for the payload; RSA-OAEP encapsulates the random session key; RSA-PSS signs the original plaintext. `receive_file()` verifies AES-GCM tag on decryption and then verifies the PSS signature with the public key extracted from a PKI-validated certificate, ensuring confidentiality and non-repudiation.

3. Deterministic Integration Testing Without a Server
	 - Challenge: Verifying full flows (pki-setup → register → send → receive) reproducibly in CI/local dev without external services.
	 - Solution: A file-backed `FileSystemManager` simulates server storage with a deterministic directory layout (`server_storage/`) and mailbox directories for deterministic test fixtures. Tests in `test_pki_integration.py` automate flows and provide step-by-step guardrails for setup.

## Academic Context
This project was developed as part of a B.Sc. in Computer Science curriculum and has been refactored for portfolio publishing. The focus here is technical correctness, reproducible tests, and a clean, modular organization suitable for engineering review.

## Installation & Usage (reproducible)
1. Clone the repository (already on disk for this release).
2. Create and activate a clean virtual environment:
```bash
python -m venv .venv
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate
```

3. Install pinned dependencies:
```bash
pip install --upgrade pip
pip install -r requirements.txt
```

4. Project layout (important paths)
- `src/` — application code (CLI entrypoint: `src/main.py`)
- `server_storage/` — auto-created server simulation directory for PKI and mailboxes
- `client_workspace/` — local workspace for the CLI client
- `data/` — test fixtures (created by tests/scripts as needed)

5. Initialize PKI (one-time operation)
```bash
# Run from repository root
python src/main.py pki-setup
# Follow prompts (enter root CA password and subordinate CA password).
```
Note: The current test harness uses a fixed subordinate CA password for automation: `sub_ca_password_123!`. For production, replace this with a secure secret management approach.

6. Register users
```bash
python src/main.py register alice
# follow prompts to provide account password and key-protection password
python src/main.py register bob
```

7. Send a file (sign + encrypt)
```bash
python src/main.py send alice bob path/to/local-file.txt
# you will be prompted for Alice's account password and Alice's key password
```

8. Check mailbox
```bash
python src/main.py check-mail bob
# you will be prompted for bob's account password
```

9. Receive a file (verify + decrypt)
```bash
python src/main.py receive bob mensaje.txt.safe
# you will be prompted for bob's account password and bob's key password
```

10. Run tests
- Unit tests:
```bash
python -m unittest test_cryptoService.py
```
- Integration test (guided; requires PKI and users):
```bash
python -m unittest test_pki_integration.py -v
```
# SecureChannel-A-Secure-Communication-Application
Designing and Implementing, from scratch, a complete secure communication system in Python.

prepared by: Nagham Maali - 1212312

---

## Project Description

SecureChannel is a secure communication application implemented from scratch in Python.

The project establishes a secure session between two parties using an authenticated X25519 key exchange and then protects all messages using ChaCha20-Poly1305 authenticated encryption.

The implementation follows the project specifications and official RFC/FIPS documents.

---

## Features

- SHA-256 implementation
- HMAC-SHA256
- HKDF (Extract and Expand)
- ChaCha20 stream cipher
- Poly1305 message authentication code
- ChaCha20-Poly1305 AEAD
- X25519 key exchange
- Handshake with PSK authentication
- HKDF session key derivation
- Secure message format with authenticated header (AAD)
- Replay protection using sequence numbers
- TCP client/server secure chat
- Official RFC/FIPS test vectors
- Security tests (tampering, replay, authentication failure)

---

## Project 
SecureChannel/
├── crypto/

│   ├── sha256.py

│   ├── hmac.py

│   ├── hkdf.py

│   ├── chacha20.py

│   ├── poly1305.py

│   ├── aead.py

│   └── x25519.py

│

├── protocol/

│   ├── handshake.py

│   ├── key_schedule.py

│   ├── replay_guard.py

│   └── secure_message.py

│

├── network/

│   ├── server.py

│   ├── framing.py

│   └── client.py

│

├── tests/

│   ├── test_sha256.py

│   ├── test_hmac.py

│   ├── test_hkdf.py

│   ├── test_chacha20.py

│   ├── test_poly1305.py

│   ├── test_aead.py

│   ├── test_key_schedule.py

│   ├── test_handshake.py

│   ├── test_x25519.py

│   ├── test_secure_channel.py

│   ├── security_test_tampering.py

│   ├── security_test_replay.py

│   ├── security_test_aad_tampering.py

│   ├── test_secure_channel.py

│   └── test_secure_message.py

│

├── psk.secret #created by command "py -c "from pathlib import Path; import os; Path('psk.secret').write_bytes(os.urandom(32))""

├── README.md

└── .gitignore

---

## Generate a PSK

Generate a random 32-byte pre-shared key:

```bash
py -c "from pathlib import Path; import os; Path('psk.secret').write_bytes(os.urandom(32))"
```

---

## Running the Secure Chat

Start the server:

```bash
py network/server.py
```

Start the client in another terminal:

```bash
py network/client.py
```

---

## Running the Tests

Run an individual test:

```bash
python tests/test_sha256.py
```

or

```bash
python tests/test_secure_message.py
```
and so on 


Run the security demonstrations:

```bash
py tests/security_test_tampering.py
```

```bash
py tests/security_test_replay.py
```

```bash
py tests/security_test_aad_tampering.py
```

```bash
py tests/test_secure_channel.py
```

Run the complete test suite using pytest:

```bash
py -m pytest
```

This command automatically discovers and runs all unit tests in the `tests/` directory and verifies that the implementations pass the official RFC/FIPS test vectors and protocol tests.

Expected result: All unit tests should pass successfully with no failures.

---

## Security Features

The protocol provides:
- Confidentiality using ChaCha20 encryption
- Integrity using Poly1305 authentication
- Authenticated encryption (AEAD)
- Handshake authentication using HMAC and a pre-shared key
- Replay attack protection using sequence numbers
- Authentication of plaintext headers using Associated Data (AAD)

---

# AI Usage Statement 

This project used the following AI tools:

- ChatGPT
- Claude

The AI tools were used to:
- explain cryptographic concepts and RFC specifications
- clarify implementation details
- discuss debugging strategies
- review code for possible bugs
- suggest improvements to code organization
- improve documentation and comments
- help prepare the README and report

I was responsible for:
- implementing all required cryptographic algorithms
- integrating the protocol components
- debugging the implementation
- validating outputs against the official RFC/FIPS test vectors
- designing the protocol flow
- writing and understanding the final submitted code

I reviewed, tested, and verified every part of the implementation and takes full responsibility for the submitted work.

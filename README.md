# Quantum-Safe Secure Messaging System

This project implements a hybrid cryptographic secure messaging system. It upgrades a purely Post-Quantum system by combining classical Elliptic Curve Diffie-Hellman (ECDH) via NIST P-256 with Post-Quantum ML-KEM-512 (Kyber) for robust, hybrid key exchange. The exchange is authenticated using ML-DSA-44 (Dilithium) to prevent Man-in-the-Middle (MITM) attacks, and all subsequent communications are encrypted using AES-256-GCM.

## Protocol Overview

### Hybrid Key Exchange (Initiator/Client & Responder/Server)
1. **Initiator (Client)**: 
   - Generates an ECDH keypair (SECP256R1).
   - Generates an ML-KEM-512 keypair.
   - Sends both public keys to the Responder.
2. **Responder (Server)**:
   - Generates an ECDH keypair (SECP256R1) and derives the ECDH shared secret using the Initiator's public key.
   - Uses ML-KEM-512 to encapsulate a post-quantum shared secret against the Initiator's ML-KEM public key.
   - Signs the entire transcript (Initiator ECDH Pub + Responder ECDH Pub + Kyber Ciphertext) using its static ML-DSA-44 identity key.
   - Sends its ECDH public key, the Kyber ciphertext, the signature, and its public ML-DSA-44 key back to the Initiator.
3. **Initiator (Client)**:
   - Verifies the signature over the transcript to authenticate the Responder.
   - Derives the classical ECDH shared secret.
   - Decapsulates the Kyber ciphertext to recover the post-quantum shared secret.
4. **Final Session Key Derivation**:
   - Both parties compute: `Session_Key = SHA256(ECDH_shared_secret || Kyber_shared_secret)`
5. **Secure Messaging**:
   - Both parties use the derived `Session_Key` to encrypt/decrypt messages via AES-256-GCM, utilizing a randomized 96-bit nonce for each message.

## Requirements & Installation

This project requires standard Python 3.9+ and runs seamlessly on Linux and macOS (including Apple Silicon M1/M2/M3).

### 1. Install liboqs & liboqs-python
`liboqs` is an open-source C library for quantum-safe cryptographic algorithms.

**macOS (Homebrew):**
```bash
brew install liboqs
```

**Linux (Debian/Ubuntu):**
```bash
sudo apt update
sudo apt install liboqs-dev
```

### 2. Install Python Dependencies
Create a virtual environment and install the required Python packages:

```bash
python3 -m venv venv
source venv/bin/activate
pip install cryptography liboqs-python
```

## Running the Project

1. **Start the Server:**
   Open a terminal, activate your virtual environment, and run the server. It will listen on `127.0.0.1:8443`.
   ```bash
   python server.py
   ```

2. **Start the Client:**
   Open a second terminal, activate your virtual environment, and run the client to connect to the server.
   ```bash
   python client.py
   ```

3. **Chat:**
   Once the hybrid handshake succeeds, you can type messages in either terminal. They will be encrypted with AES-256-GCM and sent to the peer. Type `quit` to exit.

## Benchmarking Performance

To measure the latency and overhead of the hybrid cryptographic protocol phases, run the provided benchmarking script:

```bash
python benchmark.py
```

This will log the exact times for:
- ECDH Key Generation
- Kyber Encapsulation
- Kyber Decapsulation
- Final Session Key Derivation (SHA-256 hashing)
- Message Encryption Latency (AES-256-GCM over a 1000 iter average)

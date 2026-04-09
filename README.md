# AES-256-GCM Secure Messaging

A pure-Python educational implementation of **AES-256-GCM authenticated encryption** with an interactive GUI that visualizes every step of the cryptographic process.

![Python](https://img.shields.io/badge/Python-3.12+-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Purpose](https://img.shields.io/badge/Purpose-Educational-orange)

> **Warning**: This is an educational implementation. It is **NOT** production-ready and is vulnerable to side-channel attacks. Use established libraries (e.g., `cryptography`, `PyCryptodome`) for real-world applications.

## Overview

This project implements the full AES-256-GCM encryption pipeline from scratch and wraps it in a messaging application GUI that lets you:

- **Send encrypted messages** between demo users (Alice, Bob, Charlie, Diana)
- **Visualize every intermediate step** of encryption and decryption
- **Simulate cryptographic attacks** to understand what GCM protects against (and what it doesn't)
- **Inspect Diffie-Hellman key exchange** parameters and shared key derivation

## Features

### Cryptographic Primitives (Implemented from Scratch)

| Component | Standard | Details |
|---|---|---|
| **AES-256** | FIPS 197 | 14-round block cipher with full S-box, ShiftRows, MixColumns, key expansion |
| **GCM Mode** | NIST SP 800-38D | Counter mode (GCTR) + GHASH authentication with AAD support |
| **GF(2^128)** | NIST SP 800-38D | Galois field multiplication for GHASH using shift-and-XOR |
| **Diffie-Hellman** | RFC 3526 Group 14 | 2048-bit MODP key exchange with SHA-256 key derivation |

### Interactive GUI

- **Login screen** with pre-configured demo accounts
- **Chat interface** with contact list and conversation history
- **Algorithm Steps tab** - 9-step trace of the full encryption/decryption pipeline:
  - DH key agreement, plaintext preparation, nonce generation, AAD setup, AES-GCM encryption, payload transmission, server relay, tag verification, and decryption
- **AES Round Detail popup** - inspect 4x4 state matrices after each of the 14 AES rounds
- **Key Visualization** - view DH parameters, private/public keys, and shared secrets

### Attack Simulations

The built-in attack simulator demonstrates 6 scenarios:

| Attack | What It Shows |
|---|---|
| **Ciphertext Tampering** | Bit-flip attack detected by authentication tag |
| **AAD/Metadata Tampering** | Modifying authenticated associated data causes tag mismatch |
| **Tag Forgery** | Brute-force tag forgery is computationally infeasible (2^128) |
| **Replay Attack** | GCM alone cannot prevent replay; application-level defenses needed |
| **Nonce Reuse** | Demonstrates complete security breakdown when nonces are reused |
| **Brute-Force Analysis** | Shows AES-256 key space resistance (2^256 combinations) |

## Getting Started

### Prerequisites

- **Python 3.12+**
- **Tkinter** (included with most Python installations)
- No external dependencies required

### Running

```bash
git clone https://github.com/HamzaHassanain/AES-GCM.git
cd AES-GCM
python main.py
```

### Demo Credentials

| User | Password |
|---|---|
| Alice | `alice123` |
| Bob | `bob123` |
| Charlie | `charlie123` |
| Diana | `diana123` |

## Project Structure

```
AES-GCM/
├── main.py              # Application entry point
├── models.py            # User, Message, MessageServer, AttackSimulator
├── crypto/
│   ├── __init__.py      # Package exports
│   ├── aes.py           # AES-256 block cipher (FIPS 197)
│   ├── gcm.py           # AES-256-GCM authenticated encryption
│   ├── galois.py        # GF(2^128) arithmetic for GHASH
│   └── dh.py            # Diffie-Hellman key exchange (RFC 3526)
└── gui/
    ├── __init__.py      # Package exports
    └── app.py           # Tkinter GUI (login, chat, visualization)
```

## How It Works

```
Alice                                          Bob
  |                                              |
  |  1. DH Key Exchange                         |
  |  private_a, public_a = generate_keypair()   |
  |  shared = public_b ^ private_a mod p        |
  |  key = SHA-256(shared)                      |
  |                                              |
  |  2. Encrypt (AES-256-GCM)                   |
  |  nonce = random(96 bits)                    |
  |  H = AES(key, 0^128)        # hash subkey  |
  |  ciphertext = GCTR(key, plaintext)          |
  |  tag = GHASH(H, AAD, ciphertext)           |
  |                                              |
  |  ----[ nonce | ciphertext | tag ]---->      |
  |                                              |
  |                3. Decrypt & Verify           |
  |                tag' = GHASH(H, AAD, ct)     |
  |                assert tag == tag'            |
  |                plaintext = GCTR(key, ct)    |
  |                                              |
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

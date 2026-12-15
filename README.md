# Secure Communication Suite

CSE461 Cryptography and Security, Fall 2026. A Python multi-client secure chat and file-transfer system over TCP (loopback) with a 7-state handshake state machine, queue-based worker pipelines, CLI, and live interactive web simulator.

**Status:** Networking & System Integration layer complete (running on temporary crypto stubs in `stubs.py` with 13 passing unit/integration tests; ready for teammates' crypto modules via `# INTEGRATION:` hooks).

## Modules

| File | Purpose | Status |
| --- | --- | --- |
| `framing.py` | Length-prefixed binary TCP framing (`[4B len][1B type][4B seq][payload]`) | Done |
| `fsm.py` | 7-state OOP State Pattern handshake & replay-protection FSM | Done |
| `secure_chat.py` | Multi-client TCP `ChatServer` & `ChatClient` (handshake, encrypted chat & chunked file transfer) | Done |
| `pipeline.py` | Threaded `SendPipeline` (`hash -> encrypt -> sign`) & `ReceivePipeline` (`verify -> decrypt -> check hash`) | Done |
| `main.py` | Interactive CLI menu and `--demo` walkthrough | Done |
| `web_ui.py` | Live reactive browser simulator (FSM animation, key-exchange relay, real file upload, attack lab, Wireshark view) | Done |
| `stubs.py` | Temporary stand-ins for AES, RSA, Hashing, Auth, and Key Management | Temporary (swap on integration) |
| `block_cipher.py` | AES-EAX / DES encryption, `EncryptionWorker` | Teammate module (skeleton) |
| `public_key.py` | RSA / ECC, key wrapping, signatures | Teammate module (skeleton) |
| `hashing.py` | SHA-256 / MD5, HMAC | Teammate module (skeleton) |
| `key_management.py` | PBKDF2-protected AES-EAX private-key vault, CSPRNG session keys, HMAC helpers, HKDF derivation, expiring and rotatable session keys | Implemented (chat still uses stubs) |
| `auth.py` | Password and certificate login | Teammate module (skeleton) |
| `config.py` | Algorithm selection, defaults, and weak-crypto guard (`FR16`) | Skeleton |

`KeyStore` expires session keys after one hour by default; callers can configure the store-wide TTL or pass a TTL when adding or rotating a key. Rotation requires an active session and replaces the old in-memory key. The chat application still uses the temporary crypto stubs, so this key store must be wired into the real-crypto integration before it governs chat sessions.

`KeyStore` accepts injectable `cipher` and `hashing` interfaces, defaulting to `stubs` until the real modules are integrated. The AES-EAX stub uses PyCryptodome so vault data is actually encrypted; it does not use the older plaintext-preserving network simulation. AES-EAX authenticates vault records itself, while `generate_hmac()` and `verify_hmac()` provide standalone HMAC helpers.

## Setup & Run

```powershell
pip install -r secure_suite/requirements.txt

# Run all 13 unit & integration tests
python -m unittest discover -s secure_suite/tests -t . -v

# Run the 1-command automatic CLI demo
python -m secure_suite.main --demo

# Run the interactive CLI menu
python -m secure_suite.main

# Launch the live reactive Web Simulator (opens http://127.0.0.1:8080)
python -m secure_suite.web_ui
```

Defaults are AES-EAX, RSA-2048, SHA-256, and password auth (5-attempt lockout). DES and MD5 are broken and only available behind an explicit `allow_weak=True` flag.

## Team Integration Notes

Search for `# INTEGRATION:` across `secure_suite/secure_chat.py`, `secure_suite/pipeline.py`, `secure_suite/main.py`, and `secure_suite/web_ui.py` to see every exact hook where `stubs` swaps to the real `block_cipher`, `public_key`, `hashing`, `auth`, and `key_management` modules.

## Docs & Diagrams

- Handshake & Session FSM (editable in Excalidraw): `handshake_fsm.excalidraw`
- Plan, SRS and design: `Secure Communication Suite Phase 1 Design and Planning.md`

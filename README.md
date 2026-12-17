# Secure Communication Suite

CSE461 Cryptography and Security, Fall 2026. A pure-Python multi-client secure chat and file-transfer system over TCP (loopback & LAN) built from scratch—featuring custom AES-256, RSA-2048, SHA-256/HMAC/PBKDF2, salted authentication, encrypted key storage, a 7-state handshake FSM, queue-based worker pipelines, CLI, multi-device LAN chat, and an interactive web dashboard.

**Status:** Complete & fully integrated on `main` (**101 unit & integration tests passing** across all pure-Python cryptography and networking modules).

## Architecture & Modules

### Cryptography & Security (Pure Python)
| File | Purpose | Status |
| --- | --- | --- |
| `block_cipher.py`, `aes_core.py`, `aes_modes.py` | Pure-Python AES-256 (FIPS 197) in CTR mode (NIST SP 800-38A) + Encrypt-then-MAC (`HMAC-SHA-256`), `EncryptionWorker` | Done |
| `public_key.py` | Pure-Python RSA-2048 (Miller-Rabin), RFC 8017 RSAES-OAEP key wrapping, RSASSA-PSS signatures | Done |
| `hashing.py`, `sha256.py`, `hmac_sha256.py`, `pbkdf2.py`, `_util.py` | Pure-Python SHA-256, HMAC-SHA-256, PBKDF2-HMAC-SHA-256, constant-time `verify_digest()` | Done |
| `key_management.py` | PBKDF2 + AES-256 encrypted private-key vault, CSPRNG session keys, HKDF derivation, TTL expiration/rotation, and RAM zeroing (`end_session()`) | Done |
| `auth.py` | Salted PBKDF2 password hashing, 5-attempt brute-force lockout, timing-attack mitigation, self-signed RSA-PSS certificates | Done |
| `config.py` | Algorithm selection, defaults, `validate()`, and weak-crypto (`DES`/`MD5`) opt-in warning (`FR16`) | Done |
| `crypto_provider.py` | Unified real-crypto provider wiring all 5 pure-Python modules into the networking layer | Done |

### Networking, Integration & UI
| File | Purpose | Status |
| --- | --- | --- |
| `framing.py` | Length-prefixed binary TCP framing (`[4B len][1B type][4B seq][payload]`, 1 MB safety cap) | Done |
| `fsm.py` | 7-state OOP State Pattern handshake & replay/out-of-order protection FSM | Done |
| `secure_chat.py` | Multi-client TCP `ChatServer` & `ChatClient` (5-message handshake, pinned fingerprint check, encrypted chat & chunked SHA-256 file transfer) | Done |
| `pipeline.py` | Threaded `SendPipeline` (`hash -> encrypt -> sign`) & `ReceivePipeline` (`verify -> decrypt -> check hash`) with `None` sentinel shutdown | Done |
| `main.py` | Interactive CLI menu (`/msg`, `/all`, `/sendfile`, `/quit`) and `--demo` walkthrough | Done |
| `web_ui.py` | 6-tab live web dashboard (`Chat & Handshake`, animated `Crypto Modules` walkthroughs, `Security Tests`, `Worker Pipeline`, `Packet Sniffer`, and `Remote Device` `/remote` phone/LAN support) | Done |
| `lan_chat.py` | Standalone multi-device LAN server & remote TCP client for 2 laptops or laptop + phone demos | Done |
| `stubs.py` | Legacy Phase-1 stand-in stubs (retained only for reference; runtime uses `crypto_provider.py`) | Legacy |

## Setup & Run

```powershell
# Run the full test suite (101 tests across all modules)
python -m unittest discover -s secure_suite/tests -t . -v

# Run the 1-command automatic CLI demo
python -m secure_suite.main --demo

# Run the interactive CLI menu
python -m secure_suite.main

# Launch the full Web Dashboard (laptop: http://127.0.0.1:8080 | phone on same Wi-Fi: http://<LAN_IP>:8080/remote)
python -m secure_suite.web_ui
```

### Multi-Device Demo Over Wi-Fi / LAN (`lan_chat.py`)

```powershell
# Device A (Server Laptop — prints LAN IP, port 9000, and RSA-2048 fingerprint)
python -m secure_suite.lan_chat server --port 9000

# Device B (2nd Laptop — true remote TCP ChatClient)
python -m secure_suite.lan_chat client --host <SERVER_LAN_IP> --port 9000

# Or open http://<SERVER_LAN_IP>:8090 in any phone browser on the same Wi-Fi!
```

*(On Windows, if a phone or 2nd laptop cannot reach the server over Wi-Fi, allow the ports once in an Administrator PowerShell: `New-NetFirewallRule -DisplayName "SecureChat LAN" -Direction Inbound -Protocol TCP -LocalPort 8080,8090,9000 -Action Allow`.)*

Defaults are **AES-256 (CTR + Encrypt-then-MAC)**, **RSA-2048 (OAEP + PSS)**, **SHA-256**, and **salted PBKDF2 password auth** (5-attempt lockout). Weak algorithms (`DES`, `MD5`) are disabled by default and require `allow_weak=True` with an explicit warning (`FR16`).

## Docs & Diagrams

- Handshake & Session FSM (editable in Excalidraw): `handshake_fsm.excalidraw`
- Plan, SRS and design: `Secure Communication Suite Phase 1 Design and Planning.md`

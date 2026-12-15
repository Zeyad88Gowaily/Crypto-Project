"""Fully Reactive Visual Simulator & Live Dashboard for the Secure Communication Suite.

Drives the REAL ChatServer, ChatClient, framing.py, fsm.py, and pure-Python crypto modules
over live localhost TCP sockets with instant Server-Sent Events (SSE) push updates,
real file upload/download, per-user live cards, animated packet flow, and attack simulation.
Zero external dependencies — works 100% offline!

Run:
    python -m secure_suite.web_ui
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import queue
import socket
import socketserver
import tempfile
import threading
import time
import urllib.parse
import webbrowser

from . import crypto_provider as crypto
from .config import SuiteConfig
from .framing import MessageType, construct_frame
from .fsm import ConnectionFSM, ProtocolError
from .pipeline import ReceivePipeline, SendPipeline
from .secure_chat import ChatClient, ChatServer, pack_header_metadata


def _get_lan_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class SimulationController:
    """Manages a live ChatServer, dynamic users, ChatClients, real files, and SSE subscribers."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.tmpdir = tempfile.TemporaryDirectory()
        self.server: ChatServer | None = None
        self.server_thread: threading.Thread | None = None
        self.registered_users: dict[str, str] = {}  # username -> password (for quick UI connect)
        self.clients: dict[str, ChatClient] = {}
        self.inboxes: dict[str, list[dict]] = {}
        self.received_files: dict[str, list[dict]] = {}  # user -> [{name, path, size}]
        self.wiped_users: set[str] = set()
        self.last_handshake: dict = {}
        self.sniffer_frames: list[dict] = []  # For Wireshark / Eavesdropper view
        self.events: list[dict] = []
        self._event_id = 0
        self._subscribers: list[queue.Queue] = []
        self._demo_rsa_pair: tuple[bytes, bytes] | None = None
        self._rsa_ready = threading.Event()
        threading.Thread(target=self._prewarm_rsa, daemon=True).start()
        self.reset()

    def _prewarm_rsa(self) -> None:
        """Generate the 2048-bit RSA keypair once in background so Start Server / Quick Demo is instant."""
        try:
            self._demo_rsa_pair = crypto.generate_keypair("RSA")
        finally:
            self._rsa_ready.set()

    # ---- Instant Reactive SSE Pub/Sub ----

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=50)
        with self.lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def _broadcast_state(self) -> None:
        snapshot = json.dumps(self.get_state())
        with self.lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(snapshot)
            except queue.Full:
                pass

    def _log(
        self,
        src: str,
        dst: str,
        msg_type: str,
        summary: str,
        *,
        state: str = "",
        encrypted: bool = False,
        hex_preview: str = "",
        status: str = "ok",
    ) -> None:
        with self.lock:
            self._event_id += 1
            self.events.append({
                "id": self._event_id,
                "time": time.strftime("%H:%M:%S"),
                "src": src,
                "dst": dst,
                "msg_type": msg_type,
                "summary": summary,
                "state": state,
                "encrypted": encrypted,
                "hex_preview": hex_preview,
                "status": status,
            })
            if len(self.events) > 100:
                self.events = self.events[-100:]
        self._broadcast_state()

    # ---- Server & User Lifecycle ----

    def reset(self) -> dict:
        self.stop_server(quiet=True)
        crypto.reset_auth_store()
        with self.lock:
            self.registered_users = {}
            self.inboxes = {}
            self.received_files = {}
            self.wiped_users = set()
            self.last_handshake = {}
            self.sniffer_frames = []
            self.events = []
            self._event_id = 0
        self._log(
            "System",
            "Console",
            "READY",
            "Simulator ready. 1) Start Server -> 2) Add Users -> 3) Connect, Chat, Send Real Files, or Run Attacks.",
            state="INIT",
        )
        return self.get_state()

    def start_server(self) -> dict:
        if self.server is not None:
            return {"ok": True, "state": self.get_state()}
        self._rsa_ready.wait(timeout=10.0)
        if self._demo_rsa_pair is not None:
            # Reuse pre-warmed RSA-2048 keypair so server startup is instant (0 ms wait)
            priv, pub = self._demo_rsa_pair
            class _FastCrypto:
                def __getattr__(self, name):
                    return getattr(crypto, name)
                @staticmethod
                def generate_keypair(kind: str = "RSA"):
                    return priv, pub
            self.server = ChatServer(host="0.0.0.0", port=0, crypto=_FastCrypto())
        else:
            self.server = ChatServer(host="0.0.0.0", port=0, crypto=crypto)
        self.server_thread = threading.Thread(target=self.server.start, daemon=True)
        self.server_thread.start()

        deadline = time.time() + 5.0
        while self.server.port == 0 and time.time() < deadline:
            time.sleep(0.02)

        self._log(
            "Server",
            "TCP Socket",
            "SERVER_START",
            f"Bound 127.0.0.1:{self.server.port} | RSA keypair generated & SHA-256 fingerprint pinned",
            state="INIT",
            hex_preview=self.server.fingerprint.hex()[:32] + "...",
        )
        return {"ok": True, "state": self.get_state()}

    def stop_server(self, quiet: bool = False) -> dict:
        for _, c in list(self.clients.items()):
            c.close()
        self.clients.clear()
        if self.server is not None:
            self.server.stop()
            if self.server_thread is not None:
                self.server_thread.join(timeout=1.5)
            self.server = None
            self.server_thread = None
            if not quiet:
                self._log("Server", "TCP Socket", "SERVER_STOP", "Server stopped, all sessions closed, all keys wiped.", state="CLOSED")
        return {"ok": True, "state": self.get_state()}

    def register_user(self, username: str, password: str) -> dict:
        username = username.strip()
        if not username or not password:
            return {"ok": False, "error": "Username and password are required."}
        try:
            crypto.register(username, password)
        except ValueError as err:
            return {"ok": False, "error": str(err)}
        with self.lock:
            self.registered_users[username] = password
            self.inboxes.setdefault(username, [])
            self.received_files.setdefault(username, [])
        self._log("Auth Store", username, "REGISTER", f"Registered '{username}' (salted hash stored, 5-attempt lockout armed)", state="INIT")
        return {"ok": True, "state": self.get_state()}

    def _start_receiver(self, user: str, client: ChatClient) -> None:
        def _loop() -> None:
            while not client.fsm.is_closed():
                try:
                    msg = client.receive()
                    if not msg:
                        continue
                    with self.lock:
                        self.inboxes.setdefault(user, []).append({
                            "time": time.strftime("%H:%M:%S"),
                            "text": msg,
                            "direction": "in",
                        })
                        if msg.startswith("[file saved] "):
                            # Format: "[file saved] <path> (<n> bytes)"
                            rest = msg[len("[file saved] "):]
                            path_part = rest.rsplit(" (", 1)[0]
                            if os.path.isfile(path_part):
                                self.received_files.setdefault(user, []).append({
                                    "name": os.path.basename(path_part),
                                    "size": os.path.getsize(path_part),
                                })
                    kind = "MSG_FILE" if msg.startswith("[file") else "MSG_CHAT"
                    self._log(
                        "Server",
                        user,
                        kind,
                        f"Decrypted & verified (seq={client.fsm.rx_seq - 1}): {msg}",
                        state="AUTHENTICATED",
                        encrypted=True,
                    )
                except (ConnectionError, OSError):
                    break
                except Exception as err:
                    self._log("Server", user, "ERROR", f"Receive blocked: {err}", state="CLOSED", status="blocked")
                    break

        threading.Thread(target=_loop, daemon=True).start()

    def connect_user(self, user: str, password: str, bad_fingerprint: bool = False) -> dict:
        user = user.strip()
        if self.server is None:
            return {"ok": False, "error": "Start the TCP server first!"}
        if not user:
            return {"ok": False, "error": "Username required."}

        old = self.clients.pop(user, None)
        if old is not None:
            old.close()

        dl_dir = os.path.join(self.tmpdir.name, f"{user}_downloads")
        os.makedirs(dl_dir, exist_ok=True)
        fp = (b"\x00" * 32) if bad_fingerprint else self.server.fingerprint
        client = ChatClient("127.0.0.1", self.server.port, fp, crypto=crypto, download_dir=dl_dir)

        ok = client.connect(user, password)
        trace: list[dict] = []

        if ok:
            self.clients[user] = client
            with self.lock:
                self.wiped_users.discard(user)
                self.inboxes.setdefault(user, [])
                self.last_handshake = {
                    "user": user,
                    "enc_key": client.enc_key.hex()[:16] + "..." if client.enc_key else "—",
                    "mac_key": client.mac_key.hex()[:16] + "..." if client.mac_key else "—",
                    "auth_status": f"AUTH_OK ({user})",
                    "key_status": "ACTIVE IN KEYSTORE",
                }
            trace = [
                {"state": "INIT", "packet": f"{user} ── TCP SYN/ACK ──▶ Server", "label": f"{user}: TCP connection established"},
                {"state": "HELLO", "packet": f"{user} ── Client_Hello (16B nonce) ──▶ Server", "label": "Sent Client_Hello with fresh 16-byte nonce"},
                {"state": "KEY_EXCHANGE", "packet": f"Server ── Server_Hello (PubKey + Sig) ──▶ {user}", "label": "Verified pinned SHA-256 fingerprint & RSA signature"},
                {"state": "AWAIT_AUTH", "packet": f"{user} ── Key_Exchange (Wrapped 32B Secret) ──▶ Server", "label": f"derive_keys() -> enc_key={self.last_handshake['enc_key']} | AES-EAX ON"},
                {"state": "AUTHENTICATING", "packet": f"{user} ── Encrypted AUTH_REQUEST ──▶ Server", "label": f"Server verifying credentials for '{user}' via auth.login()..."},
                {"state": "AUTHENTICATED", "packet": f"Server ── Encrypted AUTH_OK ──▶ {user}", "label": f"Encrypted login succeeded -> '{user}' is ONLINE!"},
            ]
            self._log(user, "Server", "Client_Hello", "Sent fresh 16B client_nonce (seq=0)", state="HELLO")
            self._log("Server", user, "Server_Hello", "Verified pinned SHA-256 fingerprint & server signature", state="KEY_EXCHANGE")
            self._log(user, "Server", "Key_Exchange", "Wrapped 32B secret -> derive_keys() -> Encryption ON", state="AWAIT_AUTH", encrypted=True)
            self._log("Server", user, "AUTH_OK", f"Encrypted login succeeded for '{user}' -> AUTHENTICATED", state="AUTHENTICATED", encrypted=True)
            self._start_receiver(user, client)
            return {"ok": True, "trace": trace, "state": self.get_state()}

        if bad_fingerprint:
            reason = "Pinned SHA-256 fingerprint mismatch (MITM blocked!)"
            trace = [
                {"state": "INIT", "packet": f"{user} ── TCP Connect ──▶ Fake Server", "label": "TCP connected to untrusted server"},
                {"state": "HELLO", "packet": f"Fake Server ── Forged Server_Hello ──▶ {user}", "label": "Comparing server public key hash against pinned fingerprint..."},
                {"state": "CLOSED", "packet": f"{user} ✕ ABORT (MITM DETECTED)", "label": "BLOCKED: Fingerprint mismatch! Session aborted & keys wiped."},
            ]
        elif crypto.is_locked_out(user):
            reason = f"Account LOCKED OUT for '{user}': password entered wrong {crypto.MAX_FAILED_LOGINS} times (MAX_FAILED_LOGINS={crypto.MAX_FAILED_LOGINS} reached)"
            trace = [
                {"state": "INIT", "packet": f"{user} ── TCP Connect ──▶ Server", "label": "TCP connected"},
                {"state": "HELLO", "packet": f"{user} ◀── Hello + Pin OK ──▶ Server", "label": "Server verified"},
                {"state": "KEY_EXCHANGE", "packet": f"{user} ── Key_Exchange + KDF ──▶ Server", "label": "Encrypted channel established"},
                {"state": "AWAIT_AUTH", "packet": f"{user} ── Encrypted AUTH_REQUEST ──▶ Server", "label": f"Sending encrypted credentials for '{user}'..."},
                {"state": "AUTHENTICATING", "packet": f"Server checking auth.login('{user}', ***)...", "label": f"Account '{user}' has {crypto.failed_attempts(user)}/{crypto.MAX_FAILED_LOGINS} failed attempts -> LOCKED OUT!"},
                {"state": "CLOSED", "packet": f"Server ✕ ACCOUNT LOCKED (5/5 FAILS) ──▶ {user}", "label": reason},
            ]
        else:
            attempts = crypto.failed_attempts(user)
            reason = f"Invalid credentials (AUTH_DENIED — failed attempt {attempts}/{crypto.MAX_FAILED_LOGINS})"
            trace = [
                {"state": "INIT", "packet": f"{user} ── TCP Connect ──▶ Server", "label": "TCP connected"},
                {"state": "HELLO", "packet": f"{user} ◀── Hello + Pin OK ──▶ Server", "label": "Server verified"},
                {"state": "KEY_EXCHANGE", "packet": f"{user} ── Key_Exchange + KDF ──▶ Server", "label": "Encrypted channel established"},
                {"state": "AWAIT_AUTH", "packet": f"{user} ── Encrypted AUTH_REQUEST ──▶ Server", "label": f"Sending encrypted credentials for '{user}'..."},
                {"state": "AUTHENTICATING", "packet": f"Server checking auth.login('{user}', ***)...", "label": f"Verifying password hash (failed {attempts}/{crypto.MAX_FAILED_LOGINS})..."},
                {"state": "CLOSED", "packet": f"Server ✕ AUTH_DENIED ({attempts}/{crypto.MAX_FAILED_LOGINS}) ──▶ {user}", "label": reason},
            ]

        self._log("Server", user, "LOCKED_OUT" if crypto.is_locked_out(user) else "ABORT", f"Handshake/Auth failed for '{user}': {reason}", state="CLOSED", status="blocked")
        with self.lock:
            self.last_handshake = {
                "user": user,
                "enc_key": "WIPED (0000...0000)",
                "mac_key": "WIPED (0000...0000)",
                "auth_status": f"LOCKED OUT ({crypto.failed_attempts(user)}/{crypto.MAX_FAILED_LOGINS})" if crypto.is_locked_out(user) else f"AUTH_DENIED ({crypto.failed_attempts(user)}/{crypto.MAX_FAILED_LOGINS})",
                "key_status": "WIPED (0000...0000)",
            }
        client.close()
        return {"ok": False, "error": reason, "trace": trace, "state": self.get_state()}

    def disconnect_user(self, user: str) -> dict:
        user = user.strip()
        client = self.clients.pop(user, None)
        if client is None:
            self._log(user or "Client", "Server", "DISCONNECT_ERR", f"'{user}' is already offline.", state="CLOSED", status="blocked")
            return {"ok": False, "error": f"'{user}' is already offline.", "state": self.get_state()}

        client.close()
        with self.lock:
            self.wiped_users.add(user)
            self.last_handshake = {
                "user": user,
                "enc_key": "WIPED (0000...0000)",
                "mac_key": "WIPED (0000...0000)",
                "auth_status": f"SESSION ENDED ({user})",
                "key_status": "WIPED (0000...0000)",
            }
        self._log(user, "Server", "MSG_CLOSE", f"'{user}' disconnected -> FSM ClosedState -> keystore.end_session() wiped keys", state="CLOSED")
        trace = [
            {"state": "AUTHENTICATED", "packet": f"{user} ── MSG_CLOSE ──▶ Server", "label": f"'{user}' sending MSG_CLOSE..."},
            {"state": "CLOSED", "packet": f"{user} ✕ Keys Wiped & Socket Closed", "label": f"DISCONNECTED: '{user}' session keys zeroed in memory."},
        ]
        return {"ok": True, "trace": trace, "state": self.get_state()}

    def send_chat(self, sender: str, target: str, text: str) -> dict:
        client = self.clients.get(sender)
        if client is None or not client.fsm.is_authenticated():
            reason = f"BLOCKED: '{sender}' tried to send MSG_CHAT while disconnected (not AUTHENTICATED)"
            self._log(sender or "Client", target, "SEND_BLOCKED", reason, state="CLOSED", status="blocked")
            return {"ok": False, "error": reason, "trace": [{"state": "CLOSED", "packet": f"{sender} ✕ SEND BLOCKED (OFFLINE)", "label": reason}], "state": self.get_state()}

        seq_preview = client.fsm.tx_seq
        raw_preview = json.dumps({"to": target, "text": text}).encode("utf-8")
        enc_preview = crypto.encrypt(
            client.enc_key or b"\x00" * 32,
            raw_preview,
            aad=pack_header_metadata(MessageType.MSG_CHAT, seq_preview),
        )
        wire_preview = construct_frame(MessageType.MSG_CHAT, seq_preview, enc_preview)

        client.send(text, to=target)
        with self.lock:
            self.inboxes.setdefault(sender, []).append({
                "time": time.strftime("%H:%M:%S"),
                "text": f"you -> {target}: {text}",
                "direction": "out",
            })
            self.sniffer_frames.append({
                "time": time.strftime("%H:%M:%S"),
                "src": sender,
                "dst": target,
                "msg_type": f"MSG_CHAT (0x{MessageType.MSG_CHAT.value:02X})",
                "seq": seq_preview,
                "plaintext": text,
                "header_hex": wire_preview[:9].hex(" "),
                "cipher_hex": wire_preview[9:].hex(" "),
                "total_bytes": len(wire_preview),
            })
            if len(self.sniffer_frames) > 40:
                self.sniffer_frames = self.sniffer_frames[-40:]
        self._log(
            sender,
            target,
            "MSG_CHAT",
            f"Encrypted chat (seq={seq_preview}, {len(wire_preview)}B on wire)",
            state="AUTHENTICATED",
            encrypted=True,
            hex_preview=wire_preview[:24].hex(" "),
        )
        return {
            "ok": True,
            "trace": [{"state": "AUTHENTICATED", "packet": f"{sender} ── [ENC MSG_CHAT seq={seq_preview}] ──▶ Server ──▶ {target}", "label": f"Sent {len(wire_preview)}B encrypted frame to {target}"}],
            "state": self.get_state(),
        }

    def send_file(self, sender: str, target: str, filename: str, data_b64: str) -> dict:
        client = self.clients.get(sender)
        if client is None or not client.fsm.is_authenticated():
            reason = f"BLOCKED: '{sender}' tried to send file while disconnected (not AUTHENTICATED)"
            self._log(sender or "Client", target, "FILE_BLOCKED", reason, state="CLOSED", status="blocked")
            return {"ok": False, "error": reason, "trace": [{"state": "CLOSED", "packet": f"{sender} ✕ FILE BLOCKED (OFFLINE)", "label": reason}], "state": self.get_state()}

        safe_name = os.path.basename(filename) or "file.bin"
        data = base64.b64decode(data_b64)
        src_path = os.path.join(self.tmpdir.name, f"upload_{time.time_ns()}_{safe_name}")
        with open(src_path, "wb") as f:
            f.write(data)

        seq_preview = client.fsm.tx_seq
        sample_chunk = data[:96]
        enc_chunk_preview = crypto.encrypt(
            client.enc_key or b"\x00" * 32,
            sample_chunk,
            aad=pack_header_metadata(MessageType.MSG_CHUNK, seq_preview + 1),
        )
        wire_chunk_preview = construct_frame(MessageType.MSG_CHUNK, seq_preview + 1, enc_chunk_preview)

        file_id = client.send_file(src_path, to=target, chunk_size=32768)
        sha_hex = crypto.digest(data).hex()
        with self.lock:
            self.inboxes.setdefault(sender, []).append({
                "time": time.strftime("%H:%M:%S"),
                "text": f"[file sent -> {target}] {safe_name} ({len(data)} bytes)",
                "direction": "out",
            })
            self.sniffer_frames.append({
                "time": time.strftime("%H:%M:%S"),
                "src": sender,
                "dst": target,
                "msg_type": f"MSG_FILE / CHUNK (0x{MessageType.MSG_CHUNK.value:02X})",
                "seq": seq_preview + 1,
                "plaintext": f"[FILE] {safe_name} ({len(data)} bytes) | sha256: {sha_hex[:20]}...",
                "header_hex": wire_chunk_preview[:9].hex(" "),
                "cipher_hex": wire_chunk_preview[9:].hex(" ") + (" ..." if len(data) > 96 else ""),
                "total_bytes": len(data) + 9 + 32,
            })
            if len(self.sniffer_frames) > 40:
                self.sniffer_frames = self.sniffer_frames[-40:]
        self._log(
            sender,
            target,
            "MSG_FILE",
            f"Streamed encrypted '{safe_name}' ({len(data)}B, id={file_id[:8]}...) + SHA-256 verified",
            state="AUTHENTICATED",
            encrypted=True,
            hex_preview="sha256: " + crypto.digest(data).hex()[:24] + "...",
        )
        return {
            "ok": True,
            "trace": [{"state": "AUTHENTICATED", "packet": f"{sender} ── [META + CHUNKS + END] ──▶ Server ──▶ {target}", "label": f"Encrypted file '{safe_name}' ({len(data)}B) streamed & SHA-256 verified"}],
            "state": self.get_state(),
        }

    def simulate_attack(self, attack_type: str) -> dict:
        if attack_type == "bad_fingerprint":
            if self.server is None:
                return {"ok": False, "error": "Start the server first!"}
            return self.connect_user("mitm_probe", "any_pass", bad_fingerprint=True)

        if attack_type == "bad_password":
            if self.server is None:
                return {"ok": False, "error": "Start the server first!"}
            target_user = next(iter(self.registered_users), "zeyad")
            return self.connect_user(target_user, "wrong_password_999", bad_fingerprint=False)

        if attack_type == "replay":
            fsm = ConnectionFSM("server")
            fsm.on_receive(MessageType.Client_Hello, 0, b"")
            try:
                fsm.on_receive(MessageType.Key_Exchange, 0, b"")
            except ProtocolError as err:
                self._log("Attacker", "Server FSM", "REPLAY (seq=0)", f"BLOCKED -> ClosedState: {err}", state="CLOSED", status="blocked")
                return {
                    "ok": True,
                    "trace": [
                        {"state": "HELLO", "packet": "Attacker ── Replayed Frame (seq=0) ──▶ Server FSM", "label": "Server rx_seq is already 1, received old seq=0"},
                        {"state": "CLOSED", "packet": "Server FSM ✕ REPLAY BLOCKED -> CLOSED", "label": f"BLOCKED: {err}"},
                    ],
                    "state": self.get_state(),
                }

        if attack_type == "tamper":
            key = crypto.new_session_key(32)
            aad = pack_header_metadata(MessageType.MSG_CHAT, 7)
            blob = bytearray(crypto.encrypt(key, b"Transfer $10 to Youssef", aad=aad))
            blob[-1] ^= 0xFF
            try:
                crypto.decrypt(key, bytes(blob), aad=aad)
            except ValueError as err:
                self._log("Attacker", "AES-EAX Tag", "BIT-FLIP TAMPER", f"BLOCKED -> Frame dropped: {err}", state="CLOSED", encrypted=True, hex_preview=bytes(blob[:16]).hex(" "), status="blocked")
                return {
                    "ok": True,
                    "trace": [
                        {"state": "AUTHENTICATED", "packet": "Attacker ── Flipped 1 Ciphertext Byte ──▶ Receiver", "label": "Encrypted frame modified in transit"},
                        {"state": "CLOSED", "packet": "Receiver ✕ MAC/AAD TAG MISMATCH -> DROPPED", "label": f"BLOCKED: {err}"},
                    ],
                    "state": self.get_state(),
                }

        if attack_type == "unauth_chat":
            fsm = ConnectionFSM("server")
            try:
                fsm.on_receive(MessageType.MSG_CHAT, 0, b"sneaky_msg")
            except ProtocolError as err:
                self._log("Attacker", "Server FSM", "ILLEGAL STATE", f"BLOCKED -> ClosedState: {err}", state="CLOSED", status="blocked")
                return {
                    "ok": True,
                    "trace": [
                        {"state": "INIT", "packet": "Attacker ── MSG_CHAT (Skipping Handshake!) ──▶ Server", "label": "Sent chat packet while still in INIT state"},
                        {"state": "CLOSED", "packet": "Server FSM ✕ ILLEGAL TRANSITION -> CLOSED", "label": f"BLOCKED: {err}"},
                    ],
                    "state": self.get_state(),
                }

        if attack_type == "send_disconnected":
            c = ChatClient("127.0.0.1", self.server.port if self.server else 0, b"\x00" * 32, crypto=crypto)
            c.close()
            try:
                c.send("Hello after disconnect!", to="youssef")
            except ProtocolError as err:
                self._log("Closed Client", "Local FSM", "SEND_CLOSED", f"BLOCKED -> {err}", state="CLOSED", status="blocked")
                return {
                    "ok": True,
                    "trace": [{"state": "CLOSED", "packet": "Closed Client ✕ send() BLOCKED", "label": f"BLOCKED: {err}"}],
                    "state": self.get_state(),
                }

        if attack_type == "lockout_5x":
            demo_user = f"lockout_demo_{time.time_ns()}"
            crypto.register(demo_user, "real_secret_pass")
            for attempt in range(1, 6):
                crypto.login(demo_user, f"wrong_guess_{attempt}")
            # 6th attempt uses the CORRECT password — must still be rejected!
            sixth_ok = crypto.login(demo_user, "real_secret_pass")
            with self.lock:
                self.last_handshake = {
                    "user": demo_user,
                    "enc_key": "WIPED (0000...0000)",
                    "mac_key": "WIPED (0000...0000)",
                    "auth_status": "LOCKED OUT (5/5 FAILED)",
                    "key_status": "LOCKED & WIPED",
                }
            self._log(
                "Brute-Forcer",
                "Auth Module",
                "5x LOCKOUT",
                f"5 wrong passwords failed -> 6th attempt with CORRECT password returned {sixth_ok} (LOCKED OUT!)",
                state="CLOSED",
                status="blocked",
            )
            return {
                "ok": True,
                "trace": [
                    {"state": "AWAIT_AUTH", "packet": "Attacker ── Wrong Pass #1..#3 ──▶ Server", "label": "Attempts 1–3 failed -> retry allowed (< 5)"},
                    {"state": "AUTHENTICATING", "packet": "Attacker ── Wrong Pass #5/5 ──▶ auth.login()", "label": "Attempt 5/5 failed -> MAX_FAILED_LOGINS reached! Account LOCKED."},
                    {"state": "CLOSED", "packet": "Attempt #6 (CORRECT PASS!) ✕ STILL BLOCKED", "label": f"LOCKOUT VERIFIED: Even the correct password returned {sixth_ok}!"},
                ],
                "state": self.get_state(),
            }

        return {"ok": False, "error": "Unknown attack type"}

    def run_pipeline_lab(
        self,
        user: str,
        message: str,
        tamper: str = "none",
        cipher: str = "AES-EAX",
        hash_algo: str = "SHA-256",
        allow_weak: bool = False,
    ) -> dict:
        """Run a real message through SendPipeline -> ReceivePipeline and return stage telemetry."""
        weak_selected = (cipher == "DES") or (hash_algo == "MD5")
        if weak_selected and not allow_weak:
            err = f"FR16 BLOCKED: Weak algorithm selected ({cipher} / {hash_algo}). Check 'Allow Weak' opt-in flag to override."
            self._log(user or "User", "Config", "WEAK_BLOCKED", err, state="CLOSED", status="blocked")
            return {"ok": False, "error": err, "warning": err, "steps": [{"stage": "p-hash", "status": "err", "title": "FR16 Config Rejected", "detail": err}]}

        warning = ""
        if weak_selected:
            warning = f"WARNING (FR16): Using broken legacy crypto ({cipher} / {hash_algo}) with allow_weak=True — educational demo only!"

        cfg = SuiteConfig(cipher=cipher, hash_algo=hash_algo, allow_weak=allow_weak)
        priv, pub = crypto.generate_keypair("RSA")
        enc_key = crypto.new_session_key(32)
        allowed = set(self.registered_users.keys()) | {"zeyad", "youssef"}

        sender = SendPipeline(
            cfg,
            {"enc_key": enc_key, "sign_private_key": priv, "authenticated_users": allowed},
            crypto=crypto,
        )
        receiver = ReceivePipeline(
            cfg,
            {"enc_key": enc_key, "verify_public_key": pub},
            crypto=crypto,
        )
        msg_bytes = message.encode("utf-8")
        steps: list[dict] = []

        try:
            try:
                sender.submit(user.strip(), msg_bytes)
            except PermissionError as err:
                steps.append({"stage": "p-hash", "status": "err", "title": "FR13 Auth Check Blocked", "detail": str(err)})
                self._log(user or "Unknown", "SendPipeline", "PIPELINE_DENIED", str(err), state="CLOSED", status="blocked")
                return {"ok": False, "error": str(err), "steps": steps}

            frame = sender.get()
            parsed = json.loads(frame.decode("utf-8"))
            digest_hex = crypto.digest(msg_bytes, algo=cfg.hash_algo).hex()
            blob_hex = parsed["blob"]
            sig_hex = parsed["sig"]

            steps.append({"stage": "p-hash", "status": "ok", "title": "1. HashWorker (SHA-256)", "detail": f"digest = {digest_hex[:32]}..."})
            steps.append({"stage": "p-enc", "status": "ok", "title": "2. EncryptWorker (AES-EAX)", "detail": f"blob ({len(bytes.fromhex(blob_hex))}B) = {blob_hex[:32]}..."})
            steps.append({"stage": "p-sign", "status": "ok", "title": "3. SignWorker (RSA-PSS)", "detail": f"sig = {sig_hex[:32]}..."})

            # Optional tampering between SendPipeline and ReceivePipeline
            if tamper == "sig":
                bad = bytearray(bytes.fromhex(parsed["sig"]))
                bad[0] ^= 0xFF
                parsed["sig"] = bad.hex()
                frame = json.dumps(parsed).encode("utf-8")
            elif tamper == "blob":
                bad = bytearray(bytes.fromhex(parsed["blob"]))
                bad[-1] ^= 0xFF
                parsed["blob"] = bad.hex()
                frame = json.dumps(parsed).encode("utf-8")

            receiver.submit(frame)
            try:
                out = receiver.get()
                steps.append({"stage": "p-ver", "status": "ok", "title": "4. VerifyWorker", "detail": "Signature VALID (public_key.verify == True)"})
                steps.append({"stage": "p-dec", "status": "ok", "title": "5. DecryptWorker", "detail": "AES-EAX tag VALID -> decrypted envelope"})
                steps.append({"stage": "p-chk", "status": "ok", "title": "6. CheckHashWorker", "detail": f"Digest MATCH -> plaintext: \"{out.decode('utf-8', errors='replace')}\""})
                self._log(user, "Pipeline", "PIPELINE_OK", f"6-stage SendPipeline -> ReceivePipeline ({cipher}/{hash_algo}) verified \"{message[:30]}\"", state="AUTHENTICATED", encrypted=True)
                return {
                    "ok": True,
                    "warning": warning,
                    "plaintext_in": message,
                    "digest_hex": digest_hex,
                    "cipher_hex": bytes.fromhex(blob_hex).hex(" "),
                    "sig_hex": bytes.fromhex(sig_hex).hex(" "),
                    "plaintext_out": out.decode("utf-8", errors="replace"),
                    "steps": steps,
                }
            except ValueError as err:
                err_s = str(err)
                fail_stage = "p-ver" if "signature" in err_s.lower() else ("p-dec" if "decrypt" in err_s.lower() else "p-chk")
                if fail_stage != "p-ver":
                    steps.append({"stage": "p-ver", "status": "ok", "title": "4. VerifyWorker", "detail": "Signature checked"})
                steps.append({"stage": fail_stage, "status": "err", "title": "TAMPER DETECTED & DROPPED", "detail": err_s})
                self._log("Attacker", "ReceivePipeline", "PIPELINE_BLOCKED", err_s, state="CLOSED", status="blocked")
                return {
                    "ok": False,
                    "warning": warning,
                    "error": err_s,
                    "plaintext_in": message,
                    "digest_hex": digest_hex,
                    "cipher_hex": bytes.fromhex(parsed["blob"]).hex(" "),
                    "sig_hex": bytes.fromhex(parsed["sig"]).hex(" "),
                    "plaintext_out": f"DROPPED: {err_s}",
                    "steps": steps,
                }
        finally:
            sender.shutdown()
            receiver.shutdown()

    def _get_demo_rsa_pair(self, fresh: bool = False) -> tuple[bytes, bytes]:
        if fresh or self._demo_rsa_pair is None:
            if not fresh and self.server is not None:
                self._demo_rsa_pair = (self.server.private_key, self.server.public_key)
            else:
                self._demo_rsa_pair = crypto.generate_keypair("RSA")
        return self._demo_rsa_pair

    def run_crypto_walkthrough(self, module: str, text: str = "Hello CSE461!", fresh_rsa: bool = False) -> dict:
        """Execute a live visual step-by-step walkthrough of any real crypto module."""
        raw = (text or "Hello CSE461!").encode("utf-8")

        if module == "aes":
            key = crypto.new_session_key(32)
            aad = b"header:type=0x07,seq=1"
            blob = crypto.encrypt(key, raw, aad=aad, cipher="AES-EAX")
            nonce = blob[:16]
            ciphertext = blob[16:-32]
            tag = blob[-32:]
            recovered = crypto.decrypt(key, blob, aad=aad, cipher="AES-EAX")
            # Prove tamper detection on 1 flipped byte
            tampered = bytearray(blob)
            tampered[16] ^= 0xFF
            tamper_caught = False
            try:
                crypto.decrypt(key, bytes(tampered), aad=aad, cipher="AES-EAX")
            except ValueError:
                tamper_caught = True
            return {
                "ok": True,
                "module": "AES-256-CTR + Encrypt-then-MAC (block_cipher.py)",
                "steps": [
                    {"title": "1. Input & 256-bit Master Key", "badge": "32 BYTES", "detail": f"Plaintext: \"{text}\" ({len(raw)}B)\nMaster Key: {key.hex()[:32]}...\nSubkeys derived: K_enc (CTR) + K_mac (HMAC)"},
                    {"title": "2. Fresh Random Nonce + AES-CTR", "badge": "16B NONCE", "detail": f"Nonce (used once): {nonce.hex()}\nCiphertext ({len(ciphertext)}B): {ciphertext.hex()}"},
                    {"title": "3. Encrypt-then-MAC Auth Tag", "badge": "32B HMAC", "detail": f"AAD: {aad.decode()}\nHMAC-SHA-256 Tag: {tag.hex()[:40]}...\nWire Blob = Nonce || Ciphertext || Tag ({len(blob)}B)"},
                    {"title": "4. Verify Tag & Decrypt", "badge": "VERIFIED", "detail": f"Recovered Plaintext: \"{recovered.decode('utf-8', errors='replace')}\"\n1-Byte Tamper Test Caught: {tamper_caught} (ValueError raised before decrypting!)"},
                ],
            }

        if module == "rsa":
            t0 = time.perf_counter()
            priv, pub = self._get_demo_rsa_pair(fresh=fresh_rsa)
            gen_ms = int((time.perf_counter() - t0) * 1000)
            pub_fp = crypto.digest(pub).hex()
            secret = crypto.new_session_key(32)
            wrapped = crypto.wrap_key(pub, secret)
            unwrapped = crypto.unwrap_key(priv, wrapped)
            sig = crypto.sign(priv, raw)
            sig_ok = crypto.verify(pub, raw, sig)
            sig_tampered_ok = crypto.verify(pub, raw + b"!", sig)
            return {
                "ok": True,
                "module": "RSA-2048 OAEP & PSS (public_key.py)",
                "steps": [
                    {"title": "1. RSA-2048 Keypair (Miller-Rabin)", "badge": f"{gen_ms} ms", "detail": f"Public Key Size: {len(pub)}B (JSON modulus n + e=65537)\nPinned SHA-256 Fingerprint: {pub_fp[:40]}..."},
                    {"title": "2. RSAES-OAEP Key Wrapping", "badge": "256B BLOCK", "detail": f"32B Random Secret: {secret.hex()[:32]}...\nOAEP Wrapped ({len(wrapped)}B): {wrapped.hex()[:40]}..."},
                    {"title": "3. Private Key Unwrap Recovery", "badge": "MATCH == TRUE", "detail": f"Unwrapped Secret: {unwrapped.hex()[:32]}...\nExact Byte Match: {unwrapped == secret}"},
                    {"title": "4. RSASSA-PSS Digital Signature", "badge": "VERIFIED", "detail": f"Signature ({len(sig)}B): {sig.hex()[:40]}...\nverify(original) == {sig_ok} | verify(modified) == {sig_tampered_ok}"},
                ],
            }

        if module == "hashing":
            h1 = crypto.digest(raw, algo="SHA-256")
            h2 = crypto.digest(raw + b"!", algo="SHA-256")
            diff_bits = sum(bin(a ^ b).count("1") for a, b in zip(h1, h2))
            pct = round((diff_bits / 256) * 100, 1)
            hmac_key = crypto.new_session_key(32)
            mac = crypto.hmac_tag(hmac_key, raw)
            salt = os.urandom(16)
            pbkdf2_out = crypto.pbkdf2_key(raw, salt, key_length=32, iterations=1000)
            return {
                "ok": True,
                "module": "SHA-256, HMAC-SHA-256 & PBKDF2 (hashing.py)",
                "h1_hex": h1.hex(),
                "h2_hex": h2.hex(),
                "diff_bits": diff_bits,
                "diff_pct": pct,
                "steps": [
                    {"title": "1. Pure-Python SHA-256 Digest", "badge": "256 BITS", "detail": f"Input: \"{text}\"\nSHA-256: {h1.hex()}"},
                    {"title": "2. Avalanche Effect (+1 Character)", "badge": f"{diff_bits}/256 BITS ({pct}%)", "detail": f"Input + '!': \"{text}!\"\nSHA-256: {h2.hex()}\nChanging 1 char flipped {diff_bits} of 256 bits!"},
                    {"title": "3. Keyed Integrity (HMAC-SHA-256)", "badge": "32B TAG", "detail": f"HMAC Key: {hmac_key.hex()[:28]}...\nHMAC Tag: {mac.hex()}"},
                    {"title": "4. Slow Key Derivation (PBKDF2)", "badge": "1,000 ROUNDS", "detail": f"Random 16B Salt: {salt.hex()}\nDerived 32B Key: {pbkdf2_out.hex()}"},
                ],
            }

        if module == "auth":
            salt1, salt2 = os.urandom(16), os.urandom(16)
            dk1 = crypto.pbkdf2_key(raw, salt1, key_length=32, iterations=1000)
            dk2 = crypto.pbkdf2_key(raw, salt2, key_length=32, iterations=1000)
            priv, pub = self._get_demo_rsa_pair(fresh=False)
            cert = crypto.make_cert("zeyad", priv, pub, valid_days=30)
            challenge = os.urandom(16)
            chal_sig = crypto.sign(priv, challenge)
            cert_valid = crypto.verify_cert(cert, challenge, chal_sig)
            cert_bad = crypto.verify_cert(cert, challenge + b"x", chal_sig)
            return {
                "ok": True,
                "module": "Salted Password Auth & Certificates (auth.py)",
                "steps": [
                    {"title": "1. Same Password + Salt #1", "badge": "PBKDF2", "detail": f"Password: \"{text}\" (never stored in plaintext!)\nSalt #1: {salt1.hex()}\nHash #1: {dk1.hex()[:40]}..."},
                    {"title": "2. Same Password + Salt #2", "badge": "UNIQUE HASH", "detail": f"Salt #2: {salt2.hex()}\nHash #2: {dk2.hex()[:40]}...\nIdentical? {dk1 == dk2} (blocks rainbow tables!)"},
                    {"title": "3. Self-Signed RSA-PSS Certificate", "badge": f"{len(cert)}B CERT", "detail": f"Subject: 'zeyad' | Valid: 30 days | Signed with RSA-PSS\nChallenge (16B): {challenge.hex()}"},
                    {"title": "4. Challenge Verification & Lockout", "badge": "VERIFIED", "detail": f"verify_cert(valid challenge) == {cert_valid}\nverify_cert(forged challenge) == {cert_bad}\nBrute-force guard: Locks account after {crypto.MAX_FAILED_LOGINS} failed logins"},
                ],
            }

        if module == "key_mgmt":
            secret = crypto.new_session_key(32)
            c_nonce, s_nonce = os.urandom(16), os.urandom(16)
            enc_key, mac_key = crypto.derive_keys(secret, c_nonce, s_nonce)
            ks = crypto.KeyStore(path=":memory:")
            ks.save_private_key("demo_priv", b"SECRET_PRIVATE_KEY_MATERIAL", text or "vault_pass")
            loaded = ks.load_private_key("demo_priv", text or "vault_pass")
            ks.add_session_key("sess-demo", enc_key)
            active_hex = ks.get_session_key("sess-demo").hex()[:32]
            ks.end_session("sess-demo")
            wiped_removed = False
            try:
                ks.get_session_key("sess-demo")
            except KeyError:
                wiped_removed = True
            return {
                "ok": True,
                "module": "Key Management, Vault & Zeroing (key_management.py)",
                "key_bytes_hex": [enc_key[i:i+1].hex() for i in range(16)],
                "steps": [
                    {"title": "1. CSPRNG Session Secret", "badge": "32B RANDOM", "detail": f"secret = new_session_key(32): {secret.hex()[:36]}...\nclient_nonce: {c_nonce.hex()[:20]}... | server_nonce: {s_nonce.hex()[:20]}..."},
                    {"title": "2. Domain-Separated Key Derivation", "badge": "2 DISTINCT KEYS", "detail": f"enc_key: {enc_key.hex()[:36]}...\nmac_key: {mac_key.hex()[:36]}...\nenc_key != mac_key: {enc_key != mac_key}"},
                    {"title": "3. Encrypted Key Vault at Rest", "badge": "AES-256 VAULT", "detail": f"Saved private key encrypted with PBKDF2 + AES-256-CTR\nDecrypted with password -> match: {loaded == b'SECRET_PRIVATE_KEY_MATERIAL'}"},
                    {"title": "4. Secure Memory Wiping on Close", "badge": "ZEROED 0x00", "detail": f"Active in RAM: {active_hex}...\nAfter end_session(): overwritten with 00 00 ... 00 & removed ({wiped_removed})"},
                ],
            }

        return {"ok": False, "error": f"Unknown module: {module}"}

    def get_download_path(self, user: str, filename: str) -> str | None:
        safe = os.path.basename(filename)
        path = os.path.join(self.tmpdir.name, f"{user}_downloads", safe)
        return path if os.path.isfile(path) else None

    def get_state(self) -> dict:
        with self.lock:
            users_list = list(self.registered_users.keys())
            clients_info = {}
            for name in users_list:
                c = self.clients.get(name)
                if c is None:
                    clients_info[name] = {
                        "state": "OFFLINE",
                        "encrypted": False,
                        "tx_seq": 0,
                        "rx_seq": 0,
                        "connected": False,
                        "password": self.registered_users[name],
                        "key_status": "WIPED (0000...0000)" if name in self.wiped_users else "NO KEY YET",
                    }
                else:
                    clients_info[name] = {
                        "state": type(c.fsm.state).__name__.replace("State", "").upper(),
                        "encrypted": c.fsm.is_encrypted(),
                        "tx_seq": c.fsm.tx_seq,
                        "rx_seq": c.fsm.rx_seq,
                        "connected": c.fsm.is_authenticated(),
                        "password": self.registered_users[name],
                        "key_status": f"ACTIVE: {c.enc_key.hex()[:12]}..." if c.enc_key else "NO KEY",
                    }
            return {
                "server": {
                    "running": self.server is not None,
                    "host": _get_lan_ip(),
                    "port": self.server.port if self.server else 0,
                    "fingerprint": self.server.fingerprint.hex() if self.server else "",
                },
                "registered_users": users_list,
                "clients": clients_info,
                "inboxes": {k: list(v) for k, v in self.inboxes.items()},
                "received_files": {k: list(v) for k, v in self.received_files.items()},
                "last_handshake": dict(self.last_handshake),
                "sniffer_frames": list(self.sniffer_frames),
                "events": list(self.events),
            }


HTML_PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Secure Communication Suite — Reactive Simulator</title>
<style>
  /* Theme 1 (Default): Classic Clean Light (GitHub / macOS style) */
  :root, body[data-theme="light"] {
    --bg: #f3f4f6;
    --panel: #ffffff;
    --panel-2: #f9fafb;
    --border: #d1d5db;
    --text: #111827;
    --muted: #4b5563;
    --header-bg: #ffffff;
    --header-text: #111827;
    --accent: #2563eb;
    --accent-soft: #eff6ff;
    --ok: #16a34a;
    --ok-soft: #f0fdf4;
    --err: #dc2626;
    --err-soft: #fef2f2;
    --input-bg: #ffffff;
    --chat-bg: #f9fafb;
    --shadow: 0 1px 2px rgba(0,0,0,0.06);
  }
  /* Theme 2: Graphite Dark */
  body[data-theme="dark"] {
    --bg: #121212;
    --panel: #1b1b1b;
    --panel-2: #222222;
    --border: #2e2e2e;
    --text: #ececec;
    --muted: #9a9a9a;
    --header-bg: #181818;
    --header-text: #ececec;
    --accent: #2dd4bf;
    --accent-soft: rgba(45,212,191,0.12);
    --ok: #4ade80;
    --ok-soft: rgba(74,222,128,0.12);
    --err: #f87171;
    --err-soft: rgba(248,113,113,0.12);
    --input-bg: #141414;
    --chat-bg: #141414;
    --shadow: 0 2px 10px rgba(0,0,0,0.35);
  }
  /* Theme 3: Console Green */
  body[data-theme="terminal"] {
    --bg: #080c0a;
    --panel: #0d1410;
    --panel-2: #121c16;
    --border: #1f3326;
    --text: #d1fae5;
    --muted: #6ee7b7;
    --header-bg: #0d1410;
    --header-text: #34d399;
    --accent: #10b981;
    --accent-soft: rgba(16,185,129,0.14);
    --ok: #34d399;
    --ok-soft: rgba(52,211,153,0.14);
    --err: #f87171;
    --err-soft: rgba(248,113,113,0.14);
    --input-bg: #080c0a;
    --chat-bg: #080c0a;
    --shadow: none;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 16px 20px;
  }
  .mono { font-family: 'Cascadia Code', Consolas, 'Courier New', monospace; }

  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding: 12px 18px; margin-bottom: 14px;
    background: var(--header-bg); color: var(--header-text);
    border: 1px solid var(--border); border-radius: 8px;
  }
  .brand h1 { font-size: 15.5px; font-weight: 700; letter-spacing: -0.01em; }
  .brand p { font-size: 11.5px; opacity: 0.72; margin-top: 2px; }
  .pill {
    display: flex; align-items: center; gap: 8px;
    background: var(--panel-2); color: var(--text);
    border: 1px solid var(--border); padding: 5px 11px; border-radius: 6px; font-size: 12px;
  }
  .dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); }
  .dot.on { background: var(--ok); box-shadow: 0 0 8px var(--ok); }

  .btn {
    border: 1px solid var(--border); background: var(--panel); color: var(--text);
    padding: 7px 13px; border-radius: 8px; font-size: 12px; font-weight: 600; cursor: pointer;
    transition: all 0.14s ease; white-space: nowrap;
  }
  .btn:hover { border-color: var(--accent); color: var(--accent); background: var(--accent-soft); }
  .btn-solid { background: var(--accent); border-color: var(--accent); color: #ffffff; }
  .btn-solid:hover { opacity: 0.9; color: #ffffff; background: var(--accent); }
  .btn-dashed { background: var(--err-soft); border: 1px solid var(--err); color: var(--err); }
  .btn-dashed:hover { background: var(--err); color: #ffffff; }
  .btn-inv { background: var(--panel-2); border-color: var(--border); color: var(--text); }
  .btn-sm { padding: 5px 10px; font-size: 11.5px; }

  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  input[type="text"], select {
    flex: 1; min-width: 95px; background: var(--input-bg); border: 1px solid var(--border); color: var(--text);
    padding: 7px 10px; border-radius: 8px; font-size: 12.5px; font-family: 'Cascadia Code', Consolas, monospace; outline: none;
  }
  input:focus, select:focus { border-color: var(--accent); }

  .grid-top { display: grid; grid-template-columns: 1.55fr 1fr; gap: 14px; margin-bottom: 14px; }
  .grid-users { display: grid; grid-template-columns: repeat(auto-fit, minmax(350px, 1fr)); gap: 14px; margin-bottom: 14px; }
  @media (max-width: 980px) { .grid-top { grid-template-columns: 1fr; } }

  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 8px; padding: 14px 16px; box-shadow: var(--shadow);
  }
  .card-title {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    font-size: 13px; font-weight: 700; letter-spacing: -0.01em;
    color: var(--text); padding-bottom: 9px; margin-bottom: 11px; border-bottom: 1px solid var(--border);
  }

  .ctrl-bar {
    display: flex; flex-wrap: wrap; gap: 12px; align-items: center; justify-content: space-between;
    background: var(--panel); border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 14px; margin-bottom: 14px; box-shadow: var(--shadow);
  }

  .packet-bar {
    display: flex; align-items: center; gap: 10px;
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px 13px; margin-top: 10px; font-size: 12px; min-height: 40px;
  }
  .packet-pill {
    background: var(--accent); color: #ffffff; font-weight: 700; padding: 3px 9px; border-radius: 5px;
    font-size: 11.5px; animation: pulseIn 0.45s cubic-bezier(0.22, 1, 0.36, 1);
  }
  @keyframes pulseIn { from { opacity: 0; transform: translateX(-14px); } to { opacity: 1; transform: translateX(0); } }

  .fsm-wrap { width: 100%; overflow-x: auto; }
  svg { width: 100%; min-width: 680px; height: auto; display: block; }
  .zone-plain { fill: var(--panel-2); stroke: var(--border); stroke-width: 1.5; stroke-dasharray: 6 4; }
  .zone-enc { fill: var(--ok-soft); stroke: var(--ok); stroke-opacity: 0.55; stroke-width: 1.5; stroke-dasharray: 6 4; }
  .svg-title { fill: var(--text); font-weight: 700; font-family: monospace; font-size: 11.5px; }
  .svg-sub { fill: var(--muted); font-family: monospace; font-size: 10px; }
  .node-box { fill: var(--panel); stroke: var(--border); stroke-width: 2; transition: all 0.55s cubic-bezier(0.22, 1, 0.36, 1); }
  .node-box.active { fill: var(--accent-soft); stroke: var(--accent); stroke-width: 3; }
  .node-box.authed { fill: var(--ok-soft); stroke: var(--ok); stroke-width: 3; }
  .node-box.closed { fill: var(--err-soft); stroke: var(--err); stroke-width: 3; stroke-dasharray: 6 3; }
  .edge-line { stroke: var(--border); stroke-width: 2; transition: stroke 0.45s ease, stroke-width 0.45s ease; }
  .edge-line.lit {
    stroke: var(--accent); stroke-width: 3;
    stroke-dasharray: 8 5;
    animation: flowDash 0.8s linear infinite;
  }
  @keyframes flowDash {
    from { stroke-dashoffset: 26; }
    to { stroke-dashoffset: 0; }
  }

  .attack-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  .attack-card {
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px; padding: 9px 11px;
    display: flex; flex-direction: column; justify-content: space-between; gap: 6px;
  }
  .attack-card h4 { font-size: 12px; font-weight: 700; color: var(--text); }
  .attack-card p { font-size: 11px; color: var(--muted); line-height: 1.3; }

  .badge {
    font-size: 10.5px; font-weight: 700; padding: 3px 8px; border-radius: 999px;
    background: var(--panel-2); color: var(--muted); border: 1px solid var(--border);
  }
  .badge.on { background: var(--ok-soft); color: var(--ok); border-color: var(--ok); }
  .chat-box {
    height: 170px; overflow-y: auto; background: var(--chat-bg); border: 1px solid var(--border);
    border-radius: 8px; padding: 9px; margin: 9px 0; display: flex; flex-direction: column; gap: 6px;
  }
  .bubble {
    max-width: 86%; padding: 7px 10px; border-radius: 8px; font-size: 12px; line-height: 1.4;
    font-family: 'Cascadia Code', Consolas, monospace; word-break: break-word;
  }
  .bubble.in { align-self: flex-start; background: var(--panel); border: 1px solid var(--border); color: var(--text); }
  .bubble.out { align-self: flex-end; background: var(--accent-soft); border: 1px solid var(--accent); color: var(--text); }
  .bubble .ts { font-size: 10px; color: var(--muted); margin-right: 5px; }

  .dl-list { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 7px; }
  .dl-link {
    font-size: 11px; font-weight: 700; color: var(--ok); text-decoration: none;
    background: var(--ok-soft); border: 1px solid var(--ok); padding: 3px 9px; border-radius: 5px;
  }
  .dl-link:hover { background: var(--ok); color: #ffffff; }

  .wire-log { max-height: 225px; overflow-y: auto; display: flex; flex-direction: column; gap: 5px; }
  .ev {
    display: grid; grid-template-columns: 66px 140px 150px 1fr; gap: 10px; align-items: center;
    background: var(--panel-2); border: 1px solid var(--border); border-left: 3px solid var(--accent);
    padding: 7px 11px; border-radius: 6px; font-size: 12px; color: var(--text);
  }
  .ev.enc { border-left-color: var(--ok); background: var(--ok-soft); }
  .ev.blocked { border-left-color: var(--err); background: var(--err-soft); color: var(--err); font-weight: 600; }
  .ev .hex { display: block; font-size: 11px; color: var(--muted); margin-top: 2px; }

  /* Tabs & Pipeline Lab */
  .tabs { display: flex; gap: 8px; margin-bottom: 14px; }
  .tab-btn {
    border: 1px solid var(--border); background: var(--panel); color: var(--muted);
    padding: 9px 16px; border-radius: 9px; font-size: 12.5px; font-weight: 700; cursor: pointer;
    transition: all 0.15s ease;
  }
  .tab-btn.active { background: var(--accent); color: #ffffff; border-color: var(--accent); }
  .pipe-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin: 14px 0; }
  @media (max-width: 820px) { .pipe-grid { grid-template-columns: 1fr; } }
  .pipe-box {
    background: var(--panel-2); border: 2px solid var(--border); border-radius: 10px; padding: 12px 14px;
    transition: all 0.45s cubic-bezier(0.22, 1, 0.36, 1);
  }
  .pipe-box.ok { border-color: var(--ok); background: var(--ok-soft); }
  .pipe-box.err { border-color: var(--err); background: var(--err-soft); }
  .pipe-box h4 { font-size: 12px; font-weight: 800; margin-bottom: 4px; }
  .pipe-box .detail { font-size: 11.5px; color: var(--muted); word-break: break-all; }

  /* Crypto Module Walkthrough Lab */
  .crypto-nav { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }
  .crypto-pill {
    border: 1.5px solid var(--border); background: var(--panel); color: var(--text);
    padding: 8px 14px; border-radius: 8px; font-size: 12px; font-weight: 700; cursor: pointer;
    transition: all 0.15s ease;
  }
  .crypto-pill.active { background: var(--accent-soft); border-color: var(--accent); color: var(--accent); }
  .walk-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 12px; margin-top: 14px; }
  @media (max-width: 820px) { .walk-grid { grid-template-columns: 1fr; } }
  .walk-step {
    background: var(--panel-2); border: 1.5px solid var(--border); border-radius: 8px; padding: 13px 15px;
    opacity: 0.42; transform: translateY(6px);
    transition: opacity 0.45s ease, transform 0.45s cubic-bezier(0.22, 1, 0.36, 1), border-color 0.45s ease, background 0.45s ease;
  }
  .walk-step.lit { opacity: 1; transform: translateY(0); border-color: var(--ok); background: var(--ok-soft); }
  .walk-step.current { opacity: 1; transform: translateY(0); border-color: var(--accent); background: var(--accent-soft); }
  .walk-step pre {
    margin-top: 8px; font-size: 11.5px; line-height: 1.5; color: var(--text);
    white-space: pre-wrap; word-break: break-all; font-family: 'Cascadia Code', Consolas, monospace;
  }
  .cw-visual {
    margin-top: 14px; background: var(--panel-2); border: 1.5px solid var(--border);
    border-radius: 10px; padding: 14px; overflow-x: auto;
  }
  .bit-grid {
    display: grid; grid-template-columns: repeat(32, 1fr); gap: 3px; margin-top: 8px;
  }
  .bit-cell {
    height: 12px; border-radius: 2px; background: var(--border); transition: all 0.35s ease;
  }
  .bit-cell.flipped { background: var(--accent); box-shadow: 0 0 6px var(--accent); }
  .ram-grid {
    display: grid; grid-template-columns: repeat(16, 1fr); gap: 4px; margin-top: 8px;
  }
  .ram-cell {
    text-align: center; padding: 5px 2px; border-radius: 4px; font-size: 11px; font-weight: 700;
    background: var(--ok-soft); border: 1px solid var(--ok); color: var(--ok);
    transition: all 0.5s ease;
  }
  .ram-cell.wiped {
    background: var(--err-soft); border-color: var(--err); color: var(--err);
  }
</style>
</head>
<body data-theme="light">
  <header>
    <div class="brand">
      <h1>Secure Communication Suite</h1>
      <p class="mono">CSE461 • TCP Loopback • AES-256 • RSA-2048 • SHA-256</p>
    </div>
    <div class="row">
      <div class="pill">
        <span id="srv-dot" class="dot"></span>
        <span id="srv-addr" class="mono">Stopped</span>
        <span style="opacity:0.4">|</span>
        <span>Fingerprint: <b id="srv-fp" class="mono">—</b></span>
      </div>
      <select id="theme-sel" onchange="setTheme(this.value)" style="flex:0;min-width:125px;padding:6px 10px">
        <option value="light">Light</option>
        <option value="dark">Dark</option>
        <option value="terminal">Console</option>
      </select>
      <button class="btn btn-inv" onclick="resetAll()">Reset</button>
    </div>
  </header>

  <div class="tabs" style="flex-wrap:wrap">
    <button id="tab-btn-chat" class="tab-btn active" onclick="switchTab('chat')">Chat &amp; Handshake</button>
    <button id="tab-btn-crypto" class="tab-btn" onclick="switchTab('crypto')">Crypto Modules</button>
    <button id="tab-btn-sec" class="tab-btn" onclick="switchTab('sec')">Security Tests</button>
    <button id="tab-btn-pipe" class="tab-btn" onclick="switchTab('pipe')">Worker Pipeline</button>
    <button id="tab-btn-sniff" class="tab-btn" onclick="switchTab('sniff')">Packet Sniffer</button>
    <button id="tab-btn-remote" class="tab-btn" onclick="switchTab('remote')">Remote Device</button>
  </div>

  <!-- TAB 1: Live Chat & Handshake -->
  <div id="tab-chat">
  <div class="ctrl-bar">
    <div class="row">
      <button id="btn-srv-toggle" class="btn btn-solid" onclick="toggleServer()">Start Server</button>
      <button class="btn" onclick="quickSetup()">Quick Demo (Zeyad &amp; Youssef)</button>
    </div>
    <div class="row" style="flex:1;max-width:520px">
      <input id="reg-user" type="text" placeholder="Username (e.g. zeyad)" value="zeyad"/>
      <input id="reg-pass" type="text" placeholder="Password" value="zeyad_pass"/>
      <button class="btn btn-solid" onclick="registerUser()">Add User</button>
    </div>
  </div>

  <div class="card" style="margin-bottom:14px">
    <div class="card-title">
      <span>Handshake State Machine</span>
      <span id="fsm-state-label" class="mono" style="font-size:12px;color:var(--muted)">State: INIT</span>
    </div>
    <div class="fsm-wrap">
      <svg viewBox="0 0 920 218">
        <rect class="zone-plain" x="8" y="8" width="404" height="124" rx="8"/>
        <text x="18" y="25" class="svg-sub" font-weight="700">Unencrypted Handshake (Signed)</text>
        <rect class="zone-enc" x="424" y="8" width="488" height="124" rx="8"/>
        <text x="436" y="25" class="svg-sub" font-weight="700" style="fill:var(--ok)">Encrypted Channel (AES-256 + Sequence Checked)</text>

        <line id="ed-1" class="edge-line" x1="106" y1="77" x2="140" y2="77"/>
        <line id="ed-2" class="edge-line" x1="244" y1="77" x2="278" y2="77"/>
        <line id="ed-3" class="edge-line" x1="396" y1="77" x2="438" y2="77"/>
        <line id="ed-4" class="edge-line" x1="554" y1="77" x2="588" y2="77"/>
        <line id="ed-5" class="edge-line" x1="726" y1="77" x2="758" y2="77"/>

        <g><rect id="st-INIT" class="node-box" x="20" y="49" width="86" height="56" rx="8"/>
           <text x="63" y="74" text-anchor="middle" class="svg-title">INIT</text>
           <text x="63" y="92" text-anchor="middle" class="svg-sub">TCP Open</text></g>

        <g><rect id="st-HELLO" class="node-box" x="140" y="49" width="104" height="56" rx="8"/>
           <text x="192" y="74" text-anchor="middle" class="svg-title">HELLO</text>
           <text x="192" y="92" text-anchor="middle" class="svg-sub">Pin + Sig</text></g>

        <g><rect id="st-KEY_EXCHANGE" class="node-box" x="278" y="49" width="118" height="56" rx="8"/>
           <text x="337" y="74" text-anchor="middle" class="svg-title">KEY_EXCH</text>
           <text x="337" y="92" text-anchor="middle" class="svg-sub">Wrap + KDF</text></g>

        <g><rect id="st-AWAIT_AUTH" class="node-box" x="438" y="49" width="116" height="56" rx="8"/>
           <text x="496" y="74" text-anchor="middle" class="svg-title">AWAIT_AUTH</text>
           <text x="496" y="92" text-anchor="middle" class="svg-sub">Enc Creds</text></g>

        <g><rect id="st-AUTHENTICATING" class="node-box" x="588" y="49" width="138" height="56" rx="8"/>
           <text x="657" y="74" text-anchor="middle" class="svg-title">AUTHENTICATING</text>
           <text x="657" y="92" text-anchor="middle" class="svg-sub">auth.login()</text></g>

        <g><rect id="st-AUTHENTICATED" class="node-box" x="758" y="49" width="142" height="56" rx="8"/>
           <text x="829" y="74" text-anchor="middle" class="svg-title" style="fill:var(--ok)">AUTHENTICATED</text>
           <text x="829" y="92" text-anchor="middle" class="svg-sub">Chat &amp; File I/O</text></g>

        <g><rect id="st-CLOSED" class="node-box" x="330" y="152" width="260" height="54" rx="8"/>
           <rect x="336" y="158" width="248" height="42" rx="5" fill="none" style="stroke:var(--err);stroke-opacity:0.5" stroke-dasharray="4 3"/>
           <text x="460" y="177" text-anchor="middle" class="svg-title" style="fill:var(--err)">CLOSED // ABORT (TERMINAL)</text>
           <text x="460" y="193" text-anchor="middle" class="svg-sub">Wipe Session Keys &amp; Close Socket</text></g>
      </svg>
    </div>
    <div class="packet-bar mono">
      <span id="pkt-pill" class="packet-pill">READY</span>
      <span id="fsm-banner" style="flex:1">Start the server or click "Quick Setup" to begin.</span>
    </div>
    <div class="row mono" style="margin-top:9px;gap:8px;font-size:11px">
      <div style="flex:1;background:var(--panel-2);border:1px solid var(--border);border-radius:7px;padding:7px 10px">
        <div style="color:var(--muted);font-weight:700">KEY EXCHANGE RESULT</div>
        <div id="hs-kex" style="margin-top:2px;color:var(--text)">Session Key: —</div>
      </div>
      <div style="flex:1;background:var(--panel-2);border:1px solid var(--border);border-radius:7px;padding:7px 10px">
        <div style="color:var(--muted);font-weight:700">LOGIN CHECK STATUS</div>
        <div id="hs-auth" style="margin-top:2px;color:var(--text)">Status: —</div>
      </div>
      <div style="flex:1;background:var(--panel-2);border:1px solid var(--border);border-radius:7px;padding:7px 10px">
        <div style="color:var(--muted);font-weight:700">SESSION KEY IN MEMORY</div>
        <div id="hs-mem" style="margin-top:2px;color:var(--ok);font-weight:700">—</div>
      </div>
    </div>
  </div>

  <div class="card" style="margin-bottom:14px">
    <div class="card-title">
      <span>Key Exchange &amp; Server Relay</span>
      <span class="mono" style="font-size:11.5px;color:var(--muted)">Separate session key per client</span>
    </div>
    <div style="display:grid;grid-template-columns:1fr auto 1.15fr auto 1fr;gap:10px;align-items:center" class="mono">
      <div id="relay-p1" style="background:var(--panel-2);border:1.5px solid var(--border);border-radius:10px;padding:10px 12px">
        <div style="font-size:11px;color:var(--muted);font-weight:700">USER 1</div>
        <div id="r-p1-name" style="font-size:14px;font-weight:800;margin:2px 0">—</div>
        <div id="r-p1-kex" style="font-size:11px;color:var(--muted)">Status: waiting</div>
        <div id="r-p1-key" style="font-size:11px;margin-top:4px;color:var(--ok);font-weight:700">Key 1: —</div>
      </div>

      <div style="text-align:center;font-size:11px;color:var(--accent);font-weight:700">
        <div>Wrap Secret Key ──▶</div>
        <div style="color:var(--ok);margin-top:4px">◀── Encrypted (Key 1) ──▶</div>
      </div>

      <div id="relay-srv" style="background:var(--accent-soft);border:1.5px solid var(--accent);border-radius:10px;padding:10px 12px;text-align:center">
        <div style="font-size:11px;color:var(--accent);font-weight:800">CHAT SERVER (KEY STORE)</div>
        <div id="r-srv-pin" style="font-size:11px;color:var(--text);margin:3px 0">Server Fingerprint: —</div>
        <div style="font-size:10.5px;color:var(--muted)">1. Unwraps each user's random secret<br/>2. Derives separate Key 1 &amp; Key 2<br/>3. Decrypts sender → Re-encrypts for receiver</div>
      </div>

      <div style="text-align:center;font-size:11px;color:var(--accent);font-weight:700">
        <div>◀── Wrap Secret Key</div>
        <div style="color:var(--ok);margin-top:4px">◀── Encrypted (Key 2) ──▶</div>
      </div>

      <div id="relay-p2" style="background:var(--panel-2);border:1.5px solid var(--border);border-radius:10px;padding:10px 12px">
        <div style="font-size:11px;color:var(--muted);font-weight:700">USER 2</div>
        <div id="r-p2-name" style="font-size:14px;font-weight:800;margin:2px 0">—</div>
        <div id="r-p2-kex" style="font-size:11px;color:var(--muted)">Status: waiting</div>
        <div id="r-p2-key" style="font-size:11px;margin-top:4px;color:var(--ok);font-weight:700">Key 2: —</div>
      </div>
    </div>
    <div id="relay-caption" class="mono" style="margin-top:9px;font-size:11.5px;color:var(--muted)">
      Add &amp; log in two users (e.g. zeyad &amp; youssef) to see each user's independent session key and how messages are encrypted from sender to server to receiver.
    </div>
  </div>

  <!-- Dynamic Per-User Live Cards (Everything Visible Side-by-Side!) -->
  <div id="users-grid" class="grid-users"></div>
  </div><!-- /tab-chat -->

  <!-- TAB 2: Crypto Modules Walkthrough -->
  <div id="tab-crypto" style="display:none">
    <div class="card">
      <div class="card-title">
        <span>Cryptographic Modules</span>
        <span id="cw-title" class="mono" style="font-size:12px;color:var(--muted)">Select a module</span>
      </div>
      <div class="crypto-nav">
        <button id="cw-btn-aes" class="crypto-pill active" onclick="selectCryptoMod('aes')">AES-256 Block Cipher</button>
        <button id="cw-btn-rsa" class="crypto-pill" onclick="selectCryptoMod('rsa')">RSA-2048 Public Key</button>
        <button id="cw-btn-hashing" class="crypto-pill" onclick="selectCryptoMod('hashing')">SHA-256, HMAC &amp; PBKDF2</button>
        <button id="cw-btn-auth" class="crypto-pill" onclick="selectCryptoMod('auth')">Password Auth &amp; Certs</button>
        <button id="cw-btn-key_mgmt" class="crypto-pill" onclick="selectCryptoMod('key_mgmt')">Key Store &amp; Memory Wipe</button>
      </div>
      <div class="row">
        <input id="cw-input" type="text" value="Hello CSE461!" placeholder="Sample text or password..."/>
        <button class="btn btn-solid" onclick="runCryptoDemo(false, false)">Run Walkthrough</button>
        <button class="btn" onclick="runCryptoDemo(false, true)">Step-by-Step</button>
        <button id="cw-next-btn" class="btn btn-solid" style="display:none" onclick="advanceCryptoStep()">Next Step →</button>
        <button id="cw-fresh-rsa" class="btn" style="display:none" onclick="runCryptoDemo(true, false)">New 2048-bit RSA Key</button>
      </div>
      <div id="cw-desc" class="packet-bar mono" style="margin-top:10px">
        <span class="packet-pill" id="cw-pill">AES-256</span>
        <span id="cw-summary">Click "Run Live Walkthrough" to watch the real pure-Python module execute step-by-step.</span>
      </div>
      <div id="cw-diagram" class="cw-visual"></div>
      <div id="cw-steps" class="walk-grid"></div>
    </div>
  </div>

  <!-- TAB 3: Security Tests & Wire Log -->
  <div id="tab-sec" style="display:none">
    <div class="card" style="margin-bottom:14px">
      <div class="card-title">
        <span>Handshake State Machine (Live Defense View)</span>
        <span id="sec-fsm-label" class="mono" style="font-size:12px;color:var(--muted)">State: INIT</span>
      </div>
      <div class="fsm-wrap">
        <svg viewBox="0 0 920 218">
          <rect class="zone-plain" x="8" y="8" width="404" height="124" rx="8"/>
          <text x="18" y="25" class="svg-sub" font-weight="700">Unencrypted Handshake (Signed)</text>
          <rect class="zone-enc" x="424" y="8" width="488" height="124" rx="8"/>
          <text x="436" y="25" class="svg-sub" font-weight="700" style="fill:var(--ok)">Encrypted Channel (AES-256 + Sequence Checked)</text>

          <line id="sec-ed-1" class="edge-line" x1="106" y1="77" x2="140" y2="77"/>
          <line id="sec-ed-2" class="edge-line" x1="244" y1="77" x2="278" y2="77"/>
          <line id="sec-ed-3" class="edge-line" x1="396" y1="77" x2="438" y2="77"/>
          <line id="sec-ed-4" class="edge-line" x1="554" y1="77" x2="588" y2="77"/>
          <line id="sec-ed-5" class="edge-line" x1="726" y1="77" x2="758" y2="77"/>

          <g><rect id="sec-st-INIT" class="node-box" x="20" y="49" width="86" height="56" rx="8"/>
             <text x="63" y="74" text-anchor="middle" class="svg-title">INIT</text>
             <text x="63" y="92" text-anchor="middle" class="svg-sub">TCP Open</text></g>
          <g><rect id="sec-st-HELLO" class="node-box" x="140" y="49" width="104" height="56" rx="8"/>
             <text x="192" y="74" text-anchor="middle" class="svg-title">HELLO</text>
             <text x="192" y="92" text-anchor="middle" class="svg-sub">Pin + Sig</text></g>
          <g><rect id="sec-st-KEY_EXCHANGE" class="node-box" x="278" y="49" width="118" height="56" rx="8"/>
             <text x="337" y="74" text-anchor="middle" class="svg-title">KEY_EXCH</text>
             <text x="337" y="92" text-anchor="middle" class="svg-sub">Wrap + KDF</text></g>
          <g><rect id="sec-st-AWAIT_AUTH" class="node-box" x="438" y="49" width="116" height="56" rx="8"/>
             <text x="496" y="74" text-anchor="middle" class="svg-title">AWAIT_AUTH</text>
             <text x="496" y="92" text-anchor="middle" class="svg-sub">Enc Creds</text></g>
          <g><rect id="sec-st-AUTHENTICATING" class="node-box" x="588" y="49" width="138" height="56" rx="8"/>
             <text x="657" y="74" text-anchor="middle" class="svg-title">AUTHENTICATING</text>
             <text x="657" y="92" text-anchor="middle" class="svg-sub">auth.login()</text></g>
          <g><rect id="sec-st-AUTHENTICATED" class="node-box" x="758" y="49" width="142" height="56" rx="8"/>
             <text x="829" y="74" text-anchor="middle" class="svg-title" style="fill:var(--ok)">AUTHENTICATED</text>
             <text x="829" y="92" text-anchor="middle" class="svg-sub">Chat &amp; File I/O</text></g>
          <g><rect id="sec-st-CLOSED" class="node-box" x="330" y="152" width="260" height="54" rx="8"/>
             <rect x="336" y="158" width="248" height="42" rx="5" fill="none" style="stroke:var(--err);stroke-opacity:0.5" stroke-dasharray="4 3"/>
             <text x="460" y="177" text-anchor="middle" class="svg-title" style="fill:var(--err)">CLOSED // ABORT (TERMINAL)</text>
             <text x="460" y="193" text-anchor="middle" class="svg-sub">Wipe Session Keys &amp; Close Socket</text></g>
        </svg>
      </div>
      <div class="packet-bar mono">
        <span id="sec-pill" class="packet-pill">READY</span>
        <span id="sec-banner" style="flex:1">Click any security test below to watch the FSM block the attack and drop into CLOSED // ABORT.</span>
      </div>
    </div>

    <div class="card" style="margin-bottom:14px">
      <div class="card-title"><span>Security Attacks &amp; Edge Cases</span><span class="mono" style="font-size:11.5px;color:var(--muted)">7 test scenarios</span></div>
      <div class="attack-grid" style="grid-template-columns:repeat(auto-fit, minmax(230px, 1fr))">
        <div class="attack-card">
          <div><h4>Fake Server Impersonator</h4><p>Connect using a wrong server fingerprint.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('bad_fingerprint')">Test Fake Server</button>
        </div>
        <div class="attack-card">
          <div><h4>Replayed Old Packet</h4><p>Send an already-used packet number (0) twice.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('replay')">Test Replay Attack</button>
        </div>
        <div class="attack-card">
          <div><h4>Modified Encrypted Data</h4><p>Change 1 byte of an encrypted message in transit.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('tamper')">Test Tampered Data</button>
        </div>
        <div class="attack-card">
          <div><h4>Wrong Login Password</h4><p>Try logging in with an incorrect password.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('bad_password')">Test Wrong Password</button>
        </div>
        <div class="attack-card">
          <div><h4>5 Wrong Passwords Lockout</h4><p>Fail 5 times, then block even the correct password.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('lockout_5x')">Test 5-Attempt Lockout</button>
        </div>
        <div class="attack-card">
          <div><h4>Chat Before Logging In</h4><p>Try sending a chat message before handshake finishes.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('unauth_chat')">Test Unauthenticated Chat</button>
        </div>
        <div class="attack-card">
          <div><h4>Send After Disconnecting</h4><p>Try sending a message after closing the session and wiping keys.</p></div>
          <button class="btn btn-dashed btn-sm" onclick="runAttack('send_disconnected')">Test Send While Disconnected</button>
        </div>
      </div>
    </div>

    <!-- Live Wire & Frame Inspector -->
    <div class="card">
      <div class="card-title">
        <span>Live Wire &amp; Packet Inspector</span>
        <div class="row">
          <span class="mono" style="font-size:11px;color:var(--muted)">BLUE = HANDSHAKE • GREEN = ENCRYPTED • RED = BLOCKED</span>
          <a class="btn btn-sm" href="/api/export_log" download="security_audit_log.json" style="text-decoration:none">↓ Export Audit JSON</a>
        </div>
      </div>
      <div id="wire-log" class="wire-log" style="max-height:360px"></div>
    </div>
  </div>

  <!-- TAB 2: Interactive Worker Pipeline Lab + Algorithm Selector -->
  <div id="tab-pipe" style="display:none">
    <div class="card" style="margin-bottom:14px">
      <div class="card-title">
        <span>Threaded Worker Pipelines &amp; Algorithm Config (pipeline.py + config.py)</span>
        <span class="mono" style="color:var(--muted)">6 QUEUE-JOINED THREADS • FR16 WEAK-CRYPTO GUARD</span>
      </div>
      <div class="row" style="margin-bottom:10px">
        <input id="pipe-user" type="text" value="zeyad" style="max-width:130px" placeholder="user (or intruder)"/>
        <input id="pipe-msg" type="text" value="Top secret CSE461 payload!" placeholder="Message to send through 6 worker threads..."/>
        <select id="pipe-cipher" style="max-width:130px">
          <option value="AES-EAX">AES-EAX (Safe)</option>
          <option value="DES">DES (Weak!)</option>
        </select>
        <select id="pipe-hash" style="max-width:130px">
          <option value="SHA-256">SHA-256 (Safe)</option>
          <option value="MD5">MD5 (Weak!)</option>
        </select>
        <label class="mono" style="font-size:11.5px;display:flex;align-items:center;gap:5px;cursor:pointer">
          <input id="pipe-weak" type="checkbox"/> Allow Weak
        </label>
        <select id="pipe-tamper" style="max-width:190px">
          <option value="none">Mode: Clean Delivery</option>
          <option value="sig">Attack: Corrupt Signature</option>
          <option value="blob">Attack: Corrupt Ciphertext</option>
        </select>
        <button class="btn btn-solid" onclick="runPipelineLab()">Run Pipeline</button>
      </div>
      <div id="pipe-warn" class="mono" style="display:none;padding:9px 12px;border-radius:7px;margin-bottom:9px;background:var(--err-soft);border:1.5px solid var(--err);color:var(--err);font-size:12px;font-weight:700"></div>
      <div id="pipe-banner" class="packet-bar mono">
        <span class="packet-pill">PIPELINE</span>
        <span id="pipe-status">Click "Run 6-Stage Pipeline" to watch Hash → Encrypt → Sign → Verify → Decrypt → CheckHash run on real worker threads.</span>
      </div>

      <div style="font-size:11px;font-weight:800;color:var(--muted);margin-top:14px;letter-spacing:0.08em" class="mono">SEND PIPELINE (3 BACKGROUND WORKER THREADS)</div>
      <div class="pipe-grid">
        <div id="p-hash" class="pipe-box"><h4>1. Hash Worker</h4><div class="detail mono">Waiting...</div></div>
        <div id="p-enc" class="pipe-box"><h4>2. Encrypt Worker</h4><div class="detail mono">Waiting...</div></div>
        <div id="p-sign" class="pipe-box"><h4>3. Sign Worker</h4><div class="detail mono">Waiting...</div></div>
      </div>

      <div style="font-size:11px;font-weight:800;color:var(--muted);margin-top:6px;letter-spacing:0.08em" class="mono">RECEIVE PIPELINE (3 BACKGROUND WORKER THREADS)</div>
      <div class="pipe-grid">
        <div id="p-ver" class="pipe-box"><h4>4. Verify Signature Worker</h4><div class="detail mono">Waiting...</div></div>
        <div id="p-dec" class="pipe-box"><h4>5. Decrypt Worker</h4><div class="detail mono">Waiting...</div></div>
        <div id="p-chk" class="pipe-box"><h4>6. Check Hash Worker</h4><div class="detail mono">Waiting...</div></div>
      </div>

      <!-- Visual Plaintext -> Ciphertext/Signature -> Verified Output Comparison -->
      <div class="pipe-grid mono" style="margin-top:14px">
        <div style="background:var(--panel-2);border:1.5px solid var(--border);border-radius:10px;padding:12px">
          <div style="font-size:11px;font-weight:800;color:var(--accent)">INPUT PLAINTEXT</div>
          <div id="pipe-vis-in" style="margin-top:6px;font-size:12.5px;padding:7px 9px;background:var(--panel);border:1px solid var(--border);border-radius:6px;word-break:break-word">—</div>
          <div id="pipe-vis-hash" style="margin-top:6px;font-size:10.5px;color:var(--muted);word-break:break-all">digest: —</div>
        </div>
        <div style="background:var(--panel-2);border:1.5px solid var(--border);border-radius:10px;padding:12px">
          <div style="font-size:11px;font-weight:800;color:var(--err)">CIPHERTEXT + SIGNATURE (ON WIRE)</div>
          <div id="pipe-vis-cipher" style="margin-top:6px;font-size:11px;padding:7px 9px;background:var(--panel);border:1px solid var(--border);border-radius:6px;max-height:74px;overflow-y:auto;word-break:break-all;color:var(--muted)">—</div>
          <div id="pipe-vis-sig" style="margin-top:6px;font-size:10.5px;color:var(--accent);word-break:break-all">sig: —</div>
        </div>
        <div id="pipe-vis-out-card" style="background:var(--panel-2);border:1.5px solid var(--border);border-radius:10px;padding:12px">
          <div style="font-size:11px;font-weight:800;color:var(--ok)">VERIFIED OUTPUT (RECEIVE PIPELINE)</div>
          <div id="pipe-vis-out" style="margin-top:6px;font-size:12.5px;padding:7px 9px;background:var(--panel);border:1px solid var(--border);border-radius:6px;word-break:break-word">—</div>
        </div>
      </div>
    </div>
  </div>

  <!-- TAB 5: Wireshark / Eavesdropper View -->
  <div id="tab-sniff" style="display:none">
    <div class="card">
      <div class="card-title">
        <span>Wireshark / Network Eavesdropper View (Plaintext vs. Raw TCP Wire Bytes)</span>
        <span class="mono" style="color:var(--muted)">[4B LENGTH | 1B TYPE | 4B SEQ] + [TAG + CIPHERTEXT]</span>
      </div>
      <div id="sniffer-list" style="display:flex;flex-direction:column;gap:10px"></div>
    </div>
  </div>

  <!-- TAB 6: Remote Device (Phone or 2nd Laptop over Wi-Fi) -->
  <div id="tab-remote" style="display:none">
    <div class="card">
      <div class="card-title">
        <span>Connect a Remote Device (Phone or 2nd Laptop on Same Wi-Fi)</span>
        <a class="btn btn-sm" href="/remote" target="_blank" style="text-decoration:none">Open Remote Window Here</a>
      </div>
      <div class="walk-grid mono" style="margin-top:4px">
        <div class="walk-step lit">
          <b style="font-size:13px">Option 1: Phone / Tablet Browser (No Python Needed)</b>
          <pre id="rem-phone-info">1. Start Server &amp; add users in Tab 1 (or click Quick Demo).
2. Connect your phone to the same Wi-Fi / hotspot.
3. Open this URL in your phone's browser:

   http://...:8080/remote

Messages &amp; files from your phone appear live in Tab 1 and Packet Sniffer!</pre>
        </div>
        <div class="walk-step lit">
          <b style="font-size:13px">Option 2: 2nd Laptop (True Remote TCP Client)</b>
          <pre id="rem-laptop-info">Run on the 2nd laptop (same Wi-Fi):

   python -m secure_suite.lan_chat client --host ... --port ...

Server Fingerprint (paste on 2nd laptop):
   —</pre>
        </div>
      </div>
    </div>
  </div>

<script>
  let stateData = null;
  let animating = false;
  let traceRunId = 0;
  const draftInputs = {};   // Preserve typed text across live SSE updates
  const draftTargets = {};  // Preserve chosen recipient across live SSE updates
  const draftLoginPass = {}; // Preserve typed login password so user can test right OR wrong password!

  async function api(path, body) {
    const opts = body !== undefined
      ? { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) }
      : {};
    const res = await fetch(path, opts);
    return await res.json();
  }

  function escapeHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  function highlightFSM(stateName, packetText, bannerText) {
    const order = ['INIT','HELLO','KEY_EXCHANGE','AWAIT_AUTH','AUTHENTICATING','AUTHENTICATED'];
    for (const prefix of ['', 'sec-']) {
      [...order, 'CLOSED'].forEach(id => {
        const el = document.getElementById(`${prefix}st-${id}`);
        if (el) el.className.baseVal = 'node-box';
      });
      ['ed-1','ed-2','ed-3','ed-4','ed-5'].forEach(id => {
        const ed = document.getElementById(`${prefix}${id}`);
        if (ed) ed.className.baseVal = 'edge-line';
      });
      const activeEl = document.getElementById(`${prefix}st-${stateName}`);
      if (activeEl) activeEl.className.baseVal = 'node-box ' + (stateName === 'CLOSED' ? 'closed' : (stateName === 'AUTHENTICATED' ? 'authed' : 'active'));
      const idx = order.indexOf(stateName);
      for (let i = 1; i <= idx; i++) {
        const ed = document.getElementById(`${prefix}ed-${i}`);
        if (ed) ed.className.baseVal = 'edge-line lit';
      }
    }
    const lbl1 = document.getElementById('fsm-state-label');
    const lbl2 = document.getElementById('sec-fsm-label');
    if (lbl1) lbl1.textContent = `State: ${stateName}`;
    if (lbl2) lbl2.textContent = `State: ${stateName}`;
    if (packetText) {
      for (const pid of ['pkt-pill', 'sec-pill']) {
        const pill = document.getElementById(pid);
        if (pill) {
          pill.textContent = packetText;
          pill.style.animation = 'none';
          void pill.offsetWidth;
          pill.style.animation = 'pulseIn 0.45s cubic-bezier(0.22, 1, 0.36, 1)';
        }
      }
    }
    if (bannerText) {
      const b1 = document.getElementById('fsm-banner');
      const b2 = document.getElementById('sec-banner');
      if (b1) b1.textContent = bannerText;
      if (b2) b2.textContent = bannerText;
    }
  }

  async function playTrace(trace, delayMs = 600) {
    if (!trace || !trace.length) { animating = false; return; }
    const myRun = ++traceRunId;
    animating = true;
    for (let i = 0; i < trace.length; i++) {
      if (myRun !== traceRunId) return; // Cancelled by a newer trace
      const step = trace[i];
      highlightFSM(step.state, step.packet || step.state, step.label);
      if (i < trace.length - 1) {
        await new Promise(r => setTimeout(r, delayMs));
      }
    }
    if (myRun === traceRunId) animating = false;
  }

  function renderUserCards(data) {
    const grid = document.getElementById('users-grid');
    const users = data.registered_users || [];

    if (!users.length) {
      grid.innerHTML = `<div class="card mono" style="color:#52525b;font-size:12.5px;text-align:center;padding:24px">
        No peer cards yet — click <b>"+ Add User"</b> or <b>"⚡ Quick Setup"</b> above to spawn live interactive peers!
      </div>`;
      return;
    }

    // Save current input focus & drafts before updating DOM
    const activeId = document.activeElement ? document.activeElement.id : null;
    for (const u of users) {
      const inp = document.getElementById(`msg-${u}`);
      const sel = document.getElementById(`to-${u}`);
      const lpass = document.getElementById(`lpass-${u}`);
      if (inp) draftInputs[u] = inp.value;
      if (sel) draftTargets[u] = sel.value;
      if (lpass) draftLoginPass[u] = lpass.value;
    }

    grid.innerHTML = users.map(u => {
      const info = data.clients[u] || { state: 'OFFLINE', connected: false, tx_seq: 0, rx_seq: 0, password: '' };
      const others = users.filter(x => x !== u);
      const targetOpts = [...others, '*'];
      const chosenTarget = draftTargets[u] && targetOpts.includes(draftTargets[u]) ? draftTargets[u] : targetOpts[0];
      const msgs = (data.inboxes && data.inboxes[u]) || [];
      const files = (data.received_files && data.received_files[u]) || [];

      const bubbles = msgs.length
        ? msgs.map(m => `<div class="bubble ${m.direction}"><span class="ts">${m.time}</span>${escapeHtml(m.text)}</div>`).join('')
        : `<div class="mono" style="color:#71717a;font-size:11.5px">No messages yet. ${info.connected ? 'Type below to send encrypted chat!' : 'Click Connect to run the handshake.'}</div>`;

      const dlHtml = files.length
        ? `<div class="dl-list">${files.map(f => `<a class="dl-link mono" href="/api/download?user=${encodeURIComponent(u)}&file=${encodeURIComponent(f.name)}" download>↓ ${escapeHtml(f.name)} (${f.size}B)</a>`).join('')}</div>`
        : '';

      const loginVal = (draftLoginPass[u] !== undefined) ? draftLoginPass[u] : info.password;
      const authControls = info.connected
        ? `<button class="btn btn-sm" onclick="disconnectUser('${escapeHtml(u)}')">Disconnect</button>`
        : `<div class="row" style="margin-bottom:8px">
             <input id="lpass-${escapeHtml(u)}" type="text" value="${escapeHtml(loginVal)}" placeholder="Enter password to test login..." onkeydown="if(event.key==='Enter')loginPeer('${escapeHtml(u)}')"/>
             <button class="btn btn-solid btn-sm" onclick="loginPeer('${escapeHtml(u)}')">Login &amp; Handshake</button>
           </div>`;

      return `<div class="card">
        <div class="card-title">
          <span>${escapeHtml(u)}</span>
          <div class="row">
            <span class="mono" style="font-size:11px;color:var(--muted)">Sent: ${info.tx_seq} • Recv: ${info.rx_seq}</span>
            <span class="badge mono ${info.connected ? 'on' : ''}">${info.connected ? 'Online' : info.state}</span>
            ${info.connected ? authControls : ''}
          </div>
        </div>
        ${!info.connected ? authControls : ''}
        <div class="mono" style="font-size:11px;margin-bottom:6px;color:${info.connected ? 'var(--ok)' : 'var(--muted)'}">
          SESSION KEY: <b>${escapeHtml(info.key_status || 'NO KEY YET')}</b>
        </div>
        <div id="chat-${escapeHtml(u)}" class="chat-box">${bubbles}</div>
        <div class="row" style="margin-bottom:7px">
          <select id="to-${escapeHtml(u)}" style="max-width:135px" onchange="draftTargets['${escapeHtml(u)}']=this.value">
            ${targetOpts.map(t => `<option value="${escapeHtml(t)}" ${t===chosenTarget?'selected':''}>${t==='*'?'* (All)':'→ '+escapeHtml(t)}</option>`).join('')}
          </select>
          <input id="msg-${escapeHtml(u)}" type="text" value="${escapeHtml(draftInputs[u] || '')}" placeholder="Type encrypted message..." onkeydown="if(event.key==='Enter')sendMsg('${escapeHtml(u)}')"/>
          <button class="btn btn-solid btn-sm" onclick="sendMsg('${escapeHtml(u)}')">Send</button>
        </div>
        <div class="row" style="justify-content:space-between">
          <label class="btn btn-sm" style="display:inline-flex;align-items:center;gap:6px">
            ↑ Send Real File
            <input type="file" style="display:none" onchange="uploadFile('${escapeHtml(u)}', this)"/>
          </label>
          <span class="mono" style="font-size:11px;color:var(--muted)">Try sending while offline to test block!</span>
        </div>
        ${dlHtml}
      </div>`;
    }).join('');

    for (const u of users) {
      const box = document.getElementById(`chat-${u}`);
      if (box) box.scrollTop = box.scrollHeight;
    }
    if (activeId) {
      const el = document.getElementById(activeId);
      if (el) { el.focus(); if (el.setSelectionRange) el.setSelectionRange(el.value.length, el.value.length); }
    }
  }

  function render(data) {
    stateData = data;
    const running = data.server.running;
    document.getElementById('srv-dot').className = 'dot' + (running ? ' on' : '');
    document.getElementById('srv-addr').textContent = running ? `${data.server.host}:${data.server.port}` : 'SERVER STOPPED';
    document.getElementById('srv-fp').textContent = running ? data.server.fingerprint.slice(0, 16) + '...' : '—';
    const srvBtn = document.getElementById('btn-srv-toggle');
    srvBtn.textContent = running ? 'Stop Server' : 'Start Server';
    srvBtn.className = running ? 'btn' : 'btn btn-solid';

    const lanIp = data.server.host || '127.0.0.1';
    const uiPort = window.location.port || '8080';
    const remPhone = document.getElementById('rem-phone-info');
    const remLap = document.getElementById('rem-laptop-info');
    if (remPhone) {
      remPhone.textContent =
        `1. Start Server & add users in Tab 1 (or click Quick Demo).\n` +
        `2. Connect your phone to the same Wi-Fi / hotspot.\n` +
        `3. Open this URL in Chrome / Safari on your phone:\n\n` +
        `   http://${lanIp}:${uiPort}/remote\n\n` +
        `Messages & files from your phone go through the real ChatServer\n` +
        `and show up live in Tab 1 and Packet Sniffer!`;
    }
    if (remLap) {
      remLap.textContent = running
        ? `Run on the 2nd laptop (same Wi-Fi):\n\n   python -m secure_suite.lan_chat client --host ${lanIp} --port ${data.server.port}\n\nServer Fingerprint (paste on 2nd laptop):\n   ${data.server.fingerprint}`
        : `Start the TCP Server in Tab 1 first to get the TCP port and RSA-2048 fingerprint.`;
    }

    renderUserCards(data);

    // Update Two-Peer Key Exchange & Relay Visual
    const users = data.registered_users || [];
    const p1 = users[0], p2 = users[1];
    document.getElementById('r-srv-pin').textContent = data.server.running
      ? `RSA Pin: ${data.server.fingerprint.slice(0, 14)}... (:${data.server.port})`
      : 'Server offline';
    if (p1) {
      const c1 = data.clients[p1];
      document.getElementById('r-p1-name').textContent = p1;
      document.getElementById('r-p1-kex').textContent = c1.connected ? 'Handshake: AUTHENTICATED' : `Status: ${c1.state}`;
      document.getElementById('r-p1-key').textContent = `Key 1: ${c1.key_status}`;
      document.getElementById('r-p1-key').style.color = c1.connected ? 'var(--ok)' : 'var(--muted)';
    } else {
      document.getElementById('r-p1-name').textContent = '—';
      document.getElementById('r-p1-kex').textContent = 'Handshake: waiting';
      document.getElementById('r-p1-key').textContent = 'Key 1: —';
    }
    if (p2) {
      const c2 = data.clients[p2];
      document.getElementById('r-p2-name').textContent = p2;
      document.getElementById('r-p2-kex').textContent = c2.connected ? 'Handshake: AUTHENTICATED' : `Status: ${c2.state}`;
      document.getElementById('r-p2-key').textContent = `Key 2: ${c2.key_status}`;
      document.getElementById('r-p2-key').style.color = c2.connected ? 'var(--ok)' : 'var(--muted)';
    } else {
      document.getElementById('r-p2-name').textContent = '—';
      document.getElementById('r-p2-kex').textContent = 'Handshake: waiting';
      document.getElementById('r-p2-key').textContent = 'Key 2: —';
    }
    if (p1 && p2 && data.clients[p1].connected && data.clients[p2].connected) {
      document.getElementById('relay-caption').textContent =
        `LIVE: ${p1} encrypts with Key 1 (${data.clients[p1].key_status}) -> Server decrypts & re-encrypts with ${p2}'s Key 2 (${data.clients[p2].key_status}) -> ${p2} decrypts! Neither peer ever shares the other's key.`;
    }

    const hs = data.last_handshake || {};
    document.getElementById('hs-kex').textContent = hs.enc_key ? `enc: ${hs.enc_key}` : 'enc_key: —';
    document.getElementById('hs-auth').textContent = hs.auth_status || 'status: —';
    const memEl = document.getElementById('hs-mem');
    memEl.textContent = hs.key_status || '—';
    memEl.style.color = (hs.key_status || '').includes('WIPED') ? 'var(--err)' : 'var(--ok)';

    if (!animating && data.events.length) {
      const last = data.events[data.events.length - 1];
      if (last.state) highlightFSM(last.state, `${last.src} → ${last.dst} [${last.msg_type}]`, last.summary);
    }

    const log = document.getElementById('wire-log');
    log.innerHTML = [...data.events].reverse().map(ev => {
      const cls = ev.status === 'blocked' ? 'blocked' : (ev.encrypted ? 'enc' : '');
      const hex = ev.hex_preview ? `<span class="hex mono">wire/hash: ${escapeHtml(ev.hex_preview)}</span>` : '';
      return `<div class="ev ${cls}">
        <span class="mono" style="color:var(--muted)">${ev.time}</span>
        <span><b>${escapeHtml(ev.src)}</b> → <b>${escapeHtml(ev.dst)}</b></span>
        <span class="mono" style="color:var(--accent);font-weight:700">${escapeHtml(ev.msg_type)}</span>
        <div>${escapeHtml(ev.summary)}${hex}</div>
      </div>`;
    }).join('');

    const sniff = document.getElementById('sniffer-list');
    const frames = data.sniffer_frames || [];
    sniff.innerHTML = frames.length
      ? [...frames].reverse().map(f => `
        <div style="display:grid;grid-template-columns:1fr 1.6fr;gap:12px;background:var(--panel-2);border:1px solid var(--border);border-radius:8px;padding:10px 12px" class="mono">
          <div>
            <div style="font-size:11px;color:var(--ok);font-weight:800">AUTHORIZED PEER VIEW (${f.time})</div>
            <div style="font-size:12px;margin-top:3px"><b>${escapeHtml(f.src)} → ${escapeHtml(f.dst)}</b></div>
            <div style="font-size:12.5px;margin-top:5px;padding:6px 8px;background:var(--ok-soft);border:1px solid var(--ok);border-radius:5px">"${escapeHtml(f.plaintext)}"</div>
          </div>
          <div>
            <div style="font-size:11px;color:var(--err);font-weight:800">WIRESHARK EAVESDROPPER VIEW (${f.total_bytes}B ON TCP)</div>
            <div style="font-size:11px;margin-top:4px;color:var(--accent)"><b>9B Header [Len|Type|Seq=${f.seq}]:</b> ${escapeHtml(f.header_hex)}</div>
            <div style="font-size:11px;margin-top:4px;color:var(--muted);word-break:break-all"><b>Encrypted Payload + Tag:</b> ${escapeHtml(f.cipher_hex)}</div>
          </div>
        </div>`).join('')
      : '<div class="mono" style="color:var(--muted);font-size:12px;padding:16px;text-align:center">Send an encrypted chat message in Tab 1 to capture live TCP wire frames here!</div>';
  }

  async function toggleServer() {
    if (stateData && stateData.server.running) await api('/api/server/stop', {});
    else await api('/api/server/start', {});
  }

  async function quickSetup() {
    animating = true;
    highlightFSM('INIT', 'Quick Demo', 'Starting server and connecting Zeyad & Youssef...');
    try {
      await api('/api/server/start', {});
      await api('/api/register', { username: 'zeyad', password: 'zeyad_pass' });
      await api('/api/register', { username: 'youssef', password: 'youssef_pass' });
      const [r1, r2] = await Promise.all([
        api('/api/connect', { user: 'zeyad', password: 'zeyad_pass' }),
        api('/api/connect', { user: 'youssef', password: 'youssef_pass' }),
      ]);
      const trace = (r2 && r2.trace) || (r1 && r1.trace);
      if (trace) await playTrace(trace, 520);
      else animating = false;
    } catch (e) {
      animating = false;
    }
  }

  async function resetAll() { await api('/api/reset', {}); }

  async function registerUser() {
    const u = document.getElementById('reg-user').value.trim();
    const p = document.getElementById('reg-pass').value.trim();
    const r = await api('/api/register', { username: u, password: p });
    if (!r.ok) highlightFSM('CLOSED', 'REGISTER ERR', r.error);
    else if (u === 'zeyad') {
      document.getElementById('reg-user').value = 'youssef';
      document.getElementById('reg-pass').value = 'youssef_pass';
    } else if (u === 'youssef') {
      document.getElementById('reg-user').value = 'omar';
      document.getElementById('reg-pass').value = 'omar_pass';
    }
  }

  async function connectUser(user, password) {
    animating = true;
    highlightFSM('INIT', `${user} -> Server`, `Opening TCP connection for ${user}...`);
    const r = await api('/api/connect', { user, password });
    if (r.trace) await playTrace(r.trace, 600);
    else {
      animating = false;
      if (!r.ok && r.error) highlightFSM('CLOSED', 'CONNECT BLOCKED', r.error);
    }
  }

  async function loginPeer(user) {
    const inp = document.getElementById(`lpass-${user}`);
    const password = inp ? inp.value : '';
    draftLoginPass[user] = password;
    await connectUser(user, password);
  }

  async function disconnectUser(user) {
    animating = true;
    const r = await api('/api/disconnect', { user });
    if (r.trace) await playTrace(r.trace, 500);
    else animating = false;
  }

  async function sendMsg(from) {
    const inp = document.getElementById(`msg-${from}`);
    const sel = document.getElementById(`to-${from}`);
    const text = inp ? inp.value.trim() : '';
    const to = sel ? sel.value : '*';
    if (!text) return;
    draftInputs[from] = '';
    if (inp) inp.value = '';
    const r = await api('/api/send', { from, to, text });
    if (r.trace) await playTrace(r.trace);
  }

  async function uploadFile(from, fileInput) {
    const file = fileInput.files[0];
    fileInput.value = '';
    if (!file) return;
    if (file.size > 900_000) {
      highlightFSM('CLOSED', 'FILE TOO LARGE', 'Max frame size is 1 MB (~900 KB file limit).');
      return;
    }
    const sel = document.getElementById(`to-${from}`);
    const to = sel ? sel.value : '';
    if (!to || to === '*') {
      highlightFSM('CLOSED', 'PICK RECIPIENT', 'Choose a specific peer (not * All) to send a file.');
      return;
    }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const r = await api('/api/send_file', { from, to, filename: file.name, data_b64: btoa(bin) });
    if (r.trace) await playTrace(r.trace);
  }

  async function runAttack(type) {
    animating = true;
    const r = await api('/api/attack', { type });
    if (r.trace && r.trace.length) {
      const last = r.trace[r.trace.length - 1];
      const sp = document.getElementById('sec-pill');
      const sb = document.getElementById('sec-banner');
      if (sp) sp.textContent = last.packet || last.state;
      if (sb) sb.textContent = last.label || '';
      await playTrace(r.trace, 550);
    } else {
      animating = false;
      if (!r.ok && r.error) {
        highlightFSM('CLOSED', 'ATTACK ERR', r.error);
        const sb = document.getElementById('sec-banner');
        if (sb) sb.textContent = r.error;
      }
    }
  }

  // Instant SSE push subscription (zero polling lag!)
  function connectSSE() {
    const es = new EventSource('/api/stream');
    es.onmessage = (e) => render(JSON.parse(e.data));
    es.onerror = () => { es.close(); setTimeout(connectSSE, 1000); };
  }

  function setTheme(name) {
    document.body.setAttribute('data-theme', name);
    localStorage.setItem('scs_theme', name);
  }
  function switchTab(tab) {
    for (const t of ['chat', 'crypto', 'sec', 'pipe', 'sniff', 'remote']) {
      document.getElementById(`tab-${t}`).style.display = tab === t ? '' : 'none';
      document.getElementById(`tab-btn-${t}`).className = 'tab-btn' + (tab === t ? ' active' : '');
    }
  }

  let currentCryptoMod = 'aes';
  const CRYPTO_META = {
    aes: { pill: 'AES-256', desc: 'Pure-Python FIPS-197 AES-256 in Counter (CTR) mode + Encrypt-then-MAC (HMAC-SHA-256).' },
    rsa: { pill: 'RSA-2048', desc: 'Pure-Python 2048-bit RSA with Miller-Rabin primes, RFC 8017 OAEP key wrapping, and PSS signatures.' },
    hashing: { pill: 'SHA-256', desc: 'Pure-Python SHA-256 with Avalanche Effect demo, HMAC-SHA-256, and PBKDF2 key derivation.' },
    auth: { pill: 'AUTH', desc: 'Salted PBKDF2 password hashing (stops rainbow tables), 5-attempt lockout, and self-signed RSA-PSS certs.' },
    key_mgmt: { pill: 'KEY STORE', desc: 'CSPRNG session secrets, domain-separated KDF, AES-256 private-key vault, and 0x00 memory wiping.' },
  };
  function renderCryptoDiagram(mod) {
    const host = document.getElementById('cw-diagram');
    if (mod === 'aes') {
      host.innerHTML = `
      <svg viewBox="0 0 920 205">
        <rect class="zone-plain" x="8" y="8" width="904" height="190" rx="10"/>
        <text x="20" y="26" class="svg-sub" font-weight="700">AES-256-CTR + ENCRYPT-THEN-MAC ARCHITECTURE (FIPS 197 + SP 800-38A)</text>

        <line id="cd-e0" class="edge-line" x1="176" y1="74" x2="225" y2="74"/>
        <line id="cd-e1" class="edge-line" x1="395" y1="74" x2="445" y2="74"/>
        <line id="cd-e2" class="edge-line" x1="485" y1="74" x2="530" y2="74"/>
        <line id="cd-e3" class="edge-line" x1="675" y1="74" x2="725" y2="74"/>
        <line id="cd-e4" class="edge-line" x1="310" y1="102" x2="310" y2="148"/>
        <line id="cd-e5" class="edge-line" x1="310" y1="148" x2="530" y2="148"/>
        <line id="cd-e6" class="edge-line" x1="675" y1="148" x2="725" y2="148"/>

        <g><rect id="cd-n0" class="node-box" x="22" y="46" width="154" height="56" rx="8"/>
           <text x="99" y="70" text-anchor="middle" class="svg-title">MASTER KEY (32B)</text>
           <text x="99" y="88" text-anchor="middle" class="svg-sub">Splits → K_enc, K_mac</text></g>

        <g><rect id="cd-n1" class="node-box" x="225" y="46" width="170" height="56" rx="8"/>
           <text x="310" y="70" text-anchor="middle" class="svg-title">AES-256-CTR (14 Rds)</text>
           <text x="310" y="88" text-anchor="middle" class="svg-sub">Fresh 16B Nonce + Ctr</text></g>

        <g><circle id="cd-xor" cx="465" cy="74" r="20" class="node-box"/>
           <text x="465" y="79" text-anchor="middle" class="svg-title" style="font-size:16px">⊕</text>
           <text x="465" y="110" text-anchor="middle" class="svg-sub">XOR Plaintext</text></g>

        <g><rect id="cd-n2" class="node-box" x="530" y="46" width="145" height="56" rx="8"/>
           <text x="602" y="70" text-anchor="middle" class="svg-title">CIPHERTEXT</text>
           <text x="602" y="88" text-anchor="middle" class="svg-sub">Unreadable Bytes</text></g>

        <g><rect id="cd-n2b" class="node-box" x="530" y="122" width="145" height="54" rx="8"/>
           <text x="602" y="145" text-anchor="middle" class="svg-title">HMAC-SHA-256</text>
           <text x="602" y="163" text-anchor="middle" class="svg-sub">AAD || Nonce || CT</text></g>

        <g><rect id="cd-n3" class="node-box" x="725" y="46" width="172" height="130" rx="8"/>
           <text x="811" y="86" text-anchor="middle" class="svg-title" style="fill:var(--ok)">AUTH WIRE BLOB</text>
           <text x="811" y="108" text-anchor="middle" class="svg-sub">[16B Nonce]</text>
           <text x="811" y="126" text-anchor="middle" class="svg-sub">[Ciphertext]</text>
           <text x="811" y="144" text-anchor="middle" class="svg-sub">[32B MAC Tag ✓]</text></g>
      </svg>`;
    } else if (mod === 'rsa') {
      host.innerHTML = `
      <svg viewBox="0 0 920 215">
        <rect class="zone-plain" x="8" y="8" width="904" height="94" rx="10"/>
        <text x="20" y="25" class="svg-sub" font-weight="700">TRACK A // RSAES-OAEP SESSION KEY WRAPPING (CONFIDENTIALITY)</text>
        <rect class="zone-enc" x="8" y="112" width="904" height="94" rx="10"/>
        <text x="20" y="129" class="svg-sub" font-weight="700" style="fill:var(--ok)">TRACK B // RSASSA-PSS DIGITAL SIGNATURE (AUTHENTICITY &amp; INTEGRITY)</text>

        <line id="cd-e0" class="edge-line" x1="175" y1="64" x2="230" y2="64"/>
        <line id="cd-e1" class="edge-line" x1="420" y1="64" x2="475" y2="64"/>
        <line id="cd-e2" class="edge-line" x1="655" y1="64" x2="710" y2="64"/>
        <line id="cd-e3" class="edge-line" x1="175" y1="168" x2="230" y2="168"/>
        <line id="cd-e4" class="edge-line" x1="420" y1="168" x2="475" y2="168"/>
        <line id="cd-e5" class="edge-line" x1="655" y1="168" x2="710" y2="168"/>

        <g><rect id="cd-n0" class="node-box" x="22" y="38" width="153" height="52" rx="8"/>
           <text x="98" y="61" text-anchor="middle" class="svg-title">32B SECRET KEY</text>
           <text x="98" y="78" text-anchor="middle" class="svg-sub">Random Session Key</text></g>
        <g><rect id="cd-n1" class="node-box" x="230" y="38" width="190" height="52" rx="8"/>
           <text x="325" y="61" text-anchor="middle" class="svg-title">OAEP WRAP (PubKey)</text>
           <text x="325" y="78" text-anchor="middle" class="svg-sub">MGF1-SHA256 + m^e mod n</text></g>
        <g><rect id="cd-n2" class="node-box" x="475" y="38" width="180" height="52" rx="8"/>
           <text x="565" y="61" text-anchor="middle" class="svg-title">OAEP UNWRAP (PrivKey)</text>
           <text x="565" y="78" text-anchor="middle" class="svg-sub">Garner CRT c^d mod n</text></g>
        <g><rect id="cd-n2b" class="node-box" x="710" y="38" width="185" height="52" rx="8"/>
           <text x="802" y="61" text-anchor="middle" class="svg-title" style="fill:var(--ok)">SECRET RECOVERED ✓</text>
           <text x="802" y="78" text-anchor="middle" class="svg-sub">Exact 32B Match</text></g>

        <g><rect id="cd-s0" class="node-box" x="22" y="142" width="153" height="52" rx="8"/>
           <text x="98" y="165" text-anchor="middle" class="svg-title">MESSAGE / NONCES</text>
           <text x="98" y="182" text-anchor="middle" class="svg-sub">SHA-256 + 32B Salt</text></g>
        <g><rect id="cd-s1" class="node-box" x="230" y="142" width="190" height="52" rx="8"/>
           <text x="325" y="165" text-anchor="middle" class="svg-title">PSS SIGN (PrivKey)</text>
           <text x="325" y="182" text-anchor="middle" class="svg-sub">256-Byte Signature</text></g>
        <g><rect id="cd-n3" class="node-box" x="475" y="142" width="180" height="52" rx="8"/>
           <text x="565" y="165" text-anchor="middle" class="svg-title">PSS VERIFY (PubKey)</text>
           <text x="565" y="182" text-anchor="middle" class="svg-sub">Constant-Time Check</text></g>
        <g><rect id="cd-n3b" class="node-box" x="710" y="142" width="185" height="52" rx="8"/>
           <text x="802" y="165" text-anchor="middle" class="svg-title" style="fill:var(--ok)">VALID ✓ / TAMPER ✕</text>
           <text x="802" y="182" text-anchor="middle" class="svg-sub">Never Raises on Forgery</text></g>
      </svg>`;
    } else if (mod === 'hashing') {
      host.innerHTML = `
      <svg viewBox="0 0 920 132">
        <rect class="zone-plain" x="8" y="8" width="904" height="116" rx="10"/>
        <text x="20" y="25" class="svg-sub" font-weight="700">SHA-256 COMPRESSION, AVALANCHE EFFECT &amp; PBKDF2 PIPELINE</text>
        <line id="cd-e0" class="edge-line" x1="185" y1="74" x2="235" y2="74"/>
        <line id="cd-e1" class="edge-line" x1="425" y1="74" x2="475" y2="74"/>
        <line id="cd-e2" class="edge-line" x1="665" y1="74" x2="715" y2="74"/>
        <g><rect id="cd-n0" class="node-box" x="22" y="46" width="163" height="56" rx="8"/>
           <text x="103" y="70" text-anchor="middle" class="svg-title">512-BIT BLOCKS</text>
           <text x="103" y="88" text-anchor="middle" class="svg-sub">Pad + 64-Bit Length</text></g>
        <g><rect id="cd-n1" class="node-box" x="235" y="46" width="190" height="56" rx="8"/>
           <text x="330" y="70" text-anchor="middle" class="svg-title">64 SHA-256 ROUNDS</text>
           <text x="330" y="88" text-anchor="middle" class="svg-sub">Ch, Maj, Σ0, Σ1 Mix</text></g>
        <g><rect id="cd-n2" class="node-box" x="475" y="46" width="190" height="56" rx="8"/>
           <text x="570" y="70" text-anchor="middle" class="svg-title">HMAC-SHA-256</text>
           <text x="570" y="88" text-anchor="middle" class="svg-sub">H((K⊕opad)||H((K⊕ipad)||m))</text></g>
        <g><rect id="cd-n3" class="node-box" x="715" y="46" width="180" height="56" rx="8"/>
           <text x="805" y="70" text-anchor="middle" class="svg-title" style="fill:var(--ok)">PBKDF2 (1,000x)</text>
           <text x="805" y="88" text-anchor="middle" class="svg-sub">Slow Key Stretching</text></g>
      </svg>
      <div class="mono" style="margin-top:10px;font-size:11.5px;display:flex;justify-content:space-between">
        <b>LIVE 256-BIT AVALANCHE HEATMAP (Input vs. Input + "!")</b>
        <span id="avalanche-stat" style="color:var(--accent);font-weight:700">Run walkthrough to see flipped bits!</span>
      </div>
      <div id="avalanche-grid" class="bit-grid">${'<div class="bit-cell"></div>'.repeat(256)}</div>`;
    } else if (mod === 'auth') {
      host.innerHTML = `
      <svg viewBox="0 0 920 212">
        <rect class="zone-plain" x="8" y="8" width="904" height="94" rx="10"/>
        <text x="20" y="25" class="svg-sub" font-weight="700">SALTED PASSWORD HASHING (WHY IDENTICAL PASSWORDS PRODUCE DIFFERENT HASHES)</text>
        <rect class="zone-enc" x="8" y="110" width="904" height="94" rx="10"/>
        <text x="20" y="127" class="svg-sub" font-weight="700" style="fill:var(--ok)">SELF-SIGNED CERTIFICATE CHALLENGE + 5-ATTEMPT BRUTE-FORCE LOCKOUT</text>

        <line id="cd-e0" class="edge-line" x1="168" y1="62" x2="225" y2="50"/>
        <line id="cd-e1" class="edge-line" x1="168" y1="62" x2="225" y2="80"/>
        <line id="cd-e2" class="edge-line" x1="455" y1="64" x2="535" y2="64"/>
        <line id="cd-e3" class="edge-line" x1="205" y1="166" x2="265" y2="166"/>
        <line id="cd-e4" class="edge-line" x1="475" y1="166" x2="535" y2="166"/>

        <g><rect id="cd-n0" class="node-box" x="22" y="38" width="146" height="50" rx="8"/>
           <text x="95" y="60" text-anchor="middle" class="svg-title">SAME PASSWORD</text>
           <text x="95" y="76" text-anchor="middle" class="svg-sub">Never Stored Plain</text></g>
        <g><rect id="cd-n1" class="node-box" x="225" y="36" width="230" height="54" rx="8"/>
           <text x="340" y="59" text-anchor="middle" class="svg-title">+ Random Salt #1 / Salt #2</text>
           <text x="340" y="77" text-anchor="middle" class="svg-sub">PBKDF2-HMAC-SHA256 (1,000 rds)</text></g>
        <g><rect id="cd-n1b" class="node-box" x="535" y="36" width="360" height="54" rx="8"/>
           <text x="715" y="59" text-anchor="middle" class="svg-title" style="fill:var(--ok)">HASH #1 ≠ HASH #2 ✓</text>
           <text x="715" y="77" text-anchor="middle" class="svg-sub">Rainbow Tables Defeated + Constant-Time Compare</text></g>

        <g><rect id="cd-n2" class="node-box" x="22" y="140" width="183" height="52" rx="8"/>
           <text x="113" y="163" text-anchor="middle" class="svg-title">SELF-SIGNED CERT</text>
           <text x="113" y="180" text-anchor="middle" class="svg-sub">Name + PubKey + Expiry</text></g>
        <g><rect id="cd-n3" class="node-box" x="265" y="140" width="210" height="52" rx="8"/>
           <text x="370" y="163" text-anchor="middle" class="svg-title">SIGNED CHALLENGE</text>
           <text x="370" y="180" text-anchor="middle" class="svg-sub">Proves Private Key Owner</text></g>
        <g><rect id="cd-n3b" class="node-box" x="535" y="140" width="360" height="52" rx="8"/>
           <text x="715" y="163" text-anchor="middle" class="svg-title" style="fill:var(--err)">LOCKOUT GUARD (MAX 5 FAILS)</text>
           <text x="715" y="180" text-anchor="middle" class="svg-sub">Dummy PBKDF2 on Unknown Users (No Timing Leak)</text></g>
      </svg>`;
    } else if (mod === 'key_mgmt') {
      host.innerHTML = `
      <svg viewBox="0 0 920 132">
        <rect class="zone-plain" x="8" y="8" width="904" height="116" rx="10"/>
        <text x="20" y="25" class="svg-sub" font-weight="700">KEY LIFECYCLE: GENERATION → DERIVATION → ENCRYPTED VAULT → RAM ZEROING</text>
        <line id="cd-e0" class="edge-line" x1="185" y1="74" x2="235" y2="74"/>
        <line id="cd-e1" class="edge-line" x1="425" y1="74" x2="475" y2="74"/>
        <line id="cd-e2" class="edge-line" x1="665" y1="74" x2="715" y2="74"/>
        <g><rect id="cd-n0" class="node-box" x="22" y="46" width="163" height="56" rx="8"/>
           <text x="103" y="70" text-anchor="middle" class="svg-title">OS CSPRNG (32B)</text>
           <text x="103" y="88" text-anchor="middle" class="svg-sub">new_session_key()</text></g>
        <g><rect id="cd-n1" class="node-box" x="235" y="46" width="190" height="56" rx="8"/>
           <text x="330" y="70" text-anchor="middle" class="svg-title">KDF + BOTH NONCES</text>
           <text x="330" y="88" text-anchor="middle" class="svg-sub">enc_key ≠ mac_key</text></g>
        <g><rect id="cd-n2" class="node-box" x="475" y="46" width="190" height="56" rx="8"/>
           <text x="570" y="70" text-anchor="middle" class="svg-title">ENCRYPTED VAULT</text>
           <text x="570" y="88" text-anchor="middle" class="svg-sub">PBKDF2 + AES-256 Disk</text></g>
        <g><rect id="cd-n3" class="node-box" x="715" y="46" width="180" height="56" rx="8"/>
           <text x="805" y="70" text-anchor="middle" class="svg-title" style="fill:var(--err)">end_session() WIPE</text>
           <text x="805" y="88" text-anchor="middle" class="svg-sub">Zero RAM + Cancel TTL</text></g>
      </svg>
      <div class="mono" style="margin-top:10px;font-size:11.5px;display:flex;justify-content:space-between">
        <b>LIVE RAM SESSION KEY BUFFER (16-BYTE PREVIEW)</b>
        <span id="ram-stat" style="color:var(--ok);font-weight:700">Run walkthrough to watch RAM zeroing!</span>
      </div>
      <div id="ram-grid" class="ram-grid mono">${'<div class="ram-cell">--</div>'.repeat(16)}</div>`;
    }
  }

  let cwDemoData = null;
  let cwStepIdx = 0;

  const STAGE_NODES = [
    ['cd-n0', 'cd-s0'],
    ['cd-n1', 'cd-s1', 'cd-xor', 'cd-n1b'],
    ['cd-n2', 'cd-n2b'],
    ['cd-n3', 'cd-n3b'],
  ];

  async function applyCryptoStep(i, r) {
    // Turn previous 'current' card to 'lit'
    if (i > 0) {
      const prev = document.getElementById(`cw-s-${i - 1}`);
      if (prev) { prev.classList.remove('current'); prev.classList.add('lit'); }
    }
    const card = document.getElementById(`cw-s-${i}`);
    if (card) card.classList.add(i === r.steps.length - 1 ? 'lit' : 'current');

    for (const nid of (STAGE_NODES[i] || [])) {
      const node = document.getElementById(nid);
      if (node) node.classList.add(i === r.steps.length - 1 ? 'authed' : 'active');
    }
    // Light up connecting edges smoothly
    const edgeMap = [[0], [1, 4], [2, 5], [3, 6]];
    for (const ei of (edgeMap[i] || [])) {
      const edge = document.getElementById(`cd-e${ei}`);
      if (edge) edge.classList.add('lit');
    }

    // Animated 256-bit Avalanche Heatmap wave (SHA-256)
    if (currentCryptoMod === 'hashing' && i === 1 && r.h1_hex && r.h2_hex) {
      const g = document.getElementById('avalanche-grid');
      const st = document.getElementById('avalanche-stat');
      if (g) {
        const cells = g.querySelectorAll('.bit-cell');
        let idx = 0;
        for (let bi = 0; bi < 32; bi++) {
          const b1 = parseInt(r.h1_hex.slice(bi * 2, bi * 2 + 2), 16);
          const b2 = parseInt(r.h2_hex.slice(bi * 2, bi * 2 + 2), 16);
          const x = b1 ^ b2;
          for (let bit = 7; bit >= 0; bit--) {
            const cell = cells[idx++];
            if (cell) cell.className = 'bit-cell' + (((x >> bit) & 1) ? ' flipped' : '');
          }
          await new Promise(res => setTimeout(res, 14));
        }
      }
      if (st) st.textContent = `${r.diff_bits} / 256 bits flipped (${r.diff_pct}%) from 1 character!`;
    }

    // Active RAM bytes appear (Key Mgmt step 0)
    if (currentCryptoMod === 'key_mgmt' && i === 0 && r.key_bytes_hex) {
      const rg = document.getElementById('ram-grid');
      const rs = document.getElementById('ram-stat');
      if (rg) rg.innerHTML = r.key_bytes_hex.map(b => `<div class="ram-cell">${b}</div>`).join('');
      if (rs) { rs.textContent = 'KEY ACTIVE IN RAM (bytearray)'; rs.style.color = 'var(--ok)'; }
    }

    // Byte-by-byte animated RAM zeroing sweep (Key Mgmt step 3)
    if (currentCryptoMod === 'key_mgmt' && i === 3) {
      const rg = document.getElementById('ram-grid');
      const rs = document.getElementById('ram-stat');
      if (rs) { rs.textContent = 'WIPING RAM BYTE BY BYTE...'; rs.style.color = 'var(--err)'; }
      if (rg) {
        const cells = rg.querySelectorAll('.ram-cell');
        for (let ci = 0; ci < cells.length; ci++) {
          cells[ci].textContent = '00';
          cells[ci].classList.add('wiped');
          await new Promise(res => setTimeout(res, 45));
        }
      }
      if (rs) rs.textContent = 'WIPED BY end_session() -> ALL BYTES ZEROED (0x00)';
    }
  }

  async function advanceCryptoStep() {
    if (!cwDemoData || cwStepIdx >= cwDemoData.steps.length) return;
    await applyCryptoStep(cwStepIdx, cwDemoData);
    cwStepIdx++;
    const nextBtn = document.getElementById('cw-next-btn');
    if (cwStepIdx >= cwDemoData.steps.length) {
      nextBtn.style.display = 'none';
    } else {
      nextBtn.textContent = `Next Step (${cwStepIdx + 1}/${cwDemoData.steps.length}) →`;
    }
  }

  function selectCryptoMod(mod) {
    currentCryptoMod = mod;
    cwDemoData = null;
    cwStepIdx = 0;
    document.getElementById('cw-next-btn').style.display = 'none';
    for (const k of Object.keys(CRYPTO_META)) {
      document.getElementById(`cw-btn-${k}`).className = 'crypto-pill' + (k === mod ? ' active' : '');
    }
    document.getElementById('cw-pill').textContent = CRYPTO_META[mod].pill;
    document.getElementById('cw-summary').textContent = CRYPTO_META[mod].desc;
    document.getElementById('cw-fresh-rsa').style.display = mod === 'rsa' ? '' : 'none';
    document.getElementById('cw-steps').innerHTML = '';
    renderCryptoDiagram(mod);
  }

  async function runCryptoDemo(freshRsa, manualStep = false) {
    const text = document.getElementById('cw-input').value;
    document.getElementById('cw-title').textContent = 'Running...';
    document.getElementById('cw-next-btn').style.display = 'none';
    renderCryptoDiagram(currentCryptoMod);
    const box = document.getElementById('cw-steps');
    box.innerHTML = '<div class="mono" style="color:var(--muted);font-size:12px;padding:12px">Computing...</div>';
    const r = await api('/api/crypto_demo', { module: currentCryptoMod, text, fresh_rsa: !!freshRsa });
    if (!r.ok) {
      document.getElementById('cw-title').textContent = 'Error';
      box.innerHTML = `<div class="mono" style="color:var(--err)">${escapeHtml(r.error)}</div>`;
      return;
    }
    document.getElementById('cw-title').textContent = r.module;
    box.innerHTML = r.steps.map((s, i) => `
      <div id="cw-s-${i}" class="walk-step">
        <div class="row" style="justify-content:space-between">
          <b style="font-size:12.5px">${escapeHtml(s.title)}</b>
          <span class="badge mono">${escapeHtml(s.badge)}</span>
        </div>
        <pre>${escapeHtml(s.detail)}</pre>
      </div>`).join('');

    cwDemoData = r;
    cwStepIdx = 0;

    if (manualStep) {
      await advanceCryptoStep();
      if (cwStepIdx < r.steps.length) {
        const nextBtn = document.getElementById('cw-next-btn');
        nextBtn.style.display = '';
        nextBtn.textContent = `Next Step (${cwStepIdx + 1}/${r.steps.length}) →`;
      }
      return;
    }

    for (let i = 0; i < r.steps.length; i++) {
      await new Promise(res => setTimeout(res, 650));
      await applyCryptoStep(i, r);
    }
  }
  renderCryptoDiagram('aes');
  async function runPipelineLab() {
    const ids = ['p-hash','p-enc','p-sign','p-ver','p-dec','p-chk'];
    ids.forEach(id => {
      const box = document.getElementById(id);
      box.className = 'pipe-box';
      box.querySelector('.detail').textContent = 'Queued...';
    });
    const user = document.getElementById('pipe-user').value;
    const message = document.getElementById('pipe-msg').value;
    const tamper = document.getElementById('pipe-tamper').value;
    const cipher = document.getElementById('pipe-cipher').value;
    const hash_algo = document.getElementById('pipe-hash').value;
    const allow_weak = document.getElementById('pipe-weak').checked;
    const warnEl = document.getElementById('pipe-warn');
    warnEl.style.display = 'none';
    document.getElementById('pipe-vis-in').textContent = message;
    document.getElementById('pipe-vis-hash').textContent = 'digest: computing...';
    document.getElementById('pipe-vis-cipher').textContent = 'encrypting...';
    document.getElementById('pipe-vis-sig').textContent = 'sig: signing...';
    document.getElementById('pipe-vis-out').textContent = 'waiting for receive pipeline...';
    document.getElementById('pipe-vis-out-card').style.borderColor = 'var(--border)';

    document.getElementById('pipe-status').textContent = 'Running real SendPipeline & ReceivePipeline threads...';
    const r = await api('/api/pipeline/run', { user, message, tamper, cipher, hash_algo, allow_weak });
    if (r.warning) {
      warnEl.textContent = r.warning;
      warnEl.style.display = 'block';
    }
    for (const s of (r.steps || [])) {
      const box = document.getElementById(s.stage);
      if (box) {
        box.className = 'pipe-box ' + s.status;
        box.querySelector('.detail').textContent = s.detail;
      }
      if (s.stage === 'p-hash' && r.digest_hex) document.getElementById('pipe-vis-hash').textContent = `digest: ${r.digest_hex}`;
      if (s.stage === 'p-enc' && r.cipher_hex) document.getElementById('pipe-vis-cipher').textContent = r.cipher_hex;
      if (s.stage === 'p-sign' && r.sig_hex) document.getElementById('pipe-vis-sig').textContent = `sig: ${r.sig_hex}`;
      document.getElementById('pipe-status').textContent = `${s.title}: ${s.detail}`;
      await new Promise(res => setTimeout(res, 700));
    }
    const outEl = document.getElementById('pipe-vis-out');
    const outCard = document.getElementById('pipe-vis-out-card');
    if (r.ok) {
      outEl.textContent = `"${r.plaintext_out}"`;
      outEl.style.color = 'var(--ok)';
      outCard.style.borderColor = 'var(--ok)';
    } else {
      outEl.textContent = r.plaintext_out || r.error || 'BLOCKED';
      outEl.style.color = 'var(--err)';
      outCard.style.borderColor = 'var(--err)';
    }
  }
  const savedTheme = localStorage.getItem('scs_theme') || 'light';
  setTheme(savedTheme);
  document.getElementById('theme-sel').value = savedTheme;

  api('/api/state').then(render);
  connectSSE();
</script>
</body>
</html>
"""


REMOTE_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Secure Chat — Remote Device</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #f3f4f6; color: #111827; min-height: 100vh; padding: 14px; display: flex; justify-content: center; }
  .wrap { width: 100%; max-width: 560px; display: flex; flex-direction: column; gap: 12px; }
  .mono { font-family: 'Cascadia Code', Consolas, monospace; }
  .card { background: #fff; border: 1px solid #d1d5db; border-radius: 10px; padding: 15px; box-shadow: 0 1px 3px rgba(0,0,0,0.06); }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  h1 { font-size: 16px; font-weight: 700; }
  .sub { font-size: 11.5px; color: #4b5563; margin-top: 2px; }
  .badge { font-size: 11px; font-weight: 700; padding: 4px 10px; border-radius: 999px; background: #f3f4f6; color: #4b5563; border: 1px solid #d1d5db; }
  .badge.on { background: #f0fdf4; color: #16a34a; border-color: #86efac; }
  label { display: block; font-size: 11.5px; font-weight: 600; color: #374151; margin-bottom: 4px; }
  input[type="text"], input[type="password"] { width: 100%; padding: 9px 10px; border: 1px solid #d1d5db; border-radius: 7px; font-size: 13px; font-family: 'Cascadia Code', Consolas, monospace; }
  .btn { border: 1px solid #d1d5db; background: #fff; color: #111827; padding: 9px 14px; border-radius: 7px; font-size: 13px; font-weight: 600; cursor: pointer; }
  .btn-primary { background: #2563eb; border-color: #2563eb; color: #fff; }
  .btn-danger { background: #fef2f2; border-color: #fca5a5; color: #dc2626; }
  .chat-box { height: 340px; overflow-y: auto; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 11px; display: flex; flex-direction: column; gap: 7px; margin: 10px 0; }
  .msg { max-width: 85%; padding: 8px 11px; border-radius: 8px; font-size: 13px; font-family: 'Cascadia Code', Consolas, monospace; word-break: break-word; }
  .msg.in { align-self: flex-start; background: #fff; border: 1px solid #d1d5db; }
  .msg.out { align-self: flex-end; background: #eff6ff; border: 1px solid #93c5fd; color: #1e3a8a; }
  .ts { font-size: 10px; opacity: 0.6; margin-right: 5px; }
  .dl { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .dl a { font-size: 11.5px; font-weight: 600; color: #16a34a; background: #f0fdf4; border: 1px solid #86efac; padding: 4px 10px; border-radius: 6px; text-decoration: none; }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <div class="row" style="justify-content:space-between">
      <div><h1>Secure Chat — Remote Client</h1><div class="sub mono" id="srv-sub">Connecting to server...</div></div>
      <span id="rem-badge" class="badge mono">Offline</span>
    </div>
  </div>
  <div id="rem-login" class="card">
    <div style="margin-bottom:8px"><label>Username</label><input id="ru" type="text" value="youssef" placeholder="youssef or zeyad"/></div>
    <div style="margin-bottom:10px"><label>Password</label><input id="rp" type="password" value="youssef_pass" onkeydown="if(event.key==='Enter')remConnect()"/></div>
    <button class="btn btn-primary" style="width:100%" onclick="remConnect()">Login &amp; Handshake</button>
    <div id="rem-err" class="mono" style="color:#dc2626;font-size:12px;margin-top:8px"></div>
  </div>
  <div id="rem-chat" class="card" style="display:none">
    <div class="row" style="justify-content:space-between">
      <span id="rem-me" class="mono" style="font-size:12px;font-weight:700"></span>
      <button class="btn btn-danger" style="padding:5px 10px;font-size:11.5px" onclick="remDisconnect()">Disconnect</button>
    </div>
    <div id="rem-box" class="chat-box"></div>
    <div class="row" style="margin-bottom:8px">
      <input id="rem-to" type="text" value="*" style="max-width:110px" placeholder="to (*)"/>
      <input id="rem-msg" type="text" style="flex:1" placeholder="Type encrypted message..." onkeydown="if(event.key==='Enter')remSend()"/>
      <button class="btn btn-primary" onclick="remSend()">Send</button>
    </div>
    <div class="row" style="justify-content:space-between">
      <label class="btn" style="margin:0;cursor:pointer;font-size:12px">Send File<input type="file" style="display:none" onchange="remFile(this)"/></label>
      <span class="sub mono">Set recipient (not *) to send file</span>
    </div>
    <div id="rem-dl" class="dl mono"></div>
  </div>
</div>
<script>
  let myUser = localStorage.getItem('rem_user') || '';
  async function api(p, b) {
    const r = await fetch(p, b !== undefined ? {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(b)} : {});
    return await r.json();
  }
  function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function render(d) {
    document.getElementById('srv-sub').textContent = d.server.running ? `Server ${d.server.host}:${d.server.port}` : 'Server stopped — start it on laptop first';
    const info = myUser && d.clients ? d.clients[myUser] : null;
    const online = !!(info && info.connected);
    const badge = document.getElementById('rem-badge');
    badge.textContent = online ? `Online (${myUser})` : 'Offline';
    badge.className = 'badge mono' + (online ? ' on' : '');
    document.getElementById('rem-login').style.display = online ? 'none' : '';
    document.getElementById('rem-chat').style.display = online ? '' : 'none';
    if (online) {
      document.getElementById('rem-me').textContent = `${myUser} • ${info.key_status}`;
      const msgs = (d.inboxes && d.inboxes[myUser]) || [];
      const box = document.getElementById('rem-box');
      box.innerHTML = msgs.map(m => `<div class="msg ${m.direction}"><span class="ts">${m.time}</span>${esc(m.text)}</div>`).join('');
      box.scrollTop = box.scrollHeight;
      const files = (d.received_files && d.received_files[myUser]) || [];
      document.getElementById('rem-dl').innerHTML = files.map(f => `<a href="/api/download?user=${encodeURIComponent(myUser)}&file=${encodeURIComponent(f.name)}" download>Download ${esc(f.name)} (${f.size}B)</a>`).join('');
    }
  }
  async function remConnect() {
    const u = document.getElementById('ru').value.trim();
    const p = document.getElementById('rp').value;
    document.getElementById('rem-err').textContent = 'Running handshake...';
    const r = await api('/api/connect', { user: u, password: p });
    if (r.ok) { myUser = u; localStorage.setItem('rem_user', u); document.getElementById('rem-err').textContent = ''; }
    else document.getElementById('rem-err').textContent = r.error || 'Login failed (make sure user is registered on laptop!)';
    if (r.state) render(r.state);
  }
  async function remDisconnect() { if (myUser) await api('/api/disconnect', { user: myUser }); }
  async function remSend() {
    const inp = document.getElementById('rem-msg');
    const text = inp.value.trim();
    if (!text || !myUser) return;
    inp.value = '';
    await api('/api/send', { from: myUser, to: document.getElementById('rem-to').value.trim() || '*', text });
  }
  async function remFile(el) {
    const f = el.files[0]; el.value = '';
    if (!f || !myUser) return;
    const to = document.getElementById('rem-to').value.trim();
    if (!to || to === '*') { alert('Enter a specific recipient username (not *).'); return; }
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin = ''; for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
    await api('/api/send_file', { from: myUser, to, filename: f.name, data_b64: btoa(bin) });
  }
  function connectSSE() {
    const es = new EventSource('/api/stream');
    es.onmessage = (e) => render(JSON.parse(e.data));
    es.onerror = () => { es.close(); setTimeout(connectSSE, 1200); };
  }
  api('/api/state').then(render);
  connectSSE();
</script>
</body>
</html>
"""


def run_web_ui(host: str = "0.0.0.0", port: int = 8080) -> None:
    controller = SimulationController()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send_json(self, obj: dict, code: int = 200) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path == "/":
                raw = HTML_PAGE.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif parsed.path == "/remote":
                raw = REMOTE_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif parsed.path == "/api/state":
                self._send_json(controller.get_state())
            elif parsed.path == "/api/stream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = controller.subscribe()
                try:
                    self.wfile.write(f"data: {json.dumps(controller.get_state())}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            payload = q.get(timeout=15.0)
                            self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    controller.unsubscribe(q)
            elif parsed.path == "/api/export_log":
                raw = json.dumps(controller.get_state()["events"], indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Disposition", 'attachment; filename="security_audit_log.json"')
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            elif parsed.path == "/api/download":
                qs = urllib.parse.parse_qs(parsed.query)
                user = qs.get("user", [""])[0]
                fname = qs.get("file", [""])[0]
                fpath = controller.get_download_path(user, fname)
                if fpath is None:
                    self.send_error(404)
                    return
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{os.path.basename(fpath)}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if self.path == "/api/reset":
                self._send_json(controller.reset())
            elif self.path == "/api/server/start":
                self._send_json(controller.start_server())
            elif self.path == "/api/server/stop":
                self._send_json(controller.stop_server())
            elif self.path == "/api/register":
                self._send_json(controller.register_user(body.get("username", ""), body.get("password", "")))
            elif self.path == "/api/connect":
                self._send_json(
                    controller.connect_user(
                        body.get("user", ""),
                        body.get("password", ""),
                        bool(body.get("bad_fingerprint", False)),
                    )
                )
            elif self.path == "/api/disconnect":
                self._send_json(controller.disconnect_user(body.get("user", "")))
            elif self.path == "/api/send":
                self._send_json(controller.send_chat(body.get("from", ""), body.get("to", "*"), body.get("text", "")))
            elif self.path == "/api/send_file":
                self._send_json(
                    controller.send_file(
                        body.get("from", ""),
                        body.get("to", ""),
                        body.get("filename", "file.bin"),
                        body.get("data_b64", ""),
                    )
                )
            elif self.path == "/api/attack":
                self._send_json(controller.simulate_attack(body.get("type", "")))
            elif self.path == "/api/pipeline/run":
                self._send_json(
                    controller.run_pipeline_lab(
                        body.get("user", "zeyad"),
                        body.get("message", ""),
                        body.get("tamper", "none"),
                        body.get("cipher", "AES-EAX"),
                        body.get("hash_algo", "SHA-256"),
                        bool(body.get("allow_weak", False)),
                    )
                )
            elif self.path == "/api/crypto_demo":
                self._send_json(
                    controller.run_crypto_walkthrough(
                        body.get("module", "aes"),
                        body.get("text", "Hello CSE461!"),
                        bool(body.get("fresh_rsa", False)),
                    )
                )
            else:
                self.send_error(404)

    class ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def handle_error(self, request, client_address) -> None:
            import sys
            exc_type = sys.exc_info()[0]
            if exc_type in (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                return  # Normal when browser refreshes or closes a tab
            super().handle_error(request, client_address)

    lan_ip = _get_lan_ip()
    local_url = f"http://127.0.0.1:{port}"
    print(f"Secure Communication Suite UI running at {local_url}")
    print(f"Phone / Remote Device Chat URL        : http://{lan_ip}:{port}/remote")
    print("Press Ctrl+C to stop.")
    webbrowser.open(local_url)

    with ReusableTCPServer((host, port), Handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            controller.stop_server(quiet=True)


if __name__ == "__main__":
    run_web_ui()

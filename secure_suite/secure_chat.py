from __future__ import annotations

from dataclasses import dataclass, field
import json, queue, socket, os, struct, threading, time, uuid 
from . import crypto_provider
from .block_cipher import EncryptionWorker
from .framing import MessageType, send_frame, receive_frame
from .fsm import ConnectionFSM, ProtocolError, HelloState, AwaitAuthState, AuthenticatedState, AuthenticatingState   


def pack_header_metadata(msg_type: MessageType, seq: int) -> bytes:
    return struct.pack("!BI", msg_type.value, seq)

def _stop_enc_worker(worker: EncryptionWorker | None) -> None:
    if worker is not None and worker.is_alive():
        worker.plaintext_queue.put(None)
        worker.join(timeout=2.0)


def send_packet(
    sock: socket.socket,
    fsm: ConnectionFSM,
    crypto,
    enc_key: bytes | None,
    msg_type: MessageType,
    payload: bytes,
    lock: threading.Lock | None = None,
    enc_worker: EncryptionWorker | None = None,
) -> None:
    def _do_send() -> None:
        nonlocal payload
        seq = fsm.next_tx_seq()
        if fsm.is_encrypted():
            if enc_key is None:
                raise ValueError("Encryption key is required in encrypted state.")
            aad = pack_header_metadata(msg_type, seq)
            if enc_worker is not None:
                if not enc_worker.is_alive():
                    raise ConnectionError("Encryption worker is stopped.")
                enc_worker.plaintext_queue.put((payload, aad))
                result = enc_worker.ciphertext_queue.get()
                if isinstance(result, Exception):
                    raise result
                payload = result
            else:
                # INTEGRATION: stubs.encrypt -> block_cipher.encrypt
                payload = crypto.encrypt(enc_key, payload, aad=aad)
        send_frame(sock, msg_type, seq, payload)

    if lock is not None:
        with lock:
            _do_send()
    else:
        _do_send()


def receive_packet(sock: socket.socket,fsm: ConnectionFSM,crypto,enc_key: bytes | None,) -> tuple[MessageType, bytes]:
    msg_type, seq, raw = receive_frame(sock)
    was_encrypted = fsm.is_encrypted()
    fsm.on_receive(msg_type, seq, raw)

    if was_encrypted and msg_type not in (MessageType.MSG_CLOSE, MessageType.MSG_ERROR):
        if enc_key is None:
            raise ValueError("Encryption key is required to decrypt packet.")
        # INTEGRATION: stubs.decrypt -> block_cipher.decrypt
        raw = crypto.decrypt(enc_key, raw, aad=pack_header_metadata(msg_type, seq))

    return msg_type, raw


@dataclass
class ClientSession:
    sock: socket.socket
    addr: tuple[str, int]
    fsm: ConnectionFSM = field(default_factory=lambda: ConnectionFSM("server"))
    session_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    username: str | None = None
    enc_key: bytes | None = None
    mac_key: bytes | None = None
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    enc_worker: EncryptionWorker | None = None

class ChatServer:
    def __init__(self, host: str = "127.0.0.1", port: int = 0, crypto=crypto_provider):
        self.host = host
        self.crypto = crypto
        self.port = port
        
        # Server Identity
        # INTEGRATION: stubs.KeyStore -> key_management.KeyStore
        self.keystore = crypto.KeyStore()
        # INTEGRATION: stubs.generate_keypair -> public_key.generate_keypair
        self.private_key, self.public_key = crypto.generate_keypair("RSA")
        # INTEGRATION: stubs.digest -> hashing.digest
        self.fingerprint = crypto.digest(self.public_key)
        
        self._clients: dict[str, ClientSession] = {}
        self._file_routes: dict[str, tuple[str, str]] = {}
        self._clients_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen()
        self.port = self._sock.getsockname()[1]
        self._sock.settimeout(0.5)

        while not self._stop_event.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn, addr), daemon=True)
            self._threads.append(t)
            t.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        with self._clients_lock:
            for session in self._clients.values():
                try:
                    session.sock.close()
                except OSError:
                    pass
        for t in self._threads:
            t.join(timeout=1.0)

    def _handle_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        session = ClientSession(sock=conn, addr=addr)
        try:
            # 1. Receive Client_Hello
            msg_type, payload = receive_packet(conn, session.fsm, self.crypto, None)
            if session.fsm.is_closed():
                return
            client_nonce = bytes.fromhex(json.loads(payload.decode("utf-8"))["client_nonce"])

            # 2. Send Server_Hello (server nonce + pubkey + signature)
            server_nonce = os.urandom(16)
            # INTEGRATION: stubs.sign -> public_key.sign
            signature = self.crypto.sign(self.private_key, client_nonce + server_nonce)
            hello_payload = json.dumps({
                "server_nonce": server_nonce.hex(),
                "server_pubkey": self.public_key.hex(),
                "signature": signature.hex(),
            }).encode("utf-8")
            send_packet(conn, session.fsm, self.crypto, None, MessageType.Server_Hello, hello_payload, lock=session.send_lock)

            # 3. Receive Key_Exchange & derive session keys
            msg_type, payload = receive_packet(conn, session.fsm, self.crypto, None)
            if session.fsm.is_closed():
                return
            # INTEGRATION: stubs.unwrap_key -> public_key.unwrap_key
            secret = self.crypto.unwrap_key(self.private_key, payload)
            # INTEGRATION: stubs.derive_keys -> key_management.derive_keys
            session.enc_key, session.mac_key = self.crypto.derive_keys(secret, client_nonce, server_nonce)
            session.enc_worker = EncryptionWorker(
                queue.Queue(),
                queue.Queue(),
                key=session.enc_key,
                encrypt_fn=self.crypto.encrypt,
            )
            session.enc_worker.start()
            # INTEGRATION: stubs.KeyStore.add_session_key -> key_management.KeyStore.add_session_key
            self.keystore.add_session_key(session.session_id, session.enc_key)

            # 4. Encrypted Auth Loop
            while not session.fsm.is_authenticated() and not session.fsm.is_closed():
                msg_type, payload = receive_packet(conn, session.fsm, self.crypto, session.enc_key)
                if session.fsm.is_closed():
                    return
                creds = json.loads(payload.decode("utf-8"))
                username = creds["username"]
                password = creds["password"]

                # INTEGRATION: stubs.login -> auth.login
                if self.crypto.login(username, password):
                    session.username = username
                    send_packet(conn, session.fsm, self.crypto, session.enc_key, MessageType.AUTH_OK, b"", lock=session.send_lock, enc_worker=session.enc_worker)
                    session.fsm.transition_to(AuthenticatedState())
                    with self._clients_lock:
                        self._clients[username] = session
                else:
                    session.fsm.failed_auth_attempts += 1
                    send_packet(conn, session.fsm, self.crypto, session.enc_key, MessageType.AUTH_DENIED, b"Invalid credentials", lock=session.send_lock, enc_worker=session.enc_worker)
                    if session.fsm.failed_auth_attempts >= self.crypto.MAX_FAILED_LOGINS:
                        session.fsm.close("Too many failed login attempts")
                        return
                    session.fsm.transition_to(AwaitAuthState())

            # 5. Authenticated Chat & File Routing Loop
            while not self._stop_event.is_set() and not session.fsm.is_closed():
                msg_type, payload = receive_packet(conn, session.fsm, self.crypto, session.enc_key)
                if session.fsm.is_closed():
                    break

                if msg_type == MessageType.MSG_CHAT:
                    data = json.loads(payload.decode("utf-8"))
                    data["from"] = session.username
                    target_name = data.get("to", "*")
                    out_bytes = json.dumps(data).encode("utf-8")
                    with self._clients_lock:
                        if target_name == "*":
                            targets = [s for u, s in self._clients.items() if u != session.username]
                        else:
                            t = self._clients.get(target_name)
                            targets = [t] if t is not None else []
                    for t in targets:
                        send_packet(t.sock, t.fsm, self.crypto, t.enc_key, MessageType.MSG_CHAT, out_bytes, lock=t.send_lock, enc_worker=t.enc_worker)

                elif msg_type == MessageType.MSG_METADATA:
                    meta = json.loads(payload.decode("utf-8"))
                    meta["from"] = session.username
                    file_id = meta["file_id"]
                    target_name = meta["to"]
                    out_bytes = json.dumps(meta).encode("utf-8")
                    with self._clients_lock:
                        self._file_routes[file_id] = (session.username, target_name)
                        target = self._clients.get(target_name)
                    if target is not None:
                        send_packet(target.sock, target.fsm, self.crypto, target.enc_key, MessageType.MSG_METADATA, out_bytes, lock=target.send_lock, enc_worker=target.enc_worker)

                elif msg_type == MessageType.MSG_CHUNK:
                    file_id = payload[:36].decode("ascii")
                    with self._clients_lock:
                        route = self._file_routes.get(file_id)
                        target = self._clients.get(route[1]) if route else None
                    if target is not None:
                        send_packet(target.sock, target.fsm, self.crypto, target.enc_key, MessageType.MSG_CHUNK, payload, lock=target.send_lock, enc_worker=target.enc_worker)

                elif msg_type == MessageType.MSG_END:
                    data = json.loads(payload.decode("utf-8"))
                    file_id = data["file_id"]
                    with self._clients_lock:
                        route = self._file_routes.get(file_id)
                        target = self._clients.get(route[1]) if route else None
                    if target is not None:
                        send_packet(target.sock, target.fsm, self.crypto, target.enc_key, MessageType.MSG_END, payload, lock=target.send_lock, enc_worker=target.enc_worker)

                elif msg_type == MessageType.MSG_ACK:
                    data = json.loads(payload.decode("utf-8"))
                    file_id = data["file_id"]
                    with self._clients_lock:
                        route = self._file_routes.pop(file_id, None)
                        sender = self._clients.get(route[0]) if route else None
                    if sender is not None:
                        send_packet(sender.sock, sender.fsm, self.crypto, sender.enc_key, MessageType.MSG_ACK, payload, lock=sender.send_lock, enc_worker=sender.enc_worker)

        except (ConnectionError, ProtocolError, ValueError, OSError, KeyError):
            pass
        finally:
            if session.username:
                with self._clients_lock:
                    if self._clients.get(session.username) is session:
                        self._clients.pop(session.username, None)
            with session.send_lock:
                _stop_enc_worker(session.enc_worker)
                session.enc_worker = None
            # INTEGRATION: stubs.KeyStore.end_session -> key_management.KeyStore.end_session
            self.keystore.end_session(session.session_id)
            session.enc_key = None
            session.mac_key = None
            try:
                conn.close()
            except OSError:
                pass


class ChatClient:
    def __init__(self, host: str, port: int, server_fingerprint: bytes, crypto=crypto_provider, download_dir: str = "."):
        self.host = host
        self.port = port
        self.server_fingerprint = server_fingerprint
        self.crypto = crypto
        self.download_dir = download_dir

        # INTEGRATION: stubs.KeyStore -> key_management.KeyStore
        self.keystore = crypto.KeyStore()
        self.fsm = ConnectionFSM("client")
        self.session_id = str(uuid.uuid4())
        self.username: str | None = None
        self.enc_key: bytes | None = None
        self.mac_key: bytes | None = None
        self._sock: socket.socket | None = None
        self._send_lock = threading.Lock()
        self._enc_worker: EncryptionWorker | None = None
        self._incoming_files: dict[str, dict] = {}

    def connect(self, username: str, password: str) -> bool:
        """Run the handshake and authenticate."""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.connect((self.host, self.port))

        try:
            # 1. Send Client_Hello
            client_nonce = os.urandom(16)
            hello_payload = json.dumps({"client_nonce": client_nonce.hex()}).encode("utf-8")
            send_packet(self._sock, self.fsm, self.crypto, None, MessageType.Client_Hello, hello_payload, lock=self._send_lock)
            self.fsm.transition_to(HelloState())

            # 2. Receive Server_Hello & verify pinned fingerprint + signature
            msg_type, payload = receive_packet(self._sock, self.fsm, self.crypto, None)
            if self.fsm.is_closed():
                return False
            server_hello = json.loads(payload.decode("utf-8"))
            server_nonce = bytes.fromhex(server_hello["server_nonce"])
            server_pubkey = bytes.fromhex(server_hello["server_pubkey"])
            signature = bytes.fromhex(server_hello["signature"])

            # INTEGRATION: stubs.verify_digest -> hashing.verify_digest
            if not self.crypto.verify_digest(server_pubkey, self.server_fingerprint):
                self.close()
                return False
            # INTEGRATION: stubs.verify -> public_key.verify
            if not self.crypto.verify(server_pubkey, client_nonce + server_nonce, signature):
                self.close()
                return False

            # 3. Generate session secret, wrap with server pubkey, derive keys
            # INTEGRATION: stubs.new_session_key -> key_management.new_session_key
            secret = self.crypto.new_session_key(32)
            # INTEGRATION: stubs.wrap_key -> public_key.wrap_key
            wrapped = self.crypto.wrap_key(server_pubkey, secret)
            send_packet(self._sock, self.fsm, self.crypto, None, MessageType.Key_Exchange, wrapped, lock=self._send_lock)

            # INTEGRATION: stubs.derive_keys -> key_management.derive_keys
            self.enc_key, self.mac_key = self.crypto.derive_keys(secret, client_nonce, server_nonce)
            self._enc_worker = EncryptionWorker(
                queue.Queue(),
                queue.Queue(),
                key=self.enc_key,
                encrypt_fn=self.crypto.encrypt,
            )
            self._enc_worker.start()
            # INTEGRATION: stubs.KeyStore.add_session_key -> key_management.KeyStore.add_session_key
            self.keystore.add_session_key(self.session_id, self.enc_key)
            self.fsm.transition_to(AwaitAuthState())

            # 4. Send encrypted credentials
            auth_payload = json.dumps({"username": username, "password": password}).encode("utf-8")
            send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.AUTH_REQUEST, auth_payload, lock=self._send_lock, enc_worker=self._enc_worker)
            self.fsm.transition_to(AuthenticatingState())

            # 5. Receive AUTH_OK or AUTH_DENIED
            msg_type, _ = receive_packet(self._sock, self.fsm, self.crypto, self.enc_key)
            if msg_type == MessageType.AUTH_OK:
                self.username = username
                return True
            return False

        except (ConnectionError, ProtocolError, ValueError, OSError, KeyError):
            self.close()
            return False

    def send(self, message: str, to: str = "*") -> None:
        if not self.fsm.is_authenticated() or self._sock is None:
            raise ProtocolError("Client is not authenticated.")
        payload = json.dumps({"to": to, "text": message}).encode("utf-8")
        send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_CHAT, payload, lock=self._send_lock, enc_worker=self._enc_worker)

    def send_file(self, filepath: str, to: str, chunk_size: int = 32768) -> str:
        if not self.fsm.is_authenticated() or self._sock is None:
            raise ProtocolError("Client is not authenticated.")
        with open(filepath, "rb") as f:
            data = f.read()

        file_id = str(uuid.uuid4())
        filename = os.path.basename(filepath)
        # INTEGRATION: stubs.digest -> hashing.digest
        sha256_hex = self.crypto.digest(data).hex()
        total_chunks = (len(data) + chunk_size - 1) // chunk_size

        meta = json.dumps({
            "file_id": file_id,
            "to": to,
            "filename": filename,
            "size": len(data),
            "total_chunks": total_chunks,
            "sha256": sha256_hex,
        }).encode("utf-8")
        send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_METADATA, meta, lock=self._send_lock, enc_worker=self._enc_worker)

        file_id_bytes = file_id.encode("ascii")
        for idx in range(total_chunks):
            chunk = data[idx * chunk_size : (idx + 1) * chunk_size]
            chunk_payload = file_id_bytes + struct.pack("!I", idx) + chunk
            send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_CHUNK, chunk_payload, lock=self._send_lock, enc_worker=self._enc_worker)

        end_payload = json.dumps({"file_id": file_id}).encode("utf-8")
        send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_END, end_payload, lock=self._send_lock, enc_worker=self._enc_worker)
        return file_id

    def receive(self) -> str:
        if self._sock is None:
            raise ConnectionError("Client socket is not connected.")

        msg_type, payload = receive_packet(self._sock, self.fsm, self.crypto, self.enc_key)
        if self.fsm.is_closed():
            raise ConnectionError("Connection closed by peer.")

        if msg_type == MessageType.MSG_CHAT:
            data = json.loads(payload.decode("utf-8"))
            sender = data.get("from", "server")
            return f"{sender}: {data['text']}"

        if msg_type == MessageType.MSG_METADATA:
            meta = json.loads(payload.decode("utf-8"))
            self._incoming_files[meta["file_id"]] = {
                "meta": meta,
                "chunks": {},
            }
            return f"[file incoming] {meta['filename']} ({meta['size']} bytes) from {meta.get('from', 'peer')}"

        if msg_type == MessageType.MSG_CHUNK:
            file_id = payload[:36].decode("ascii")
            chunk_idx = struct.unpack("!I", payload[36:40])[0]
            chunk_data = payload[40:]
            if file_id in self._incoming_files:
                self._incoming_files[file_id]["chunks"][chunk_idx] = chunk_data
            return f"[file chunk] {file_id} #{chunk_idx}"

        if msg_type == MessageType.MSG_END:
            file_id = json.loads(payload.decode("utf-8"))["file_id"]
            entry = self._incoming_files.pop(file_id, None)
            if entry is None:
                raise ProtocolError(f"Unknown file_id in MSG_END: {file_id}")
            meta = entry["meta"]
            assembled = b"".join(entry["chunks"][i] for i in range(meta["total_chunks"]))
            expected_hash = bytes.fromhex(meta["sha256"])

            # INTEGRATION: stubs.verify_digest -> hashing.verify_digest
            ok = self.crypto.verify_digest(assembled, expected_hash)
            ack_payload = json.dumps({"file_id": file_id, "ok": ok}).encode("utf-8")
            send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_ACK, ack_payload, lock=self._send_lock, enc_worker=self._enc_worker)

            if not ok:
                raise ValueError(f"File integrity check failed for {meta['filename']}")

            safe_name = os.path.basename(meta["filename"])
            out_path = os.path.join(self.download_dir, safe_name)
            with open(out_path, "wb") as f:
                f.write(assembled)
            return f"[file saved] {out_path} ({len(assembled)} bytes)"

        if msg_type == MessageType.MSG_ACK:
            data = json.loads(payload.decode("utf-8"))
            return f"[file ack] {data['file_id']} ok={data['ok']}"

        return ""

    def close(self) -> None:
        if self._sock is not None and not self.fsm.is_closed():
            try:
                send_packet(self._sock, self.fsm, self.crypto, self.enc_key, MessageType.MSG_CLOSE, b"", lock=self._send_lock, enc_worker=self._enc_worker)
            except (OSError, ConnectionError):
                pass
        with self._send_lock:
            _stop_enc_worker(self._enc_worker)
            self._enc_worker = None
        self.fsm.close("Client closed")
        # INTEGRATION: stubs.KeyStore.end_session -> key_management.KeyStore.end_session
        self.keystore.end_session(self.session_id)
        self.enc_key = None
        self.mac_key = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

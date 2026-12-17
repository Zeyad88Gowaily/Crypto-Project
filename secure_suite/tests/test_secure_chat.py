"""Unit and integration tests for framing, FSM, and secure_chat (using real pure-Python crypto)."""

from __future__ import annotations

import os
import socket
import struct
import tempfile
import threading
import time
import unittest

from secure_suite import crypto_provider as crypto
from secure_suite.block_cipher import EncryptionWorker
from secure_suite.network.framing import (
    HEADER_FORMAT,
    MAX_FRAME_SIZE,
    MessageType,
    receive_frame,
    send_frame,
)
from secure_suite.network.fsm import ConnectionFSM, ProtocolError
from secure_suite.network.secure_chat import ChatClient, ChatServer


class TestFraming(unittest.TestCase):
    def test_back_to_back_frames(self):
        s1, s2 = socket.socketpair()
        try:
            send_frame(s1, MessageType.Client_Hello, 0, b"hello")
            send_frame(s1, MessageType.MSG_CHAT, 1, b"world")
            send_frame(s1, MessageType.MSG_CLOSE, 2, b"")

            self.assertEqual(receive_frame(s2), (MessageType.Client_Hello, 0, b"hello"))
            self.assertEqual(receive_frame(s2), (MessageType.MSG_CHAT, 1, b"world"))
            self.assertEqual(receive_frame(s2), (MessageType.MSG_CLOSE, 2, b""))
        finally:
            s1.close()
            s2.close()

    def test_oversized_frame_rejected(self):
        s1, s2 = socket.socketpair()
        try:
            bad_header = struct.pack(HEADER_FORMAT, MAX_FRAME_SIZE + 1, MessageType.MSG_CHAT.value, 0)
            s1.sendall(bad_header)
            with self.assertRaises(ValueError):
                receive_frame(s2)
        finally:
            s1.close()
            s2.close()

    def test_eof_mid_frame_raises_connection_error(self):
        s1, s2 = socket.socketpair()
        try:
            s1.sendall(b"\x00\x00\x00")
            s1.close()
            with self.assertRaises(ConnectionError):
                receive_frame(s2)
        finally:
            s2.close()


class TestFSM(unittest.TestCase):
    def test_rejects_chat_before_handshake(self):
        fsm = ConnectionFSM("server")
        with self.assertRaises(ProtocolError):
            fsm.on_receive(MessageType.MSG_CHAT, 0, b"sneaky")
        self.assertTrue(fsm.is_closed())

    def test_rejects_replayed_sequence_number(self):
        fsm = ConnectionFSM("server")
        fsm.on_receive(MessageType.Client_Hello, 0, b"")
        with self.assertRaises(ProtocolError):
            fsm.on_receive(MessageType.Key_Exchange, 0, b"")  # seq 0 replayed!
        self.assertTrue(fsm.is_closed())


class TestSecureChat(unittest.TestCase):
    def setUp(self):
        crypto.reset_auth_store()
        crypto.register("alice", "alice_pass")
        crypto.register("bob", "bob_pass")

        self.server = ChatServer(host="127.0.0.1", port=0, crypto=crypto)
        self.server_thread = threading.Thread(target=self.server.start, daemon=True)
        self.server_thread.start()

        # Wait briefly until the server binds and gets an OS port
        deadline = time.time() + 5.0
        while self.server.port == 0 and time.time() < deadline:
            time.sleep(0.02)
        self.assertNotEqual(self.server.port, 0, "Server failed to bind a port")

    def tearDown(self):
        self.server.stop()
        self.server_thread.join(timeout=2.0)

    def test_multi_client_encrypted_chat(self):
        alice = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        bob = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        try:
            self.assertTrue(alice.connect("alice", "alice_pass"))
            self.assertTrue(bob.connect("bob", "bob_pass"))

            # Direct message from Alice to Bob
            alice.send("Hey Bob!", to="bob")
            self.assertEqual(bob.receive(), "alice: Hey Bob!")

            # Broadcast from Bob to everyone else (Alice)
            bob.send("Hello everyone!", to="*")
            self.assertEqual(alice.receive(), "bob: Hello everyone!")
        finally:
            alice.close()
            bob.close()

    def test_encrypted_file_transfer(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            src_path = os.path.join(tmpdir, "secret.bin")
            download_dir = os.path.join(tmpdir, "downloads")
            os.makedirs(download_dir, exist_ok=True)

            # 80 KB binary file (tests multi-chunk streaming across 3 chunks)
            original_data = os.urandom(80_000)
            with open(src_path, "wb") as f:
                f.write(original_data)

            alice = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
            bob = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto, download_dir=download_dir)
            try:
                self.assertTrue(alice.connect("alice", "alice_pass"))
                self.assertTrue(bob.connect("bob", "bob_pass"))

                file_id = alice.send_file(src_path, to="bob", chunk_size=32768)

                # Bob receives: 1 metadata + 3 chunks + 1 end
                self.assertIn("[file incoming]", bob.receive())
                self.assertIn("[file chunk]", bob.receive())
                self.assertIn("[file chunk]", bob.receive())
                self.assertIn("[file chunk]", bob.receive())
                saved_msg = bob.receive()
                self.assertIn("[file saved]", saved_msg)

                # Alice receives the file ACK
                ack_msg = alice.receive()
                self.assertIn(file_id, ack_msg)
                self.assertIn("ok=True", ack_msg)

                # Verify saved file matches original byte-for-byte
                saved_path = os.path.join(download_dir, "secret.bin")
                with open(saved_path, "rb") as f:
                    self.assertEqual(f.read(), original_data)
            finally:
                alice.close()
                bob.close()

    def test_wrong_server_fingerprint_rejected(self):
        fake_fingerprint = b"\x00" * 32
        alice = ChatClient("127.0.0.1", self.server.port, fake_fingerprint, crypto=crypto)
        try:
            self.assertFalse(alice.connect("alice", "alice_pass"))
            self.assertTrue(alice.fsm.is_closed())
        finally:
            alice.close()

    def test_wrong_password_rejected(self):
        alice = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        try:
            self.assertFalse(alice.connect("alice", "wrong_password"))
        finally:
            alice.close()

    def test_send_while_disconnected_blocked(self):
        alice = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        # Never connected
        with self.assertRaises(ProtocolError):
            alice.send("Hello before connect!", to="bob")

        # Connect, then disconnect, then try to send again
        self.assertTrue(alice.connect("alice", "alice_pass"))
        alice.close()
        self.assertTrue(alice.fsm.is_closed())
        self.assertIsNone(alice.enc_key)
        with self.assertRaises(ProtocolError):
            alice.send("Hello after disconnect!", to="bob")

    def test_chat_client_uses_and_stops_encryption_worker(self):
        alice = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        bob = ChatClient("127.0.0.1", self.server.port, self.server.fingerprint, crypto=crypto)
        worker = None
        try:
            self.assertTrue(alice.connect("alice", "alice_pass"))
            self.assertTrue(bob.connect("bob", "bob_pass"))

            worker = alice._enc_worker
            self.assertIsInstance(worker, EncryptionWorker)
            self.assertTrue(worker.is_alive())

            alice.send("Message via EncryptionWorker", to="bob")
            self.assertEqual(bob.receive(), "alice: Message via EncryptionWorker")
        finally:
            alice.close()
            bob.close()

        self.assertIsNone(alice._enc_worker)
        self.assertIsNotNone(worker)
        self.assertFalse(worker.is_alive())


if __name__ == "__main__":
    unittest.main()

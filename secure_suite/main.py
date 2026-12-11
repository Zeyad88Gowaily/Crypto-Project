"""CLI menu and --demo mode (NFR6)."""

from __future__ import annotations

import argparse
import os
import tempfile
import threading
import time

# INTEGRATION: Swap `stubs` for real crypto modules once integrated
from . import stubs
from .secure_chat import ChatClient, ChatServer


def _wait_for_port(server: ChatServer, timeout: float = 2.0) -> int:
    deadline = time.time() + timeout
    while server.port == 0 and time.time() < deadline:
        time.sleep(0.02)
    return server.port


def _client_chat_loop(client: ChatClient) -> None:
    """Interactive REPL once a ChatClient is authenticated."""
    stop_rx = threading.Event()

    def _receiver() -> None:
        while not stop_rx.is_set() and not client.fsm.is_closed():
            try:
                msg = client.receive()
                if msg:
                    print(f"\n{msg}\n> ", end="", flush=True)
            except (ConnectionError, OSError):
                if not stop_rx.is_set():
                    print("\n[disconnected from server]")
                break
            except Exception as err:
                print(f"\n[receive error] {err}\n> ", end="", flush=True)
                break

    rx_thread = threading.Thread(target=_receiver, daemon=True)
    rx_thread.start()

    print("Connected! Commands:")
    print("  /msg <user> <text>       - Send direct encrypted message")
    print("  /all <text>              - Broadcast encrypted message")
    print("  /sendfile <user> <path>  - Send encrypted file")
    print("  /quit                    - Disconnect and wipe keys")

    try:
        while not client.fsm.is_closed():
            line = input("> ").strip()
            if not line:
                continue
            if line == "/quit":
                break
            if line.startswith("/msg "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: /msg <user> <text>")
                    continue
                client.send(parts[2], to=parts[1])
            elif line.startswith("/all "):
                client.send(line[5:], to="*")
            elif line.startswith("/sendfile "):
                parts = line.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: /sendfile <user> <path>")
                    continue
                target, filepath = parts[1], parts[2].strip('"')
                if not os.path.isfile(filepath):
                    print(f"File not found: {filepath}")
                    continue
                file_id = client.send_file(filepath, to=target)
                print(f"[file sent] id={file_id} -> {target}")
            else:
                client.send(line, to="*")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        stop_rx.set()
        client.close()
        rx_thread.join(timeout=1.0)
        print("Session closed and keys wiped.")


def run_demo() -> None:
    """Run the whole flow (register, login, handshake, chat, file) in one command."""
    print("=== Secure Communication Suite Demo ===")
    stubs.reset_auth_store()

    # 1. Register users
    # INTEGRATION: stubs.register -> auth.register
    stubs.register("alice", "alice_pass")
    stubs.register("bob", "bob_pass")
    print("[1/6] Registered users: alice, bob")

    # 2. Start TCP server
    server = ChatServer(host="127.0.0.1", port=0, crypto=stubs)
    server_thread = threading.Thread(target=server.start, daemon=True)
    server_thread.start()
    port = _wait_for_port(server)
    print(f"[2/6] ChatServer listening on 127.0.0.1:{port}")
    print(f"      Server fingerprint: {server.fingerprint.hex()[:32]}...")

    with tempfile.TemporaryDirectory() as tmpdir:
        download_dir = os.path.join(tmpdir, "downloads")
        os.makedirs(download_dir, exist_ok=True)
        demo_file = os.path.join(tmpdir, "hello.txt")
        with open(demo_file, "wb") as f:
            f.write(b"Top secret encrypted file payload!\n")

        alice = ChatClient("127.0.0.1", port, server.fingerprint, crypto=stubs)
        bob = ChatClient("127.0.0.1", port, server.fingerprint, crypto=stubs, download_dir=download_dir)

        try:
            # 3. Handshake & login
            assert alice.connect("alice", "alice_pass"), "Alice login failed"
            assert bob.connect("bob", "bob_pass"), "Bob login failed"
            print("[3/6] Alice and Bob completed handshake, fingerprint pin check, and encrypted login")

            # 4. Encrypted chat
            alice.send("Hi Bob, this channel is encrypted!", to="bob")
            print(f"[4/6] Bob received -> {bob.receive()}")

            # 5. Encrypted file transfer
            alice.send_file(demo_file, to="bob")
            print(f"[5/6] File transfer -> {bob.receive()}")
            print(f"      {bob.receive()}")
            print(f"      {bob.receive()}")
            print(f"      Alice got -> {alice.receive()}")
        finally:
            # 6. Clean shutdown & key wipe
            alice.close()
            bob.close()
            server.stop()
            server_thread.join(timeout=2.0)
            print("[6/6] Sessions closed, keys wiped, and server stopped. Demo complete!")


def run_menu() -> None:
    """Interactive CLI menu loop."""
    server: ChatServer | None = None
    server_thread: threading.Thread | None = None

    while True:
        print("\n=== Secure Communication Suite ===")
        print("1. Register user")
        print("2. Start chat server")
        print("3. Connect as client")
        print("4. Run automatic demo (--demo)")
        print("5. Exit")

        try:
            choice = input("Choose [1-5]: ").strip()
        except (KeyboardInterrupt, EOFError):
            break

        if choice == "1":
            username = input("Username: ").strip()
            password = input("Password: ").strip()
            # INTEGRATION: stubs.register -> auth.register
            stubs.register(username, password)
            print(f"Registered '{username}'.")

        elif choice == "2":
            if server is not None:
                print(f"Server already running on {server.host}:{server.port}")
                continue
            host = input("Host [127.0.0.1]: ").strip() or "127.0.0.1"
            port_str = input("Port [9000]: ").strip() or "9000"
            server = ChatServer(host=host, port=int(port_str), crypto=stubs)
            server_thread = threading.Thread(target=server.start, daemon=True)
            server_thread.start()
            bound_port = _wait_for_port(server)
            print(f"Server started on {host}:{bound_port}")
            print(f"Server fingerprint (hex): {server.fingerprint.hex()}")

        elif choice == "3":
            default_host = server.host if server else "127.0.0.1"
            default_port = str(server.port) if server else "9000"
            default_fp = server.fingerprint.hex() if server else ""

            host = input(f"Server host [{default_host}]: ").strip() or default_host
            port = int(input(f"Server port [{default_port}]: ").strip() or default_port)
            fp_hex = input(f"Server fingerprint hex [{default_fp[:16]}...]: ").strip() or default_fp
            username = input("Username: ").strip()
            password = input("Password: ").strip()

            client = ChatClient(host, port, bytes.fromhex(fp_hex), crypto=stubs)
            if client.connect(username, password):
                _client_chat_loop(client)
            else:
                print("Connection or authentication failed.")

        elif choice == "4":
            run_demo()

        elif choice == "5":
            break
        else:
            print("Invalid option. Choose 1-5.")

    if server is not None:
        server.stop()
        if server_thread is not None:
            server_thread.join(timeout=2.0)
        print("Server stopped.")


def main() -> None:
    """Parse arguments and dispatch to run_menu or run_demo."""
    parser = argparse.ArgumentParser(description="Secure Communication Suite CLI")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run the full register, handshake, chat, and file demo automatically",
    )
    args = parser.parse_args()
    if args.demo:
        run_demo()
    else:
        run_menu()


if __name__ == "__main__":
    main()

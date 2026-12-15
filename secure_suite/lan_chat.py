"""Standalone Multi-Device LAN Chat Server & Remote Client (separate from web_ui.py).

Supports BOTH cross-device demo setups using the real pure-Python crypto & TCP sockets:
  1. Two Laptops (True Remote TCP Client over Wi-Fi/LAN):
       Device A (Server):  python -m secure_suite.lan_chat server --port 9000
       Device B (Client):  python -m secure_suite.lan_chat client --ui-port 8091
  2. Laptop + Phone/Tablet (No Python needed on phone):
       Device A runs `server`, which also hosts a clean web chat client on
       http://<LAN_IP>:8090 so any phone on the same Wi-Fi can open a chat window.
"""

from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import queue
import socket
import socketserver
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
import webbrowser

from . import crypto_provider as crypto
from .secure_chat import ChatClient, ChatServer


def _get_lan_ip() -> str:
    """Return this machine's local Wi-Fi / LAN IPv4 address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


class _ClientSlot:
    """One browser tab's live ChatClient session (used by both remote laptop & phone portal)."""

    def __init__(self, download_dir: str) -> None:
        self.download_dir = download_dir
        os.makedirs(download_dir, exist_ok=True)
        self.lock = threading.Lock()
        self.client: ChatClient | None = None
        self.username: str = ""
        self.server_addr: str = ""
        self.messages: list[dict] = []
        self.files: list[dict] = []
        self.status: str = "Disconnected"
        self.key_status: str = "No active key"
        self.wiped: bool = False
        self._subs: list[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=50)
        with self.lock:
            self._subs.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self._subs:
                self._subs.remove(q)

    def push(self) -> None:
        snap = json.dumps(self.snapshot())
        with self.lock:
            subs = list(self._subs)
        for q in subs:
            try:
                q.put_nowait(snap)
            except queue.Full:
                pass

    def connect(self, host: str, port: int, fp_hex: str, username: str, password: str) -> dict:
        self.disconnect(quiet=True)
        try:
            fp = bytes.fromhex(fp_hex.strip())
        except ValueError:
            return {"ok": False, "error": "Server fingerprint must be valid hex."}

        c = ChatClient(host.strip(), int(port), fp, crypto=crypto, download_dir=self.download_dir)
        ok = c.connect(username.strip(), password)
        if not ok:
            c.close()
            with self.lock:
                self.status = "Connection or login failed"
                self.key_status = "Wiped (0000...0000)"
                self.wiped = True
            self.push()
            return {"ok": False, "error": "Handshake or login failed (wrong IP, fingerprint, or password)."}

        with self.lock:
            self.client = c
            self.username = username.strip()
            self.server_addr = f"{host.strip()}:{port}"
            self.status = "Connected"
            self.wiped = False
            self.key_status = f"Active: {c.enc_key.hex()[:16]}..." if c.enc_key else "Active"
            self.messages.append({
                "time": time.strftime("%H:%M:%S"),
                "dir": "sys",
                "text": f"Connected to {self.server_addr} over encrypted TCP (AES-256 + RSA-2048).",
            })
        self.push()

        def _rx_loop() -> None:
            while not c.fsm.is_closed():
                try:
                    msg = c.receive()
                    if not msg:
                        continue
                    with self.lock:
                        self.messages.append({
                            "time": time.strftime("%H:%M:%S"),
                            "dir": "in",
                            "text": msg,
                        })
                        if msg.startswith("[file saved] "):
                            rest = msg[len("[file saved] "):]
                            path_part = rest.rsplit(" (", 1)[0]
                            if os.path.isfile(path_part):
                                self.files.append({
                                    "name": os.path.basename(path_part),
                                    "size": os.path.getsize(path_part),
                                })
                    self.push()
                except (ConnectionError, OSError):
                    with self.lock:
                        if self.client is c:
                            self.status = "Disconnected by server"
                            self.key_status = "Wiped (0000...0000)"
                            self.wiped = True
                    self.push()
                    break
                except Exception as err:
                    with self.lock:
                        self.messages.append({"time": time.strftime("%H:%M:%S"), "dir": "sys", "text": f"Error: {err}"})
                    self.push()
                    break

        threading.Thread(target=_rx_loop, daemon=True).start()
        return {"ok": True, "state": self.snapshot()}

    def send_chat(self, to: str, text: str) -> dict:
        c = self.client
        if c is None or not c.fsm.is_authenticated():
            return {"ok": False, "error": "Not connected."}
        target = to.strip() or "*"
        c.send(text, to=target)
        with self.lock:
            self.messages.append({
                "time": time.strftime("%H:%M:%S"),
                "dir": "out",
                "text": f"you -> {target}: {text}",
            })
        self.push()
        return {"ok": True}

    def send_file(self, to: str, filename: str, data_b64: str) -> dict:
        c = self.client
        if c is None or not c.fsm.is_authenticated():
            return {"ok": False, "error": "Not connected."}
        target = to.strip()
        if not target or target == "*":
            return {"ok": False, "error": "Enter a specific recipient username for file transfer."}
        safe = os.path.basename(filename) or "file.bin"
        data = base64.b64decode(data_b64)
        src = os.path.join(self.download_dir, f"up_{time.time_ns()}_{safe}")
        with open(src, "wb") as f:
            f.write(data)
        c.send_file(src, to=target, chunk_size=32768)
        with self.lock:
            self.messages.append({
                "time": time.strftime("%H:%M:%S"),
                "dir": "out",
                "text": f"[file sent -> {target}] {safe} ({len(data)} bytes)",
            })
        self.push()
        return {"ok": True}

    def disconnect(self, quiet: bool = False) -> dict:
        c = self.client
        self.client = None
        if c is not None:
            c.close()
        with self.lock:
            self.status = "Disconnected"
            if not quiet:
                self.key_status = "Wiped (0000...0000)"
                self.wiped = True
                self.messages.append({
                    "time": time.strftime("%H:%M:%S"),
                    "dir": "sys",
                    "text": "Disconnected. Session keys wiped from memory.",
                })
        if not quiet:
            self.push()
        return {"ok": True}

    def snapshot(self) -> dict:
        with self.lock:
            c = self.client
            connected = bool(c is not None and c.fsm.is_authenticated())
            return {
                "connected": connected,
                "username": self.username,
                "server_addr": self.server_addr,
                "status": self.status,
                "key_status": self.key_status,
                "tx_seq": c.fsm.tx_seq if c else 0,
                "rx_seq": c.fsm.rx_seq if c else 0,
                "messages": list(self.messages[-100:]),
                "files": list(self.files),
            }


CLIENT_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Secure Chat — Remote Client</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    background: #f3f4f6; color: #111827; min-height: 100vh; padding: 16px;
    display: flex; justify-content: center;
  }
  .wrap { width: 100%; max-width: 680px; display: flex; flex-direction: column; gap: 14px; }
  .mono { font-family: 'Cascadia Code', Consolas, monospace; }
  .card {
    background: #ffffff; border: 1px solid #d1d5db; border-radius: 10px;
    padding: 16px; box-shadow: 0 1px 3px rgba(0,0,0,0.06);
  }
  header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }
  h1 { font-size: 16px; font-weight: 700; }
  .sub { font-size: 12px; color: #4b5563; margin-top: 2px; }
  .badge {
    font-size: 11.5px; font-weight: 700; padding: 4px 10px; border-radius: 999px;
    background: #f3f4f6; color: #4b5563; border: 1px solid #d1d5db;
  }
  .badge.on { background: #f0fdf4; color: #16a34a; border-color: #86efac; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
  @media (max-width: 560px) { .grid2 { grid-template-columns: 1fr; } }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  label { display: block; font-size: 11.5px; font-weight: 600; color: #374151; margin-bottom: 4px; }
  input[type="text"], input[type="password"] {
    width: 100%; padding: 8px 10px; border: 1px solid #d1d5db; border-radius: 7px;
    font-size: 13px; font-family: 'Cascadia Code', Consolas, monospace; outline: none;
  }
  input:focus { border-color: #2563eb; }
  .btn {
    border: 1px solid #d1d5db; background: #ffffff; color: #111827;
    padding: 8px 14px; border-radius: 7px; font-size: 12.5px; font-weight: 600; cursor: pointer;
  }
  .btn:hover { border-color: #2563eb; color: #2563eb; }
  .btn-primary { background: #2563eb; border-color: #2563eb; color: #ffffff; }
  .btn-primary:hover { background: #1d4ed8; color: #ffffff; }
  .btn-danger { background: #fef2f2; border-color: #fca5a5; color: #dc2626; }
  .btn-danger:hover { background: #dc2626; color: #ffffff; }
  .chat-box {
    height: 320px; overflow-y: auto; background: #f9fafb; border: 1px solid #e5e7eb;
    border-radius: 8px; padding: 12px; display: flex; flex-direction: column; gap: 8px; margin-bottom: 10px;
  }
  .msg {
    max-width: 85%; padding: 8px 12px; border-radius: 8px; font-size: 13px; line-height: 1.4;
    font-family: 'Cascadia Code', Consolas, monospace; word-break: break-word;
  }
  .msg.in { align-self: flex-start; background: #ffffff; border: 1px solid #d1d5db; }
  .msg.out { align-self: flex-end; background: #eff6ff; border: 1px solid #93c5fd; color: #1e3a8a; }
  .msg.sys { align-self: center; background: #f3f4f6; color: #4b5563; font-size: 11.5px; max-width: 100%; }
  .ts { font-size: 10px; opacity: 0.6; margin-right: 6px; }
  .err { color: #dc2626; font-size: 12px; font-weight: 600; margin-top: 8px; }
  .dl { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .dl a {
    font-size: 11.5px; font-weight: 600; color: #16a34a; background: #f0fdf4;
    border: 1px solid #86efac; padding: 4px 10px; border-radius: 6px; text-decoration: none;
  }
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <header>
      <div>
        <h1>Secure Chat Client</h1>
        <div class="sub mono" id="mode-sub">__MODE_LABEL__</div>
      </div>
      <span id="status-badge" class="badge mono">Disconnected</span>
    </header>
  </div>

  <!-- Connection / Login Card -->
  <div id="login-card" class="card">
    <div class="grid2" style="margin-bottom:8px">
      <div><label>Server IP</label><input id="srv-host" type="text" value="__DEFAULT_HOST__" placeholder="192.168.1.x"/></div>
      <div><label>Server Port</label><input id="srv-port" type="text" value="__DEFAULT_PORT__" placeholder="9000"/></div>
    </div>
    <div style="margin-bottom:8px">
      <label>Server Fingerprint (SHA-256 hex)</label>
      <input id="srv-fp" type="text" value="__DEFAULT_FP__" placeholder="Paste 64-char hex fingerprint printed by server"/>
    </div>
    <div class="grid2" style="margin-bottom:10px">
      <div><label>Username</label><input id="username" type="text" placeholder="zeyad or youssef"/></div>
      <div><label>Password</label><input id="password" type="password" placeholder="zeyad_pass or youssef_pass" onkeydown="if(event.key==='Enter')doConnect()"/></div>
    </div>
    <div class="row">
      <button class="btn btn-primary" onclick="doConnect()">Connect &amp; Handshake</button>
      <span class="sub mono">Default test accounts: zeyad / zeyad_pass, youssef / youssef_pass</span>
    </div>
    <div id="login-err" class="err mono"></div>
  </div>

  <!-- Live Encrypted Chat Card -->
  <div id="chat-card" class="card" style="display:none">
    <div class="row" style="justify-content:space-between;margin-bottom:10px">
      <div class="mono" style="font-size:12px">
        <b id="me-label"></b> • <span id="key-label" style="color:#16a34a"></span> • <span id="seq-label" style="color:#4b5563"></span>
      </div>
      <button class="btn btn-danger" onclick="doDisconnect()">Disconnect</button>
    </div>
    <div id="chat-box" class="chat-box"></div>
    <div class="row" style="margin-bottom:8px">
      <input id="to-user" type="text" value="*" style="max-width:130px" placeholder="to (* = all)"/>
      <input id="msg-text" type="text" style="flex:1" placeholder="Type encrypted message..." onkeydown="if(event.key==='Enter')doSend()"/>
      <button class="btn btn-primary" onclick="doSend()">Send</button>
    </div>
    <div class="row" style="justify-content:space-between">
      <label class="btn" style="margin:0;cursor:pointer">
        Send Encrypted File
        <input type="file" style="display:none" onchange="doFile(this)"/>
      </label>
      <span class="sub mono">Set recipient username (not *) to send a file</span>
    </div>
    <div id="dl-box" class="dl mono"></div>
  </div>
</div>

<script>
  const SID = (localStorage.getItem('lan_sid') || Math.random().toString(36).slice(2) + Date.now().toString(36));
  localStorage.setItem('lan_sid', SID);

  async function api(path, body) {
    const r = await fetch(path + (path.includes('?') ? '&' : '?') + 'sid=' + encodeURIComponent(SID), {
      method: body !== undefined ? 'POST' : 'GET',
      headers: body !== undefined ? {'Content-Type': 'application/json'} : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    return await r.json();
  }
  function esc(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

  function render(st) {
    const badge = document.getElementById('status-badge');
    badge.textContent = st.connected ? `Online (${st.username})` : st.status;
    badge.className = 'badge mono' + (st.connected ? ' on' : '');

    document.getElementById('login-card').style.display = st.connected ? 'none' : '';
    document.getElementById('chat-card').style.display = st.connected ? '' : 'none';
    if (st.connected) {
      document.getElementById('me-label').textContent = `${st.username} @ ${st.server_addr}`;
      document.getElementById('key-label').textContent = st.key_status;
      document.getElementById('seq-label').textContent = `Sent:${st.tx_seq} Recv:${st.rx_seq}`;
    }
    const box = document.getElementById('chat-box');
    box.innerHTML = (st.messages || []).map(m =>
      `<div class="msg ${m.dir}"><span class="ts">${m.time}</span>${esc(m.text)}</div>`
    ).join('');
    box.scrollTop = box.scrollHeight;

    document.getElementById('dl-box').innerHTML = (st.files || []).map(f =>
      `<a href="/api/download?sid=${encodeURIComponent(SID)}&file=${encodeURIComponent(f.name)}" download>Download ${esc(f.name)} (${f.size}B)</a>`
    ).join('');
  }

  async function doConnect() {
    const err = document.getElementById('login-err');
    err.textContent = 'Running RSA-2048 + AES-256 handshake...';
    const r = await api('/api/connect', {
      host: document.getElementById('srv-host').value,
      port: document.getElementById('srv-port').value,
      fingerprint: document.getElementById('srv-fp').value,
      username: document.getElementById('username').value,
      password: document.getElementById('password').value,
    });
    err.textContent = r.ok ? '' : (r.error || 'Failed');
    if (r.state) render(r.state);
  }

  async function doDisconnect() {
    await api('/api/disconnect', {});
    render(await api('/api/state'));
  }

  async function doSend() {
    const inp = document.getElementById('msg-text');
    const text = inp.value.trim();
    if (!text) return;
    inp.value = '';
    const r = await api('/api/send', { to: document.getElementById('to-user').value, text });
    if (!r.ok) alert(r.error);
  }

  async function doFile(el) {
    const file = el.files[0];
    el.value = '';
    if (!file) return;
    if (file.size > 900_000) { alert('Max file size is ~900 KB.'); return; }
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    const r = await api('/api/send_file', {
      to: document.getElementById('to-user').value,
      filename: file.name,
      data_b64: btoa(bin),
    });
    if (!r.ok) alert(r.error);
  }

  function connectSSE() {
    const es = new EventSource('/api/stream?sid=' + encodeURIComponent(SID));
    es.onmessage = (e) => render(JSON.parse(e.data));
    es.onerror = () => { es.close(); setTimeout(connectSSE, 1200); };
  }
  api('/api/state').then(render);
  connectSSE();
</script>
</body>
</html>
"""


def _serve_client_portal(
    bind_host: str,
    ui_port: int,
    *,
    mode_label: str,
    default_host: str,
    default_port: int,
    default_fp: str,
    open_browser: bool,
) -> None:
    tmp_root = tempfile.TemporaryDirectory()
    slots: dict[str, _ClientSlot] = {}
    slots_lock = threading.Lock()

    def get_slot(sid: str) -> _ClientSlot:
        sid = sid or "default"
        with slots_lock:
            if sid not in slots:
                slots[sid] = _ClientSlot(os.path.join(tmp_root.name, sid))
            return slots[sid]

    page_bytes = (
        CLIENT_HTML
        .replace("__MODE_LABEL__", mode_label)
        .replace("__DEFAULT_HOST__", default_host)
        .replace("__DEFAULT_PORT__", str(default_port))
        .replace("__DEFAULT_FP__", default_fp)
        .encode("utf-8")
    )

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _json(self, obj: dict, code: int = 200) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            sid = qs.get("sid", ["default"])[0]

            if parsed.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page_bytes)))
                self.end_headers()
                self.wfile.write(page_bytes)
            elif parsed.path == "/api/state":
                self._json(get_slot(sid).snapshot())
            elif parsed.path == "/api/stream":
                slot = get_slot(sid)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                q = slot.subscribe()
                try:
                    self.wfile.write(f"data: {json.dumps(slot.snapshot())}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while True:
                        try:
                            data = q.get(timeout=15.0)
                            self.wfile.write(f"data: {data}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
                    pass
                finally:
                    slot.unsubscribe(q)
            elif parsed.path == "/api/download":
                slot = get_slot(sid)
                fname = os.path.basename(qs.get("file", [""])[0])
                fpath = os.path.join(slot.download_dir, fname)
                if not fname or not os.path.isfile(fpath):
                    self.send_error(404)
                    return
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Disposition", f'attachment; filename="{fname}"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            sid = qs.get("sid", ["default"])[0]
            slot = get_slot(sid)
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

            if parsed.path == "/api/connect":
                self._json(slot.connect(
                    body.get("host", default_host),
                    int(body.get("port", default_port)),
                    body.get("fingerprint", default_fp),
                    body.get("username", ""),
                    body.get("password", ""),
                ))
            elif parsed.path == "/api/disconnect":
                self._json(slot.disconnect())
            elif parsed.path == "/api/send":
                self._json(slot.send_chat(body.get("to", "*"), body.get("text", "")))
            elif parsed.path == "/api/send_file":
                self._json(slot.send_file(body.get("to", ""), body.get("filename", "file.bin"), body.get("data_b64", "")))
            else:
                self.send_error(404)

    class ReusableServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

        def handle_error(self, request, client_address) -> None:
            if sys.exc_info()[0] in (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                return
            super().handle_error(request, client_address)

    if open_browser:
        webbrowser.open(f"http://127.0.0.1:{ui_port}")

    with ReusableServer((bind_host, ui_port), Handler) as httpd:
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            with slots_lock:
                for slot in slots.values():
                    slot.disconnect(quiet=True)


def run_lan_server(port: int = 9000, phone_port: int = 8090) -> None:
    """Start the real TCP ChatServer on 0.0.0.0 + phone/browser chat portal on LAN."""
    crypto.reset_auth_store()
    for user, pwd in (("zeyad", "zeyad_pass"), ("youssef", "youssef_pass"), ("omar", "omar_pass")):
        crypto.register(user, pwd)

    lan_ip = _get_lan_ip()
    print("Generating RSA-2048 server keypair...")
    server = ChatServer(host="0.0.0.0", port=port, crypto=crypto)
    t = threading.Thread(target=server.start, daemon=True)
    t.start()

    deadline = time.time() + 3.0
    while server.port == 0 and time.time() < deadline:
        time.sleep(0.02)

    fp_hex = server.fingerprint.hex()
    print("\n============================================================")
    print("  SECURE CHAT LAN SERVER RUNNING (REAL AES-256 + RSA-2048)")
    print("============================================================")
    print(f"  TCP Server Address : {lan_ip}:{server.port}")
    print(f"  Server Fingerprint : {fp_hex}")
    print("  Registered Users   : zeyad / zeyad_pass, youssef / youssef_pass, omar / omar_pass")
    print("------------------------------------------------------------")
    print("  OPTION A (2nd Laptop — True Remote TCP Client):")
    print(f"    python -m secure_suite.lan_chat client --host {lan_ip} --port {server.port}")
    print("  OPTION B (Phone / Any Browser on same Wi-Fi):")
    print(f"    Open http://{lan_ip}:{phone_port} in your phone's browser!")
    print("============================================================\n")
    print("Press Ctrl+C to stop server.")

    try:
        _serve_client_portal(
            "0.0.0.0",
            phone_port,
            mode_label=f"Phone / Browser Portal -> TCP {lan_ip}:{server.port}",
            default_host="127.0.0.1",
            default_port=server.port,
            default_fp=fp_hex,
            open_browser=False,
        )
    finally:
        server.stop()
        t.join(timeout=2.0)


def run_remote_client(host: str = "", port: int = 9000, ui_port: int = 8091) -> None:
    """Run a standalone local browser chat window that connects over TCP to a remote server."""
    print(f"Remote Secure Chat Client UI running at http://127.0.0.1:{ui_port}")
    print("Enter the server's LAN IP, port, fingerprint, and your login in the browser.")
    print("Press Ctrl+C to stop.")
    _serve_client_portal(
        "127.0.0.1",
        ui_port,
        mode_label="Remote TCP Client (runs ChatClient directly on THIS device)",
        default_host=host or "192.168.1.10",
        default_port=port,
        default_fp="",
        open_browser=True,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Multi-Device LAN Secure Chat (Server + Remote Client)")
    sub = parser.add_subparsers(dest="mode", required=True)

    p_srv = sub.add_parser("server", help="Start TCP ChatServer on 0.0.0.0 + Phone browser portal")
    p_srv.add_argument("--port", type=int, default=9000, help="TCP server port (default 9000)")
    p_srv.add_argument("--phone-port", type=int, default=8090, help="Phone browser portal port (default 8090)")

    p_cli = sub.add_parser("client", help="Start a standalone Remote TCP Client window on a 2nd laptop")
    p_cli.add_argument("--host", type=str, default="", help="Server LAN IP (e.g. 192.168.1.15)")
    p_cli.add_argument("--port", type=int, default=9000, help="Server TCP port (default 9000)")
    p_cli.add_argument("--ui-port", type=int, default=8091, help="Local client UI port (default 8091)")

    args = parser.parse_args()
    if args.mode == "server":
        run_lan_server(port=args.port, phone_port=args.phone_port)
    else:
        run_remote_client(host=args.host, port=args.port, ui_port=args.ui_port)


if __name__ == "__main__":
    main()

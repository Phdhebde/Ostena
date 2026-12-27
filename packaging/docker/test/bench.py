#!/usr/bin/env python3
"""Web applications of the test environment (compose.yaml, ADR-0027).

One server behind the `apps` front, which ends TLS and says who is asked for
in `Host`:

- `banc.ostena.test`: a page that tries what real consoles do (WebSocket,
  second origin, files, clipboard...) and shows what passes;
- `banc-api.ostena.test`: its second origin;
- `console-ancienne.ostena.test`: an old device console, with its own login.

Tests only: no real account, nothing kept.
"""

import base64
import hashlib
import html
import json
import secrets
import struct
import time
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

PAGE = Path(__file__).with_name("bench.html").read_bytes()
API = "https://banc-api.ostena.test"
MAX_BODY = 256 * 1024 * 1024
OLD_ACCOUNT = ("admin", "ancien")
SESSIONS = set()

OLD_STYLE = (
    "<style>body{font:13px Verdana,sans-serif;background:#c8d0d8;margin:0}"
    "h1{background:#234;color:#fff;font-size:15px;margin:0;padding:8px 12px}"
    "main{padding:12px}table{border-collapse:collapse;background:#fff}"
    "td,th{border:1px solid #889;padding:4px 10px}</style>"
)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    # Every request, on one line: what the application really received.
    def log_message(self, form, *args):
        print(self.headers.get("Host", "-") if hasattr(self, "headers") else "-", form % args, flush=True)

    def send(self, body, kind="text/html; charset=utf-8", status=200, headers=()):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def json(self, value, status=200, headers=()):
        self.send(json.dumps(value), "application/json", status, headers)

    def redirect(self, target, headers=()):
        self.send(b"", status=303, headers=[("Location", target), *headers])

    def cookie(self, name):
        found = SimpleCookie(self.headers.get("Cookie", "")).get(name)
        return found.value if found else ""

    def body(self):
        """The body, whole or in chunks, never kept beyond MAX_BODY."""
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            data = bytearray()
            while size := int(self.rfile.readline().split(b";")[0], 16):
                data += self.rfile.read(size)
                self.rfile.readline()
                if len(data) > MAX_BODY:
                    raise ValueError("too large")
            self.rfile.readline()
            return bytes(data)
        size = int(self.headers.get("Content-Length") or 0)
        if size > MAX_BODY:
            raise ValueError("too large")
        return self.rfile.read(size)

    def do_GET(self):
        self.route()

    do_HEAD = do_POST = do_OPTIONS = do_GET

    def route(self):
        host = self.headers.get("Host", "").split(":")[0]
        path = urlsplit(self.path).path
        site = {"banc-api.ostena.test": self.api, "console-ancienne.ostena.test": self.old}
        site.get(host, self.bench)(path)

    # The test bench.

    def bench(self, path):
        if self.command == "POST":
            data = self.body()
            if path == "/ecrire":
                self.json({"recu": data.decode(errors="replace")[:200]})
            elif path == "/fichier":
                self.json({"octets": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            else:
                self.send("404", status=404)
        elif path == "/":
            self.send(PAGE, headers=[("Set-Cookie", f"banc={secrets.token_hex(8)}; Path=/; HttpOnly; Secure")])
        elif path == "/vu":
            self.json({"cookie": bool(self.cookie("banc")), "agent": self.headers.get("User-Agent", ""),
                       "hote": self.headers.get("Host", "")})
        elif path == "/vers-api":
            self.redirect(f"{API}/heure")
        elif path == "/vers-exterieur":
            self.redirect("https://example.com/")
        elif path == "/vers-interne":
            self.redirect("https://127.0.0.1/")
        elif path == "/fichier":
            self.send(bytes(range(256)) * 4096, "application/octet-stream",
                      headers=[("Content-Disposition", 'attachment; filename="banc-1-Mio.bin"')])
        elif path == "/evenements":
            self.events()
        elif path == "/ws":
            self.websocket()
        else:
            self.send("404", status=404)

    def events(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        try:
            for number in range(3):
                self.wfile.write(f"data: {number}\n\n".encode())
                self.wfile.flush()
                time.sleep(0.2)
        except OSError:
            pass

    def websocket(self):
        """Sends back each text message (RFC 6455), without extension."""
        key = self.headers.get("Sec-WebSocket-Key", "")
        if self.headers.get("Upgrade", "").lower() != "websocket" or not key:
            self.send("WebSocket", status=400)
            return
        digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", base64.b64encode(digest).decode())
        self.end_headers()
        self.close_connection = True
        while len(head := self.rfile.read(2)) == 2:
            opcode, size = head[0] & 15, head[1] & 127
            if size == 126:
                size = struct.unpack(">H", self.rfile.read(2))[0]
            elif size == 127:
                return
            mask = self.rfile.read(4)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(size)))
            if opcode == 8:
                self.wfile.write(b"\x88\x00")
                return
            if opcode in (1, 9):
                length = bytes([size]) if size < 126 else b"\x7e" + struct.pack(">H", size)
                self.wfile.write(bytes([0x81 if opcode == 1 else 0x8A]) + length + data)

    # Its second origin: only the page of the first one may read it.

    def api(self, path):
        allowed = [("Access-Control-Allow-Origin", "https://banc.ostena.test"),
                   ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")]
        if path == "/heure":
            self.json({"heure": time.strftime("%H:%M:%S")}, headers=allowed)
        else:
            self.send("404", status=404, headers=allowed)

    # The old console.

    def old(self, path):
        logged = self.cookie("SID") in SESSIONS
        if self.command == "POST":
            form = parse_qs(self.body().decode(errors="replace"))
            given = (form.get("compte", [""])[0], form.get("passe", [""])[0])
            if path == "/connexion" and given == OLD_ACCOUNT:
                session = secrets.token_hex(16)
                SESSIONS.add(session)
                self.redirect("/", [("Set-Cookie", f"SID={session}; Path=/; HttpOnly; Secure")])
            elif path == "/connexion":
                self.redirect("/?refus=1")
            elif path == "/port" and logged:
                self.redirect(f"/?port={parse_qs(urlsplit(self.path).query).get('n', ['1'])[0]}")
            else:
                self.send("404", status=404)
        elif path == "/deconnexion":
            SESSIONS.discard(self.cookie("SID"))
            self.redirect("/")
        elif path != "/":
            self.send("404", status=404)
        elif logged:
            query = parse_qs(urlsplit(self.path).query)
            port = html.escape(query.get("port", [""])[0])
            rows = "".join(
                f"<tr><td>Gi0/{n}</td><td>{'actif' if n % 3 else 'coupé'}</td><td>{1000 * n + int(time.time()) % 997}</td>"
                f"<td><form method=post action='/port?n={n}'><button>Redémarrer</button></form></td></tr>"
                for n in range(1, 9))
            done = f"<p><b>Port Gi0/{port} redémarré.</b></p>" if port else ""
            self.send(f"<!doctype html><meta charset=utf-8><title>SW-ANCIEN</title>{OLD_STYLE}"
                      f"<h1>SW-ANCIEN, commutateur 8 ports</h1><main>{done}<table><tr><th>Port</th><th>État</th>"
                      f"<th>Trames</th><th></th></tr>{rows}</table><p><a href=/deconnexion>Déconnexion</a></main>")
        else:
            refused = "<p><b>Compte refusé.</b></p>" if "refus=1" in self.path else ""
            self.send(f"<!doctype html><meta charset=utf-8><title>SW-ANCIEN</title>{OLD_STYLE}"
                      f"<h1>SW-ANCIEN, connexion</h1><main>{refused}<form method=post action=/connexion>"
                      "<p>Compte <input name=compte autofocus></p><p>Mot de passe <input name=passe type=password></p>"
                      "<button>Entrer</button></form><p>Équipement de test : admin / ancien</main>")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()

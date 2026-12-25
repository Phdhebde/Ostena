#!/usr/bin/env python3
"""The web console of the E2E lab (tests/portal/e2e.sh, ADR-0030).

A small HTTPS application, TLS 1.3 only, with HTTP Basic authentication:
the bastion agent must present the account and its secret (PR 7b2), which
the browser never sees. Test tool only: never shipped, never in
production.

Usage: console.py <address> <port> <cert.pem> <key.pem> <account> <secret-file>
"""

import base64
import hmac
import ssl
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# An application without account, in the isolated browser (ADR-0013): what
# is typed and clicked comes back as requests, that the test reads here.
OPEN = """<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>Application isolée</title></head>
<body style="margin:0;background:#fff">
<input id="field" autofocus style="position:absolute;left:0;top:0;width:200px;height:60px">
<button id="button" style="position:absolute;left:0;top:100px;width:200px;height:100px;background:#00f">Valider</button>
<input id="file" type="file" style="position:absolute;left:0;top:220px;width:200px;height:40px">
<a id="report" href="/open/report" style="position:absolute;left:0;top:280px;width:200px;height:40px">Rapport</a>
<button id="copy" style="position:absolute;left:0;top:340px;width:200px;height:40px">Copier</button>
<script>
const field = document.getElementById("field");
field.oninput = () => fetch("/open/typed/" + field.value);
const file = document.getElementById("file");
file.onchange = async () => {
  const digest = await crypto.subtle.digest("SHA-256", await file.files[0].arrayBuffer());
  fetch("/open/file/" + file.files[0].name + "/" + new Uint8Array(digest).toHex());
};
document.getElementById("copy").onclick = () => navigator.clipboard.writeText("copié là-bas");
document.getElementById("button").onclick = () => fetch("/open/clicked");
</script>
</body>
</html>
"""

PAGE = """<!doctype html>
<html lang="fr">
<head><meta charset="utf-8"><title>Console E2E</title></head>
<body>
<h1>Console du laboratoire E2E</h1>
<p id="auth">Compte reconnu : {account}</p>
<form method="post" action="/ui/save"><button type="submit">Enregistrer</button></form>
<p><a href="/admin">Administration</a></p>
</body>
</html>
"""


def main() -> None:
    address, port, cert, key, account, secret_file = sys.argv[1:7]
    with open(secret_file, encoding="utf-8") as f:
        secret = f.read()
    expected = "Basic " + base64.b64encode(f"{account}:{secret}".encode()).decode()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def send(self, status: int, body: str, extra: dict[str, str] | None = None) -> None:
            data = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            for name, value in (extra or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def authorized(self) -> bool:
            given = self.headers.get("Authorization", "")
            if hmac.compare_digest(given.encode(), expected.encode()):
                return True
            self.send(401, "authentification requise\n", {"WWW-Authenticate": 'Basic realm="e2e"'})
            return False

        def do_GET(self) -> None:  # noqa: N802 (http.server)
            if self.path == "/open/report":
                self.send(200, "le rapport", {"Content-Disposition": 'attachment; filename="rapport.txt"'})
                return
            if self.path.startswith("/open/"):
                self.send(200, OPEN if self.path == "/open/" else "ok\n")
                return
            if not self.authorized():
                return
            if self.path.split("?")[0] in ("/", "/ui", "/ui/"):
                self.send(200, PAGE.format(account=account))
            else:
                self.send(404, "introuvable\n")

        def do_POST(self) -> None:  # noqa: N802 (http.server)
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            if self.authorized():
                self.send(200, "enregistré\n")

        def log_message(self, fmt: str, *args: object) -> None:
            # One line per request on stderr, never a header value.
            sys.stderr.write(f"{self.command} {self.path.split('?')[0]}\n")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(cert, key)
    server = ThreadingHTTPServer((address, int(port)), Handler)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

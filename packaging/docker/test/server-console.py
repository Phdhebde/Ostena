"""The web console of srv-test: opens with the password of a Linux account.

Test environment only (compose.yaml, ADR-0027). The vault keeps the password
of this account, the agent types it, and the vault changes it on the server
once the session is over: the page tells when, and what comes in.
"""

import base64
import crypt
import datetime
import hmac
import html
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ACCOUNTS = {"operateur"}
SHADOW = Path("/etc/shadow")

PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8"><title>Console de srv-test</title>
<style>body{{font:16px/1.6 system-ui,sans-serif;max-width:46rem;margin:3rem auto;padding:0 1rem;color:#222}}
dt{{color:#666}}dd{{margin:0 0 1rem;font-size:1.2rem}}</style>
<h1>Console de srv-test</h1>
<dl><dt>Compte Linux</dt><dd id="compte">{account}</dd>
<dt>Mot de passe changé pour la dernière fois</dt><dd id="change">{changed}</dd>
<dt>Machine allumée depuis</dt><dd>{uptime} min</dd></dl>
<p>Vous n'avez pas saisi ce mot de passe, et personne ne le connaît : le coffre le garde, la passerelle
l'a présenté pour vous. Déconnectez-vous d'Ostena : dans la minute, le coffre le change sur le serveur.
Reconnectez-vous et rouvrez cette page, l'heure ci-dessus aura changé.</p></html>"""


def admitted(header):
    """The account of an Authorization header whose password is right."""
    try:
        kind, value = header.split(" ", 1)
        name, password = base64.b64decode(value).decode().split(":", 1)
    except ValueError:
        return None
    if kind.lower() != "basic" or name not in ACCOUNTS:
        return None
    for line in SHADOW.read_text(encoding="ascii").splitlines():
        account, digest = line.split(":")[:2]
        if account == name and digest.startswith("$"):
            return name if hmac.compare_digest(crypt.crypt(password, digest), digest) else None
    return None


class Console(BaseHTTPRequestHandler):
    def do_GET(self):
        account = admitted(self.headers.get("Authorization", ""))
        if account:
            changed = datetime.datetime.fromtimestamp(SHADOW.stat().st_mtime, datetime.timezone.utc)
            uptime = int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0]) // 60)
            body = PAGE.format(account=html.escape(account), changed=f"{changed:%d/%m/%Y à %H:%M:%S} UTC", uptime=uptime)
            self.send_response(200)
        else:
            body = "Mot de passe refusé.\n"
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="srv-test"')
        data = body.encode()
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    os.umask(0o077)
    ThreadingHTTPServer(("0.0.0.0", 8080), Console).serve_forever()

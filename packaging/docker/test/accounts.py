#!/usr/bin/env python3
"""Test accounts of the test environment (compose.yaml, ADR-0027).

    accounts.py code <secret>          the TOTP code of now
    accounts.py page <people> <url>    the page of the accounts, on standard output

`<people>`: one line per account, tab separated: name, password, TOTP URI,
what it is for. The page computes the codes itself, so that ten accounts do
not need ten entries in a telephone. Tests only: it holds every secret.
"""

import base64
import hashlib
import hmac
import html
import struct
import subprocess
import sys
import time
from urllib.parse import parse_qs, urlsplit

SCRIPT = """
const key = (text) => {
  let bits = "";
  for (const c of text) bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0");
  return Uint8Array.from(bits.match(/.{8}/g), (b) => parseInt(b, 2));
};
async function code(secret, step) {
  const time = new DataView(new ArrayBuffer(8));
  time.setUint32(4, step);
  const k = await crypto.subtle.importKey("raw", key(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const mac = new DataView(await crypto.subtle.sign("HMAC", k, time.buffer));
  const at = mac.getUint8(19) & 15;
  return String((mac.getUint32(at) & 0x7fffffff) % 1e6).padStart(6, "0");
}
let shown = 0;
async function tick() {
  const now = Date.now() / 1000, step = Math.floor(now / 30);
  document.getElementById("reste").textContent = Math.ceil(30 - (now % 30));
  if (step === shown) return;
  shown = step;
  for (const cell of document.querySelectorAll("[data-secret]")) cell.textContent = await code(cell.dataset.secret, step);
}
document.addEventListener("click", (e) => {
  const cell = e.target.closest("code");
  if (cell) navigator.clipboard.writeText(cell.textContent).then(() => {
    cell.classList.add("copie");
    setTimeout(() => cell.classList.remove("copie"), 600);
  });
});
setInterval(tick, 500);
tick();
"""

STYLE = """
body { font: 15px system-ui, sans-serif; margin: 0 auto; max-width: 68rem; padding: 1.5rem; color: #222; }
td, th { text-align: left; padding: .6rem 1rem .6rem 0; border-bottom: 1px solid #ddd; vertical-align: top; }
code { font: 1rem ui-monospace, monospace; cursor: pointer; padding: .1rem .3rem; border-radius: 4px; background: #f3f0f0; }
code.copie { background: #cfe8d5; }
[data-secret] { font-size: 1.25rem; letter-spacing: .1em; }
svg { width: 11rem; height: 11rem; }
"""


def secret_of(uri):
    return parse_qs(urlsplit(uri).query)["secret"][0]


def code(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def qr(uri):
    drawn = subprocess.run(["qrencode", "-t", "SVG", "--inline", "--svg-path", "-m", "1", "-o", "-", uri],
                           check=True, stdout=subprocess.PIPE, text=True).stdout
    return drawn[drawn.index("<svg"):]


def page(people, url):
    rows = []
    with open(people, encoding="utf-8") as lines:
        for line in lines:
            name, password, uri, purpose = (html.escape(f) for f in line.rstrip("\n").split("\t"))
            uri = html.unescape(uri)
            rows.append(f'<tr><td><code>{name}</code></td><td>{purpose}</td><td><code>{password}</code></td>'
                        f'<td><code data-secret="{secret_of(uri)}">······</code></td>'
                        f"<td><details><summary>QR code</summary>{qr(uri)}</details></td></tr>")
    return (f'<!doctype html><html lang="fr"><meta charset="utf-8"><title>Comptes de test d\'Ostena</title>'
            f"<style>{STYLE}</style><h1>Comptes de test</h1>"
            f'<p>Portail : <a href="{html.escape(url)}">{html.escape(url)}</a>. Un clic sur une valeur la copie. '
            f'Un code ne sert qu\'une fois ; le prochain dans <span id="reste">30</span> s.</p>'
            f"<p>Pour être plusieurs personnes à la fois sur le même poste, ouvrez une fenêtre privée ou un autre "
            f"profil du navigateur par compte.</p>"
            f"<table><tr><th>Compte</th><th>Pour essayer</th><th>Mot de passe</th><th>Code</th><th>Téléphone</th></tr>"
            f"{''.join(rows)}</table><script>{SCRIPT}</script></html>")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "code":
        print(code(sys.argv[2]))
    elif len(sys.argv) == 4 and sys.argv[1] == "page":
        print(page(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)

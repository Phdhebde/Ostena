"""Resolves the download URL of a Microsoft update package from the
Microsoft Update Catalog, by its KB number and a title filter. Used to
find the URL to pin in lab/images.json; the file is still SHA-256 checked.

Usage: python3 catalog_url.py KB4103723 "Windows Server 2016 for x64"
"""

import json
import re
import sys
import urllib.parse
import urllib.request

BASE = "https://www.catalog.update.microsoft.com"


def get(url, data=None):
    req = urllib.request.Request(url, data=data, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def main():
    kb, title = sys.argv[1], sys.argv[2]
    page = get(f"{BASE}/Search.aspx?q={urllib.parse.quote(kb)}")
    found = []
    for m in re.finditer(r"id='([0-9a-f-]{36})_link'[^>]*>\s*([^<]+?)\s*<", page):
        guid, name = m.group(1), m.group(2)
        print(f"catalog: {guid} {name}", file=sys.stderr)
        if title.lower() in name.lower():
            found.append(guid)
    if not found:
        sys.exit(f"{kb}: no update titled '{title}'")
    ids = json.dumps([{"size": 0, "languages": "", "uidInfo": found[0], "updateID": found[0]}])
    dialog = get(f"{BASE}/DownloadDialog.aspx", urllib.parse.urlencode({"updateIDs": ids}).encode())
    urls = re.findall(r"\.url = '([^']+)'", dialog)
    if not urls:
        sys.exit(f"{kb}: no download URL")
    for u in urls:
        print(u)


main()

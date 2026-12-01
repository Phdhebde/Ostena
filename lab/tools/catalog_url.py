"""Resolves the download URL of a Microsoft update package from the
Microsoft Update Catalog: the newest full package (not a delta) whose
title contains a filter, among the results of a search. Used to find the
URL to pin in lab/images.json; the file is still SHA-256 checked.

Usage: python3 catalog_url.py <search> <title filter>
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
    query, title = sys.argv[1], sys.argv[2]
    page = get(f"{BASE}/Search.aspx?q={urllib.parse.quote(query)}")
    found = []
    for m in re.finditer(r"id='([0-9a-f-]{36})_link'[^>]*>\s*([^<]+?)\s*<", page):
        guid, name = m.group(1), m.group(2)
        d = re.search(re.escape(guid) + r'_C4_R\d+"?[^>]*>\s*([0-9/]+)', page)
        date = d.group(1) if d else "?"
        print(f"catalog: {guid} {date} {name}", file=sys.stderr)
        if title.lower() in name.lower() and "delta" not in name.lower() and d:
            month, day, year = (int(x) for x in date.split("/"))
            found.append(((year, month, day), guid, name))
    if not found:
        sys.exit(f"{query}: no full package titled '{title}'")
    found.sort(reverse=True)
    _, guid, name = found[0]
    print(f"catalog: chosen {name}", file=sys.stderr)
    ids = json.dumps([{"size": 0, "languages": "", "uidInfo": guid, "updateID": guid}])
    dialog = get(f"{BASE}/DownloadDialog.aspx", urllib.parse.urlencode({"updateIDs": ids}).encode())
    urls = re.findall(r"\.url = '([^']+)'", dialog)
    if not urls:
        sys.exit(f"{query}: no download URL")
    for u in urls:
        print(u)


main()

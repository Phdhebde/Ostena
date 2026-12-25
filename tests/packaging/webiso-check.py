#!/usr/bin/env python3
"""Asks the installed isolated browser service for a session, as the agent
does (ADR-0013). Test tool only: run by tests/packaging/webiso-service.sh
under the account of the agent.

  webiso-check.py page     a browser, whose only way out is our socket
  webiso-check.py memory   a page that takes all the memory ends its session
  webiso-check.py refused  no answer (another account)
"""

import json
import os
import socket
import struct
import sys

SERVICE = "/run/ostena-webiso/browser.sock"
WAY_OUT = "/run/ostena-egress/check.sock"


class Session:
    def __init__(self) -> None:
        self.stream = socket.socket(socket.AF_UNIX)
        self.stream.settimeout(30)
        self.stream.connect(SERVICE)
        self.rest = b""
        self.number = 0

    def open(self) -> dict:
        asked = {
            "version": 1,
            "origins": ["https://app.check.example"],
            "pins": [],
            "authorities": [],
            "tls12": False,
            "egress": WAY_OUT,
            "width": 800,
            "height": 600,
        }
        body = json.dumps(asked).encode()
        self.stream.sendall(struct.pack(">I", len(body)) + body)
        size = struct.unpack(">I", self.exactly(4))[0]
        return json.loads(self.exactly(size))

    def exactly(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            more = self.stream.recv(size - len(data))
            if not more:
                raise EOFError("closed by the service")
            data += more
        return data

    def send(self, method: str, params: dict | None = None, session: str | None = None) -> int:
        self.number += 1
        message = {"id": self.number, "method": method, "params": params or {}}
        if session is not None:
            message["sessionId"] = session
        self.stream.sendall(json.dumps(message).encode() + b"\0")
        return self.number

    def message(self) -> dict:
        while True:
            one, zero, rest = self.rest.partition(b"\0")
            if zero:
                self.rest = rest
                if one:
                    return json.loads(one)
                continue
            more = self.stream.recv(65536)
            if not more:
                raise EOFError("closed by the service")
            self.rest += more

    def call(self, method: str, params: dict | None = None, session: str | None = None) -> dict:
        number = self.send(method, params, session)
        while True:
            message = self.message()
            if message.get("id") == number:
                if "error" in message:
                    raise RuntimeError(f"{method}: {message['error']}")
                return message["result"]
            if message.get("method") == "Ostena.ended":
                raise RuntimeError(f"{method}: {message}")

    def page(self) -> str:
        for target in self.call("Target.getTargets")["targetInfos"]:
            if target["type"] == "page":
                asked = {"targetId": target["targetId"], "flatten": True}
                return self.call("Target.attachToTarget", asked)["sessionId"]
        raise RuntimeError("no page")


def main(what: str) -> None:
    session = Session()
    if what == "refused":
        try:
            answer = session.open()
        except (EOFError, OSError):
            print("refused, without an answer")
            return
        raise SystemExit(f"another account was served: {answer}")
    if os.path.exists(WAY_OUT):
        os.unlink(WAY_OUT)
    way_out = socket.socket(socket.AF_UNIX)
    way_out.bind(WAY_OUT)
    os.chmod(WAY_OUT, 0o666)
    way_out.listen(16)
    way_out.settimeout(30)
    try:
        answer = session.open()
        print(answer)
        if "started" not in answer:
            raise SystemExit("no browser")
        page = session.page()
        if what == "page":
            session.send("Page.navigate", {"url": "https://app.check.example/"}, page)
            while True:
                client, _ = way_out.accept()
                asked = client.recv(4096).split(b"\r\n")[0].decode()
                client.close()
                print(asked)
                if asked == "CONNECT app.check.example:443 HTTP/1.1":
                    return
        # A tenth of the bound more each time, touched, never given back.
        script = "globalThis.kept = []; for (;;) { kept.push(new Uint8Array(5e7).fill(1)); }"
        session.send("Runtime.evaluate", {"expression": script}, page)
        while True:
            message = session.message()
            if message.get("method") == "Ostena.ended":
                print(message)
                if message["params"]["cause"] != "memory":
                    raise SystemExit("ended for another reason")
                return
    finally:
        way_out.close()
        os.unlink(WAY_OUT)


main(sys.argv[1])

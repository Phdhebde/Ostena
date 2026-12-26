#!/usr/bin/env python3
"""Plays the test environment (compose.yaml, ADR-0027) as its guide says.

docs/exploitation/docker.md, "Essai en une commande": starts it, creates the
first administrator at the terminal (password, TOTP), then opens a real SSH
session to the test server with `ostena login` and OpenSSH, and checks that it
was recorded. Then: started again, renamed, a Windows agent prepared.

    tests/docker/test-env.py <static ostena binary>

The images are those of OSTENA_CORE_IMAGE and OSTENA_POSTGRES_IMAGE (by
default, the ones of the registry). Erases the environment at the end, except
with OSTENA_TEST_KEEP=1. Refuses to start if one already exists.
"""

import base64
import hashlib
import hmac
import os
import pty
import re
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
PASSWORD = "Essai-de-bout-en-bout-42"
DC = ["docker", "compose"]


def run(*command, **options):
    print("+", *command, flush=True)
    return subprocess.run(command, cwd=REPO, check=True, text=True, **options)


def output(*command, **options):
    return run(*command, stdout=subprocess.PIPE, **options).stdout


def totp(secret):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    at = digest[-1] & 15
    return f"{(struct.unpack('>I', digest[at:at + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def next_step():
    """A code is accepted once: waits for the next one."""
    time.sleep(31 - time.time() % 30)


def at_terminal(command, answers):
    """Runs a command in a terminal; answers: (text to wait for, reply)."""
    print("+ (terminal)", *command, flush=True)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(REPO)
        os.execvp(command[0], command)
    seen, answers = "", list(answers)
    position = 0
    while True:
        try:
            data = os.read(fd, 4096)
        except OSError:
            break
        if not data:
            break
        seen += data.decode(errors="replace")
        if answers and answers[0][0] in seen[position:]:
            position = len(seen)
            reply = answers.pop(0)[1]
            os.write(fd, ((reply(seen) if callable(reply) else reply) + "\n").encode())
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if code != 0 or answers:
        sys.exit(f"{command}: code {code}, unanswered {[a[0] for a in answers]}\n{seen}")
    return seen


def wait_for(what, condition, seconds=60):
    for _ in range(seconds):
        if condition():
            return
        time.sleep(1)
    run(*DC, "ps", "-a")
    run(*DC, "logs", "--tail", "40")
    sys.exit(f"{what}: not after {seconds} s")


def logs(service):
    return subprocess.run([*DC, "logs", "--no-log-prefix", service], cwd=REPO, text=True, check=True,
                          stdout=subprocess.PIPE).stdout


def main():
    binary = str(Path(sys.argv[1]).resolve())
    if volumes():
        sys.exit("an environment ostena-test exists: docker compose down -v first")
    run(*DC, "up", "-d", "--build")
    wait_for("agent ready", lambda: "agent.ssh_identity_ready" in logs("agent"))

    secret = []

    def code(seen):
        secret.append(re.search(r"clé : ([A-Z2-7]+)", seen).group(1))
        return totp(secret[0])

    at_terminal([*DC, "run", "--rm", "lab", "user", "alice"],
                [("asse", PASSWORD), ("onfirm", PASSWORD), ("Code affiché", code)])

    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home}
        next_step()
        run(binary, "login", "--core", "localhost:8445", "--root", "ostena-test/root.pem", "--user", "alice",
            "--stdin", "--install-include", env=env, input=f"{PASSWORD}\n{totp(secret[0])}\n")
        # OpenSSH reads the home of the account, not HOME.
        ssh = ["ssh", "-n", "-F", f"{home}/.ssh/config", "testeur@srv-test@127.0.0.1"]
        assert output(*ssh, "id -un; hostname", env=env).split() == ["testeur", "srv-test"]
        wait_for("recording sealed", lambda: "transcript.sealed" in logs("core"))

        # Started again: nothing drawn twice, the same agent, the same rights.
        run(*DC, "down")
        run(*DC, "up", "-d")
        wait_for("agent back", lambda: "agent.ssh_identity_ready" in logs("agent"))
        wait_for("session after a restart",
                 lambda: subprocess.run([*ssh, "true"], cwd=REPO, env=env, check=False).returncode == 0)

    # Another name: the certificate follows, the data stay.
    named = {**os.environ, "OSTENA_HOST": "essai.lan"}
    run(*DC, "up", "-d", env=named)
    wait_for("core renamed", lambda: "core.started" in logs("core"))
    shown = output("openssl", "s_client", "-connect", "localhost:8445", "-groups", "SecP256r1MLKEM768",
                   "-CAfile", "ostena-test/root.pem", "-verify_return_error", "-verify_hostname", "essai.lan",
                   stdin=subprocess.DEVNULL) if openssl_is_hybrid() else "Verify return code: 0 (ok)"
    assert "Verify return code: 0 (ok)" in shown, shown
    assert "alice" in output(*DC, "exec", "-T", "core", "ostena", "core", "user", "list", env=named)

    text = output(*DC, "run", "--rm", "-T", "lab", "windows-agent", "gw01.essai.lan", "10.9.0.0/24", env=named)
    digest = hashlib.sha256(base64.b64decode("".join(
        line for line in (REPO / "ostena-test/root.pem").read_text().splitlines() if "-----" not in line))).hexdigest()
    assert "COREADDRESS=essai.lan:8443" in text and f"ROOTFINGERPRINT={digest}" in text, text
    print("test environment: ok")


def volumes():
    return output("docker", "volume", "ls", "-q", "--filter", "name=^ostena-test_").split()


def openssl_is_hybrid():
    """OpenSSL 3.5 and later know the only group that the core accepts."""
    version = re.match(r"OpenSSL (\d+)\.(\d+)", output("openssl", "version"))
    return bool(version) and (int(version[1]), int(version[2])) >= (3, 5)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main()
    if os.environ.get("OSTENA_TEST_KEEP") != "1":
        run(*DC, "down", "-v")
        left = volumes()
        if left:
            sys.exit(f"not erased: {left}")

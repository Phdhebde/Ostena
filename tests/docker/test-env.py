#!/usr/bin/env python3
"""Plays the test environment (compose.yaml, ADR-0027) as its guide says.

docs/exploitation/docker.md, "Essai en une commande": starts it, opens every
web application in a browser with the test accounts (web-apps.mjs), creates an
administrator at the terminal (password, TOTP), then opens a real SSH session
to the test server with `ostena login` and OpenSSH, and checks that it was
recorded; another with a certificate of the vault, sealed then opened. Then: an agent of this machine, outside Docker, joins the core;
started again; renamed.

    tests/docker/test-env.py <static ostena binary> [folder of the screenshots]

The images are those of OSTENA_CORE_IMAGE and OSTENA_POSTGRES_IMAGE (by
default, the ones of the registry). The browser is the Playwright of
portal/e2e (see web-apps.mjs). Erases the environment at the end, except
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
    wait_for("vault ready", lambda: "Coffre prêt" in logs("provision-vault"))

    run("node", "tests/docker/web-apps.mjs", *sys.argv[2:])

    secret = []

    def code(seen):
        secret.append(re.search(r"clé : ([A-Z2-7]+)", seen).group(1))
        return totp(secret[0])

    at_terminal([*DC, "run", "--rm", "lab", "user", "nadia"],
                [("asse", PASSWORD), ("onfirm", PASSWORD), ("Code affiché", code)])

    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "HOME": home}
        next_step()
        run(binary, "login", "--core", "localhost:8445", "--root", "ostena-test/root.pem", "--user", "nadia",
            "--stdin", "--install-include", env=env, input=f"{PASSWORD}\n{totp(secret[0])}\n")
        # OpenSSH reads the home of the account, not HOME.
        ssh = ["ssh", "-n", "-F", f"{home}/.ssh/config", "testeur@srv-test@127.0.0.1"]
        assert output(*ssh, "id -un; hostname", env=env).split() == ["testeur", "srv-test"]
        # The same server with a certificate of the vault, sealed then opened.
        by_vault = [*ssh[:-1], "exploit@srv-test@127.0.0.1", "id -un"]
        assert output(*by_vault, env=env).strip() == "exploit"
        run(*DC, "exec", "-T", "vault", "ostena", "vault", "seal")
        assert subprocess.run(by_vault, cwd=REPO, env=env, check=False).returncode != 0
        run(*DC, "exec", "-T", "vault", "test-lab", "unseal")
        wait_for("session once the vault is open",
                 lambda: subprocess.run(by_vault, cwd=REPO, env=env, check=False).returncode == 0)
        wait_for("recording sealed", lambda: "transcript.sealed" in logs("core"))

        outside_agent(binary, Path(home))

        # Started again: nothing drawn twice, the same agent, the same rights.
        run(*DC, "down")
        run(*DC, "up", "-d")
        wait_for("agent back", lambda: "agent.ssh_identity_ready" in logs("agent"))
        wait_for("session after a restart",
                 lambda: subprocess.run([*ssh, "true"], cwd=REPO, env=env, check=False).returncode == 0)
        wait_for("session by the vault after a restart",
                 lambda: subprocess.run(by_vault, cwd=REPO, env=env, check=False).returncode == 0)

    # Another name: the certificate follows, the data stay.
    named = {**os.environ, "OSTENA_HOST": "essai.lan"}
    run(*DC, "up", "-d", env=named)
    wait_for("core renamed", lambda: "core.started" in logs("core"))
    shown = output("openssl", "s_client", "-connect", "localhost:8445", "-groups", "SecP256r1MLKEM768",
                   "-CAfile", "ostena-test/root.pem", "-verify_return_error", "-verify_hostname", "essai.lan",
                   stdin=subprocess.DEVNULL) if openssl_is_hybrid() else "Verify return code: 0 (ok)"
    assert "Verify return code: 0 (ok)" in shown, shown
    assert "nadia" in output(*DC, "exec", "-T", "core", "ostena", "core", "user", "list", env=named)

    print("test environment: ok")


def outside_agent(binary, folder):
    """An agent installed on this machine joins as localhost, with a token."""
    group = "6f1c7a52-3f0e-4d0b-9a55-0c6f6f2f4a11"
    core = [*DC, "exec", "-T", "core", "ostena", "core"]
    run(*core, "group", "add", "mon-poste", "--id", group)
    (folder / "jeton.txt").write_text(output(*core, "agent", "token", "--group", group, "--out", "-"))
    (folder / "jeton.txt").chmod(0o600)
    (folder / "run").mkdir(mode=0o700)
    config = folder / "agent.toml"
    config.write_text(f"""mode = "development"
[agent]
gateway_group = "{group}"
core_address = "localhost:8443"
enrollment_address = "localhost:8444"
tls_certificate = "{folder}/agent.crt"
tls_private_key = "{folder}/agent.key"
tls_core_ca = "{REPO}/ostena-test/root.pem"
replay_journal = "{folder}/replay.journal"
control_endpoint = "{folder}/run/agent.sock"
[[agent.scope.allow]]
networks = ["192.0.2.0/24"]
ports = ["22"]
""")
    # The core opens the enrolment listener a few seconds after the token.
    wait_for("agent enrolled", lambda: subprocess.run(
        [binary, "agent", "enroll", "--timeout", "5", "--config", config, "--token-file", folder / "jeton.txt"],
        check=False).returncode == 0, 6)
    with open(folder / "agent.log", "w+") as log:
        agent = subprocess.Popen([binary, "agent", "run", "--config", config], stdout=log, stderr=log)
        try:
            wait_for("agent of this machine connected",
                     lambda: "agent.core_connected" in (folder / "agent.log").read_text())
        finally:
            agent.terminate()
            agent.wait()


def volumes():
    return output("docker", "volume", "ls", "-q", "--filter", "name=^ostena-test_").split()


def openssl_is_hybrid():
    """OpenSSL 3.5 and later know the only group that the core accepts."""
    version = re.match(r"OpenSSL (\d+)\.(\d+)", output("openssl", "version"))
    return bool(version) and (int(version[1]), int(version[2])) >= (3, 5)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit(__doc__)
    main()
    if os.environ.get("OSTENA_TEST_KEEP") != "1":
        run(*DC, "down", "-v")
        left = volumes()
        if left:
            sys.exit(f"not erased: {left}")

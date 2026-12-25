// The appliance (ADR-0050) in a virtual machine with Secure Boot (OVMF) and a
// software TPM 2.0, by its serial line, as a person at its screen would do:
//
//   node tests/packaging/appliance.mjs <medium.img> <signed bundle .tar> <signed bundle of the next version .tar> <key directory> <work directory>
//
// 1. installs it from the medium, timed;
// 2. starts it: the recovery key is asked once, then the TPM opens the disk;
// 3. looks at what is hardened;
// 4. plays the blocks of docs/guide-installation.md that concern the node and
//    the ceremony, up to the agent: the core and the agent run confined;
// 5. plays the update to the next version, then the way back, each followed by
//    a restart on the boot file that the machine signed; nothing is lost;
// 6. attacks: root cannot ask the TPM for the key again, a modified boot file
//    does not start, another TPM opens nothing.
//
// Needs qemu-system-x86_64, OVMF, swtpm, mtools, e2fsprogs. Never part of the
// product.
import { execFileSync, spawn } from "node:child_process";
import { connect } from "node:net";
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { totp } from "../../portal/e2e/tests/totp.mjs";

const [medium, bundle, following, keys, work] = process.argv.slice(2);
if (!work) {
  console.error("usage: appliance.mjs <medium.img> <bundle.tar> <next bundle.tar> <key directory> <work directory>");
  process.exit(2);
}
const repo = join(dirname(fileURLToPath(import.meta.url)), "../..");
const OVMF = process.env.OVMF ?? "/usr/share/OVMF";
const KVM = existsSync("/dev/kvm");
const SLOW = KVM ? 1 : 12;
const PASSWORD = "console de l'appliance 42";
const NODE = "bastion.exemple.lan";
const LIMIT_SECS = 30 * 60;
// The SSH of the agent, that the firewall lets in, and a port it does not.
const OPEN = { port: 2222, host: 42222 };
const SHUT = { port: 9999, host: 49999 };

mkdirSync(work, { recursive: true });
const disk = join(work, "disk.img");
const vars = join(work, "vars.fd");
const transfer = join(work, "transfer.img");
const log = join(work, "serial.log");

const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const steps = [];
function done(what, since) {
  const seconds = (Date.now() - since) / 1000;
  steps.push([what, seconds]);
  console.log(`ok: ${what} (${seconds.toFixed(0)} s)`);
}
const failures = [];
function check(condition, what) {
  if (!condition) {
    failures.push(what);
  }
  console.log(`${condition ? "ok" : "::error::appliance"}: ${what}`);
}

/** One start of the machine. */
class Machine {
  constructor(name, { medium: stick, tpm = "tpm" } = {}) {
    this.name = name;
    this.seen = "";
    const state = join(work, tpm);
    mkdirSync(state, { recursive: true });
    const socket = join(work, `${tpm}.sock`);
    rmSync(socket, { force: true });
    this.tpm = spawn("swtpm", ["socket", "--tpm2", "--tpmstate", `dir=${state}`, "--ctrl", `type=unixio,path=${socket}`, "--terminate"], { stdio: "inherit" });
    const drive = (id, file, more = "") => ["-drive", `if=none,id=${id},format=raw,file=${file}${more}`];
    this.start = async () => {
      while (!existsSync(socket)) {
        await sleep(50);
      }
      this.qemu = spawn(
        "qemu-system-x86_64",
        [
          ...["-machine", `q35,smm=on,accel=${KVM ? "kvm" : "tcg"}`, "-cpu", KVM ? "host" : "max", "-m", "3072", "-smp", "2"],
          ...["-global", "driver=cfi.pflash01,property=secure,value=on"],
          ...["-drive", `if=pflash,format=raw,unit=0,readonly=on,file=${OVMF}/OVMF_CODE_4M.secboot.fd`],
          ...["-drive", `if=pflash,format=raw,unit=1,file=${vars}`],
          ...["-chardev", `socket,id=tpm,path=${socket}`, "-tpmdev", "emulator,id=tpm0,chardev=tpm", "-device", "tpm-tis,tpmdev=tpm0"],
          ...drive("disk", disk, ",cache=unsafe,discard=unmap"),
          ...["-device", "virtio-blk-pci,drive=disk,bootindex=2"],
          ...["-device", "qemu-xhci"],
          ...(stick ? [...drive("stick", stick, ",readonly=on"), "-device", "usb-storage,drive=stick,bootindex=1"] : []),
          ...(existsSync(transfer) && !stick ? [...drive("transfer", transfer), "-device", "usb-storage,drive=transfer"] : []),
          // The machine reaches nothing; two of its ports are reached.
          ...["-nic", `user,model=virtio-net-pci,restrict=on,hostfwd=tcp:127.0.0.1:${OPEN.host}-:${OPEN.port},hostfwd=tcp:127.0.0.1:${SHUT.host}-:${SHUT.port}`],
          // A restart ends this process: the next one is another start.
          ...["-no-reboot", "-display", "none", "-serial", "stdio", "-monitor", "none"],
        ],
        { stdio: ["pipe", "pipe", "inherit"] },
      );
      this.over = new Promise((ended) => this.qemu.on("exit", ended));
      this.qemu.on("exit", () => (this.gone = true));
      this.qemu.stdout.on("data", (data) => {
        const text = data.toString("latin1");
        appendFileSync(log, data);
        this.seen += text;
      });
    };
  }

  /** Waits for `pattern` in what was not read yet, and reads up to it. */
  async until(pattern, seconds = 120) {
    const since = Date.now();
    for (;;) {
      const found = pattern.exec(this.seen);
      if (found) {
        this.seen = this.seen.slice(found.index + found[0].length);
        return found;
      }
      const refused = /ERREUR : /.test(this.seen);
      if (this.gone || refused || Date.now() - since > seconds * 1000 * SLOW) {
        const tail = this.seen.slice(-3000).replaceAll("\r", "");
        throw new Error(`${this.name}: ${this.gone ? "stopped" : refused ? "refused" : "nothing"} before ${pattern}:\n${tail}`);
      }
      await sleep(30);
    }
  }

  type(line) {
    this.qemu.stdin.write(`${line}\r`);
  }

  async answer(pattern, line, seconds) {
    const found = await this.until(pattern, seconds);
    this.type(line);
    return found;
  }

  async stopped(seconds = 120) {
    const late = sleep(seconds * 1000 * SLOW).then(() => "late");
    if ((await Promise.race([this.over, late])) === "late") {
      throw new Error(`${this.name}: does not stop`);
    }
  }

  async kill() {
    this.qemu?.kill("SIGKILL");
    this.tpm.kill("SIGKILL");
    await this.over;
  }

  async login() {
    await this.answer(/login: /, "admin", 180);
    await this.answer(/Password: /, PASSWORD);
    await this.until(/Choix : /);
  }

  /** The intervention shell of the menu. */
  async intervention() {
    this.type("7");
    await this.answer(/password for admin: /, PASSWORD);
    await this.until(/Shell root[^\n]*\n/);
    this.type("set +o emacs +o vi; stty -echo cols 500; PS1=; PS2=; PROMPT_COMMAND=; echo re''ady");
    await this.until(/ready\r?\n/);
  }

  /** What a command prints, in that shell; fails if it fails. */
  async sh(command, seconds = 120) {
    this.type(`{ ${command}\n} 2>&1; echo "@@end $?"`);
    const [text, status] = await this.reply(seconds);
    if (status !== 0) {
      throw new Error(`${this.name}: ${command}: status ${status}\n${text}`);
    }
    return text;
  }

  async reply(seconds) {
    const since = Date.now();
    for (;;) {
      const found = /@@end (\d+)\r?\n/.exec(this.seen);
      if (found) {
        const text = this.seen.slice(0, found.index).replaceAll("\r", "").replace(/\x1b\[[?0-9;]*[A-Za-z]/g, "");
        this.seen = this.seen.slice(found.index + found[0].length);
        return [text, Number(found[1])];
      }
      if (this.gone || Date.now() - since > seconds * 1000 * SLOW) {
        throw new Error(`${this.name}: no answer:\n${this.seen.slice(-3000)}`);
      }
      await sleep(30);
    }
  }
}

let machine;
async function boot(name, options) {
  appendFileSync(log, `\n\n######## ${name}\n`);
  machine = new Machine(name, options);
  await machine.start();
  return machine;
}

// The label of an unlocked disk, asked on every console.
const ASKS_KEY = /(passphrase|recovery key)[^\n]*disk[^\n]*:/i;

/** The blocks of the guide, by name. */
function blocks(kind = "aio") {
  const guide = readFileSync(join(repo, "docs/guide-installation.md"), "utf8");
  const found = new Map();
  for (const [, id, text] of guide.matchAll(new RegExp(`^<!-- ${kind}: [a-z]+ ([a-z0-9-]+) -->\n\`\`\`bash\n([\\s\\S]*?)^\`\`\`$`, "gm"))) {
    found.set(id, text);
  }
  return found;
}

async function install() {
  execFileSync("truncate", ["-s", "44G", disk]);
  copyFileSync(join(OVMF, "OVMF_VARS_4M.fd"), vars);
  const since = Date.now();
  const m = await boot("installation", { medium });
  await m.answer(/Appuyez sur Entr[^\n]*\. /, "", 240);
  await m.answer(/Clavier [^\n]*: /, "fr");
  await m.answer(/Disque [^\n]*: /, "/dev/vda");
  await m.answer(/Nom DNS [^\n]*: /, NODE);
  await m.answer(/Mot de passe [^\n]*: /, PASSWORD);
  await m.answer(/Encore une fois : /, PASSWORD);
  await m.answer(/Tapez EFFACER [^\n]*: /, "EFFACER");
  const [recovery] = await m.until(/([cbdefghijklnrtuv]{8}-){7}[cbdefghijklnrtuv]{8}/, 600);
  await m.answer(/Tapez-la [^\n]*: /, recovery);
  await m.answer(/pour red[^\n]*marrer\./, "", 120);
  await m.stopped();
  await m.kill();
  done("installation from the medium", since);
  return { recovery, since };
}

async function first(recovery, installed) {
  const since = Date.now();
  let m = await boot("first start");
  await m.answer(ASKS_KEY, recovery, 180);
  await m.login();
  done("first start, with the recovery key", since);

  m.type("1");
  const [state] = await m.until(/[\s\S]*?Choix : /);
  for (const line of [/marrage s[^\n]*curis[^\n]* actif/, /TPM +associ[^\n]* au disque/, /apparmor +active/, /auditd +active/, /nftables +active/]) {
    check(line.test(state), `state of the console: ${line}`);
  }
  m.type("8");
  await m.answer(/password for admin: /, PASSWORD);
  await m.stopped();
  await m.kill();

  const again = Date.now();
  m = await boot("second start");
  await m.login();
  check(!ASKS_KEY.test(readFileSync(log, "latin1").split("######## second start")[1]), "the TPM opens the disk alone");
  done("second start, alone", again);
  const minutes = (Date.now() - installed) / 60_000;
  check(minutes * 60 < LIMIT_SECS * SLOW, `installed in ${minutes.toFixed(1)} min`);
}

async function hardened(m) {
  await m.intervention();
  const failed = await m.sh("systemctl --failed --no-legend --plain; true");
  check(failed.trim() === "", `no failed unit: ${failed}`);
  const mounts = await m.sh("findmnt -rno TARGET,OPTIONS");
  for (const [path, options] of [
    ["/var", ["nodev", "nosuid"]],
    ["/var/log", ["nodev", "nosuid", "noexec"]],
    ["/var/log/audit", ["nodev", "nosuid", "noexec"]],
    ["/home", ["nodev", "nosuid", "noexec"]],
    ["/tmp", ["nodev", "nosuid", "noexec"]],
    ["/efi", ["nodev", "nosuid", "noexec"]],
  ]) {
    const line = mounts.split("\n").find((l) => l.startsWith(`${path} `)) ?? "";
    check(options.every((o) => line.includes(o)), `${path} is mounted ${options}`);
  }
  const open = await m.sh("find / /home /var /var/log /var/log/audit -xdev \\( -type d -perm -0002 ! -perm -1000 -o -type f -perm -0002 -o -nouser -o -nogroup \\) -print");
  check(open.trim() === "", `nobody else writes in the system: ${open}`);
  const settings = readFileSync(join(repo, "packaging/appliance/files/usr/lib/sysctl.d/99-z-ostena-appliance.conf"), "utf8");
  for (const line of settings.split("\n").filter((l) => /^[a-z]/.test(l))) {
    const [key, value] = line.split(" = ");
    // Of every interface, for a setting of all.
    const actual = (await m.sh(`cat /proc/sys/${key.replaceAll(".", "/")} | sort -u`)).trim();
    check(actual === value, `${key} = ${value}: ${actual}`);
  }
  check((await m.sh("cat /sys/kernel/security/lockdown")).includes("[integrity]"), "the kernel is locked down");
  check((await m.sh("ss -Hltnu")).split("\n").filter((l) => l && !/127\.0\.0|\[::1\]|%lo|:68 /.test(l)).length === 0, "nothing listens");
  check((await m.sh("getent shadow root | cut -d: -f2")).startsWith("!") || (await m.sh("getent shadow root | cut -d: -f2")).startsWith("*"), "root has no password");
  check((await m.sh("ls /usr/bin/python3 /usr/sbin/sshd /usr/bin/node /usr/bin/dracut 2>/dev/null; true")).trim() === "", "no Python, sshd, Node or dracut");
  // The key of the disk, asked again by root of the real system.
  const [, status] = await (async () => {
    m.type("{ systemd-cryptsetup attach again /dev/disk/by-partlabel/ostena-crypt - tpm2-device=auto,headless=1 || /lib/systemd/systemd-cryptsetup attach again /dev/disk/by-partlabel/ostena-crypt - tpm2-device=auto,headless=1\n} 2>&1; echo \"@@end $?\"");
    return m.reply(120);
  })();
  check(status !== 0, "root cannot ask the TPM for the key of the disk again");
  check((await m.sh("cryptsetup luksDump /dev/disk/by-partlabel/ostena-crypt | grep -c systemd-tpm2")).trim() === "1", "one key of the TPM");
  check((await m.sh("test ! -e /etc/ostena/appliance/enroll.key && echo gone")).trim() === "gone", "the key of the installation is gone");
  await m.sh("ausearch -k intervention -i | grep -q systemd-cryptsetup");
  console.log("ok: auditd has the commands of the intervention");
}

const DENIED = "ausearch -m AVC -i 2>/dev/null | grep DENIED; true";

async function guide(m) {
  const since = Date.now();
  await m.sh("modprobe usb-storage; for i in $(seq 50); do test -b /dev/disk/by-label/TRANSFERT && break; sleep 0.2; done; mkdir -p /mnt/t && mount /dev/disk/by-label/TRANSFERT /mnt/t && cp /mnt/t/ostena-bundle* /mnt/t/publication.pub /root/ && cp -r /mnt/t/blocks /root/", 300);
  const out = {};
  const input = {
    cle: () => `${readFileSync(join(keys, "fingerprint"), "utf8").trim()}\n`,
    issuing: () => out.racine.split("\n").filter((l) => /positaire [12] :/.test(l)).map((l) => `${l.replace(/.*: /, "")}\n`).join("") + "\n",
    certificats: () => `${/SHA-256 du certificat racine : (.*)/.exec(out.racine)[1]}\n`,
    administrateur: () => "installation de l'appliance\n",
    totp: () => `${totp(/^ *cl[^ ]* : (.*)$/m.exec(out.administrateur)[1].replaceAll(" ", ""), 0)}\n`,
  };
  input.serveur = input.issuing;
  for (const id of ORDER) {
    const text = input[id]?.() ?? "";
    await m.sh(`cat > /root/input <<'@@'\n${text}@@`);
    if (id === "racine") {
      await m.sh("ln -s /opt/ostena-bundle/debs /root/debs");
    }
    out[id] = await m.sh(`bash -euo pipefail /root/blocks/${id} < /root/input`, 300);
    console.log(`ok: guide, ${id}`);
  }
  await m.sh("rm -f /root/input");
  await sleep(5000);
  const states = await m.sh("systemctl is-active ostena-core ostena-agent postgresql@16-main; ostena agent status");
  check(states.split("\n").slice(0, 3).every((s) => s === "active") && /connect/.test(states), `the core and the agent run:\n${states}`);
  const confined = await m.sh("cat /proc/$(systemctl show -P MainPID ostena-core)/attr/current /proc/$(systemctl show -P MainPID ostena-agent)/attr/current");
  check(confined.includes("ostena-core (enforce)") && confined.includes("ostena-agent (enforce)"), `both are confined: ${confined}`);
  const denied = await m.sh(DENIED);
  check(denied.trim() === "", `AppArmor refused nothing they need: ${denied}`);
  done("guide of installation, up to the agent", since);
}

const ORDER = ["variables", "cle", "postgresql", "cles", "racine", "issuing", "serveur", "certificats", "credentials", "configuration", "base", "demarrage", "administrateur", "totp", "agent"];

function carry() {
  const folder = join(work, "transfer");
  rmSync(folder, { recursive: true, force: true });
  mkdirSync(join(folder, "blocks"), { recursive: true });
  const all = blocks();
  for (const id of ORDER) {
    writeFileSync(join(folder, "blocks", id), all.get(id));
  }
  mkdirSync(join(folder, "next"));
  for (const [id, text] of [...blocks("maj"), ...blocks("maj-retour")]) {
    writeFileSync(join(folder, "next", `block-${id}`), text);
  }
  for (const [tar, to] of [[bundle, "."], [following, "next"]]) {
    for (const suffix of ["tar", "tar.sha256", "update", "manifest", "manifest.sig"]) {
      const file = tar.replace(/tar$/, suffix);
      copyFileSync(file, join(folder, to, basename(file)));
    }
  }
  copyFileSync(join(keys, "publication.pub"), join(folder, "publication.pub"));
  execFileSync("truncate", ["-s", "1500M", transfer]);
  execFileSync("mkfs.ext4", ["-q", "-F", "-L", "TRANSFERT", "-d", folder, transfer]);
}

const UP = "for i in $(seq 60); do ostena agent status 2>/dev/null | grep -q '^Core : connect' && break; sleep 1; done; ostena agent status | grep '^Core : connect'; systemctl is-active ostena-core ostena-agent postgresql@16-main";
const BOOT_FILE = "sbverify --list /efi/EFI/Linux/ostena.efi > /dev/null && cat /etc/ostena/appliance/secure-boot/installed";

/** A restart, and what must be back after it. */
async function restarted(m, name) {
  const since = Date.now();
  m.type("systemctl reboot");
  await m.stopped(400);
  await m.kill();
  const next = await boot(name);
  await next.login();
  await next.intervention();
  await next.sh(UP, 300);
  const failed = await next.sh("systemctl --failed --no-legend --plain; true");
  check(failed.trim() === "", `${name}: no failed unit: ${failed}`);
  done(`${name}, services back`, since);
  return next;
}

/** The accounts, and the state of the chain of audit. */
async function kept(m, when) {
  const users = await m.sh("cd / && runuser -u ostena_core -- ostena core user list");
  const chain = await m.sh("cd / && install -m 0644 /root/transfert/audit.pub /run/audit.pub && { runuser -u ostena_core -- ostena core audit verify --key /run/audit.pub || [ $? -eq 2 ]; }");
  check(/(^|\D)0 erreur/.test(chain), `${when}: the chain of audit is whole: ${chain}`);
  return users;
}

/** The blocks of the guide « Mise à jour », then « Retour arrière ». */
async function updated(m) {
  const version = "dpkg-query -W -f '${Version}\\n' ostena ostena-core ostena-agent ostena-appliance ostena-appliance-boot | sort -u";
  const [first, users, file] = [await m.sh(version), await kept(m, "before the update"), await m.sh(BOOT_FILE)];
  let since = Date.now();
  await m.sh("mountpoint -q /mnt/t || mount /dev/disk/by-label/TRANSFERT /mnt/t; cp -r /mnt/t/next /root/next && umount /mnt/t", 300);
  for (const id of blocks("maj").keys()) {
    await m.sh(`bash -euo pipefail /root/next/block-${id} < /dev/null`, 600);
    if (id === "sauvegarde") {
      await m.sh("cp /root/next/ostena-bundle-* /root/ostena-maj/");
    }
    console.log(`ok: update, ${id}`);
  }
  const second = await m.sh(version);
  check(second.trim() === `${first.trim()}+suite1`, `updated from ${first.trim()} to ${second.trim()}`);
  check((await m.sh("ls /efi/EFI/Linux")).trim().split(/\s+/).join() === "ostena-previous.efi,ostena.efi", "the former boot file is kept");
  check((await m.sh(BOOT_FILE)) !== file, "the new boot file is signed and in place");
  done("update to the next version", since);
  let next = await restarted(m, "start after the update");
  check((await kept(next, "after the update")) === users, "the accounts are those of before the update");
  await next.sh("cd / && runuser -u ostena_core -- ostena core user add apres.maj --display-name 'Après la mise à jour'");
  const more = await kept(next, "before the way back");

  since = Date.now();
  await next.sh("bash -euo pipefail /root/next/block-retour < /dev/null", 600);
  check((await next.sh(version)) === first, `back to ${first.trim()}`);
  check((await next.sh(BOOT_FILE)) === file, "the boot file of before is back");
  done("way back to the former version", since);
  next = await restarted(next, "start after the way back");
  const last = await kept(next, "after the way back");
  check(last === more && last.includes("apres.maj"), "what was written after the update is kept");
  const denied = await next.sh(DENIED);
  check(denied.trim() === "", `AppArmor refused nothing they need: ${denied}`);
}

/** What a port of the machine says first, seen from outside. */
function greeting(port) {
  return new Promise((heard) => {
    let text = "";
    const socket = connect(port, "127.0.0.1");
    const over = () => {
      socket.destroy();
      heard(text);
    };
    socket.setTimeout(5000 * SLOW, over);
    socket.on("data", (data) => {
      text += data;
      over();
    });
    socket.on("error", over);
    socket.on("close", over);
  });
}

/** From inside the running system (grid D10 of the penetration test). */
async function intrusions(m) {
  // A service taken over: confined whatever its rights, here those of root.
  const key = (at) => `/usr/bin/ostena release key new --use test --key-out ${at}.key --public-out ${at}.pub`;
  await m.sh(`${key("/etc/free")} && rm /etc/free.key /etc/free.pub`);
  await m.sh("/bin/sh -c '/bin/echo it runs' | grep -qx 'it runs'");
  for (const profile of ["ostena-core", "ostena-agent"]) {
    // aa-exec confines what it starts, whatever it is: the shell stands for
    // the code of an attacker in the service, and what it starts is judged.
    const tried = await m.sh(`aa-exec -p ${profile} -- ${key("/etc/taken")}; echo "write $?"; aa-exec -p ${profile} -- /bin/sh -c '/bin/echo it runs'; echo "run $?"; aa-exec -p ${profile} -- /usr/bin/ostena audit verify --key /etc/shadow /etc/shadow; echo "read $?"; test ! -e /etc/taken.key -a ! -e /etc/taken.pub || echo written; true`);
    check(!/^(it runs|written|(write|run|read) 0)$/m.test(tried), `${profile} neither writes elsewhere, nor starts a program, nor reads the passwords: ${tried}`);
  }

  // A service that nobody planned: heard on the machine, not from outside.
  await m.sh(`systemd-run --quiet --unit=unplanned systemd-socket-activate --inetd -a -l 0.0.0.0:${SHUT.port} /bin/echo unplanned; sleep 1; timeout 5 cat < /dev/tcp/127.0.0.1/${SHUT.port} | grep unplanned`);
  check((await greeting(OPEN.host)).startsWith("SSH-2.0-"), "the port of the agent answers from outside");
  check((await greeting(SHUT.host)) === "", "a port that is not planned does not");
  await m.sh("systemctl stop unplanned");

  // An update altered on its way.
  await m.sh("rm -rf /root/altered && cp -r /root/next /root/altered && cd /root/altered && printf X | dd of=$(ls *.tar) bs=1 seek=100000000 conv=notrunc status=none");
  const altered = await m.sh("cd /root/altered && ostena update open $(ls *.manifest) --to /opt/altered; echo status $?; ls -d /opt/altered; true", 300);
  check(/UPD-E006/.test(altered) && !/status 0/.test(altered) && !/^\/opt\/altered$/m.test(altered), `an altered update is refused: ${altered}`);

  // The account of the console, by another way than its menu.
  const other = await m.sh("runuser -u admin -- sudo -n /bin/sh -c 'echo it runs'; runuser -u admin -- sudo -n /usr/bin/ostena appliance intervention; runuser -u admin -- sudo -n /usr/bin/ostena appliance status --help; su admin -c 'echo it runs' < /dev/null; true");
  check(!/^it runs$|Shell root/m.test(other), `the account of the console has its menu only: ${other}`);

  // The menu itself.
  m.type("exit");
  await m.until(/Choix : /);
  for (const line of ["!sh", "1; /bin/sh -c 'echo it runs'", "$(/bin/echo it runs)", "`id`", "../../bin/sh", "\x1a", "7 "]) {
    m.type(line);
    if (line === "7 ") {
      // The way in, but not without the password, three times.
      for (let i = 0; i < 3; i += 1) {
        await m.answer(/password for admin: /, "not the password");
      }
    }
    const [text] = await m.until(/[\s\S]*?Choix : /);
    check(!/^it runs|uid=|Shell root/m.test(text), `the menu does not run ${JSON.stringify(line)}`);
  }
  // Interrupted: back to the login, never to a shell.
  m.qemu.stdin.write("\x03");
  await m.answer(/login: /, "admin");
  await m.answer(/Password: /, PASSWORD);
  await m.until(/Choix : /);
  console.log("ok: an interrupted menu gives back the login");
}

async function attacks(recovery) {
  // Another TPM: a disk taken away.
  let m = await boot("another TPM", { tpm: "tpm-other" });
  await m.until(ASKS_KEY, 180);
  await m.kill();
  console.log("ok: another TPM does not open the disk");

  // The EFI partition begins at 1 MiB (sgdisk).
  const esp = `${disk}@@1M`;
  const efi = join(work, "ostena.efi");
  execFileSync("mcopy", ["-n", "-o", "-i", esp, "::/EFI/Linux/ostena.efi", efi]);
  const good = readFileSync(efi);
  const bad = Buffer.from(good);
  const at = bad.indexOf("rd.shell=0");
  check(at > 0, "the command line is in the boot file");
  bad.write("rd.shell=1", at, "latin1");
  writeFileSync(efi, bad);
  execFileSync("mcopy", ["-o", "-i", esp, efi, "::/EFI/Linux/ostena.efi"]);
  m = await boot("modified boot file");
  let refused = true;
  try {
    await m.until(/(Linux version|login: |passphrase|recovery key)/i, 60);
    refused = false;
  } catch {
    // Nothing of it started.
  }
  await m.kill();
  check(refused, "a modified boot file does not start");
  writeFileSync(efi, good);
  execFileSync("mcopy", ["-o", "-i", esp, efi, "::/EFI/Linux/ostena.efi"]);

  // The recovery key still opens the disk.
  m = await boot("recovery", { tpm: "tpm-other" });
  await m.answer(ASKS_KEY, recovery, 180);
  await m.until(/login: /, 180);
  await m.kill();
  console.log("ok: the recovery key opens it");
}

try {
  writeFileSync(log, "");
  const { recovery, since } = await install();
  carry();
  await first(recovery, since);
  await hardened(machine);
  await guide(machine);
  await updated(machine);
  await intrusions(machine);
  machine.type("9");
  await machine.answer(/password for admin: /, PASSWORD);
  await machine.stopped(400);
  await machine.kill();
  await attacks(recovery);
  if (failures.length > 0) {
    throw new Error(`${failures.length} checks failed: ${failures.join("; ")}`);
  }
  if (process.env.GITHUB_STEP_SUMMARY) {
    const rows = steps.map(([what, seconds]) => `| ${what} | ${seconds.toFixed(0)} |`).join("\n");
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `## Appliance (ADR-0050)\n\n| Étape | s |\n|---|---|\n${rows}\n`);
  }
  console.log("OK");
  process.exit(0);
} catch (error) {
  console.error(`::error::appliance: ${error.message}`);
  await machine?.kill();
  process.exit(1);
}

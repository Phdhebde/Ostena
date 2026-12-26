// What the pages of the destinations compute (ADR-0054): apart from them,
// so that it is tested without a browser.
import type { Destination, DestinationSettings, DestinationTest, Protocol, ResourceRdp, VncLegacy, WebAuth } from "./api";
import { itemsOf } from "./gateways.ts";

export const PROTOCOLS: readonly Protocol[] = ["ssh", "rdp", "vnc", "web"];

/** A destination being typed: every block, served or not, so that a
 *  protocol unticked by mistake is ticked again as it was. */
export interface Draft {
  label: string;
  host: string;
  group: string;
  zone: string;
  serves: Protocol[];
  ssh: { port: number; key: string };
  rdp: {
    port: number;
    mode: ResourceRdp["mode"];
    name: string;
    pin: string;
    /** Windows ends its sessions itself. */
    ends: boolean;
    program: string;
    arguments: string;
  };
  vnc: {
    port: number;
    /** `vencrypt`, or the older types admitted, separated by a space. */
    secured: string;
    name: string;
    pin: string;
    credentials: "none" | "password" | "account";
  };
  web: {
    /** One address per line, the first being the entry. */
    origins: string;
    /** One pin per address, or none. */
    pins: string;
    mode: "proxy" | "isolated";
    tls12: boolean;
    paths: string;
    auth: WebAuth["kind"];
    header: string;
    prefix: string;
    path: string;
    user: string;
    password: string;
    hidden: boolean;
  };
}

export const emptyDraft = (group = ""): Draft => ({
  label: "",
  host: "",
  group,
  zone: "",
  serves: ["ssh"],
  ssh: { port: 22, key: "" },
  rdp: { port: 3389, mode: "restricted_admin", name: "", pin: "", ends: false, program: "", arguments: "" },
  vnc: { port: 5900, secured: "vencrypt", name: "", pin: "", credentials: "password" },
  web: {
    origins: "",
    pins: "",
    mode: "proxy",
    tls12: false,
    paths: "",
    auth: "none",
    header: "Authorization",
    prefix: "Bearer ",
    path: "/login",
    user: "username",
    password: "password",
    hidden: false,
  },
});

/** What a stored destination gives to type again. */
export function draftOf(s: DestinationSettings): Draft {
  const d = emptyDraft(s.group);
  d.label = s.display_name ?? "";
  d.host = s.host;
  d.zone = s.time_zone ?? "";
  d.serves = PROTOCOLS.filter((p) => (p === "ssh" ? s.ssh_host_key : s[p]) !== undefined);
  d.ssh = { port: s.port, key: s.ssh_host_key ?? "" };
  if (s.rdp !== undefined) {
    d.rdp = {
      port: s.rdp.port,
      mode: s.rdp.mode,
      name: s.rdp.target_name ?? "",
      pin: s.rdp.certificate_sha256 ?? "",
      ends: s.target_ends_sessions === true,
      program: s.remote_app?.program ?? "",
      arguments: s.remote_app?.arguments ?? "",
    };
  }
  if (s.vnc !== undefined) {
    d.vnc = {
      port: s.vnc.port,
      secured: s.vnc.security === "vencrypt" ? "vencrypt" : s.vnc.legacy.join(" "),
      name: s.vnc.target_name ?? "",
      pin: s.vnc.certificate_sha256 ?? "",
      credentials: s.vnc.credentials,
    };
  }
  if (s.web !== undefined) {
    const { auth } = s.web;
    d.web = {
      ...d.web,
      origins: s.web.origins.join("\n"),
      pins: s.web.spki_sha256.join("\n"),
      mode: s.web.mode,
      tls12: s.web.tls12,
      paths: s.web.paths.join("\n"),
      auth: auth.kind,
      ...(auth.kind === "header" ? { header: auth.name, prefix: auth.prefix } : {}),
      ...(auth.kind === "form"
        ? { path: auth.path, user: auth.username_field, password: auth.password_field, hidden: auth.hidden_fields === true }
        : {}),
    };
  }
  return d;
}

/** A SHA-256 as people paste it: colons, spaces and capitals. */
export const pinOf = (text: string): string => text.replace(/^sha-?256[:=]?/i, "").replace(/[:\s-]/g, "").toLowerCase();
const orNull = (text: string) => (text.trim() === "" ? null : text.trim());
const pinOrNull = (text: string) => (pinOf(text) === "" ? null : pinOf(text));

/** An address as people type it: `https://` added, the page dropped. */
export function originOf(text: string): string {
  const typed = text.toLowerCase();
  const [scheme = "", rest = ""] = typed.includes("://") ? typed.split("://") : ["https", typed];
  return `${scheme}://${rest.split("/")[0] ?? ""}`;
}
export const originsOf = (d: Draft): string[] => itemsOf(d.web.origins).map(originOf);

/** The host and the port of an origin. */
export function placeOf(origin: string): { host: string; port: number } {
  const [, host = "", port] = /^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/.exec(origin.split("://")[1] ?? "") ?? [];
  return { host: host.replace(/^\[|\]$/g, ""), port: port === undefined ? 443 : Number(port) };
}

/** A web application alone has no other address than its own. */
export const onlyWeb = (d: Draft): boolean => d.serves.length === 1 && d.serves[0] === "web";
const hostOf = (d: Draft) => (onlyWeb(d) ? placeOf(originsOf(d)[0] ?? "").host : d.host.trim());

/** What the gateway plays with each older type of VNC. */
const PLAYED: Record<VncLegacy, Draft["vnc"]["credentials"]> = {
  ard: "account",
  plain: "account",
  vnc_auth: "password",
  none: "none",
};

function authOf(w: Draft["web"]): WebAuth {
  switch (w.mode === "isolated" ? "none" : w.auth) {
    case "header":
      return { kind: "header", name: w.header.trim(), prefix: w.prefix };
    case "form":
      return {
        kind: "form",
        path: w.path.trim(),
        username_field: w.user.trim(),
        password_field: w.password.trim(),
        ...(w.hidden ? { hidden_fields: true } : {}),
      };
    case "basic":
      return { kind: "basic" };
    default:
      return { kind: "none" };
  }
}

/** Entra ID leaves no other choice: Windows ends its sessions itself. */
export const endsItself = (d: Draft): boolean => d.rdp.mode === "entra" || d.rdp.ends;

/** What the core stores. */
export function settingsOf(d: Draft): DestinationSettings {
  const s: DestinationSettings = { host: hostOf(d), port: d.ssh.port, group: d.group };
  if (d.label.trim() !== "") {
    s.display_name = d.label.trim();
  }
  if (d.zone.trim() !== "") {
    s.time_zone = d.zone.trim();
  }
  if (d.serves.includes("ssh")) {
    s.ssh_host_key = d.ssh.key.trim();
  }
  if (d.serves.includes("rdp")) {
    s.rdp = {
      port: d.rdp.port,
      target_name: orNull(d.rdp.name),
      certificate_sha256: pinOrNull(d.rdp.pin),
      mode: d.rdp.mode,
    };
    if (endsItself(d)) {
      s.target_ends_sessions = true;
    }
    if (d.rdp.program.trim() !== "") {
      const typed = d.rdp.arguments.trim();
      s.remote_app = { program: d.rdp.program.trim(), ...(typed === "" ? {} : { arguments: typed }) };
    }
  }
  if (d.serves.includes("vnc")) {
    const safe = d.vnc.secured === "vencrypt";
    const legacy = safe ? [] : (d.vnc.secured.split(" ") as VncLegacy[]);
    s.vnc = {
      port: d.vnc.port,
      security: safe ? "vencrypt" : "legacy",
      target_name: safe ? orNull(d.vnc.name) : null,
      certificate_sha256: safe ? pinOrNull(d.vnc.pin) : null,
      legacy,
      credentials: legacy[0] === undefined ? d.vnc.credentials : PLAYED[legacy[0]],
    };
  }
  if (d.serves.includes("web")) {
    s.web = {
      origins: originsOf(d),
      spki_sha256: itemsOf(d.web.pins).map(pinOf),
      mode: d.web.mode,
      tls12: d.web.tls12,
      paths: itemsOf(d.web.paths),
      auth: authOf(d.web),
    };
  }
  return s;
}

/** A target to try, and which address of the web application it is. */
export interface Trial {
  asked: DestinationTest;
  index: number;
}

/** What to have the gateways try, one protocol at a time. `account`, for
 *  SSH: one that their key must open. */
export function trialsOf(d: Draft, account?: string): Trial[] {
  const { group } = d;
  const host = hostOf(d);
  const s = settingsOf(d);
  const named = (name: string | null | undefined) => (name == null ? {} : { tls_name: name });
  const expected = (pin: string | null | undefined) => (pin == null || pin === "" ? {} : { expected: pin });
  const all: Trial[] = [];
  if (s.ssh_host_key !== undefined) {
    const known = expected(s.ssh_host_key);
    const opened = "expected" in known && account !== undefined ? { account } : {};
    all.push({ asked: { group, protocol: "ssh", host, port: s.port, ...known, ...opened }, index: 0 });
  }
  if (s.rdp !== undefined) {
    const { port, target_name, certificate_sha256 } = s.rdp;
    all.push({
      asked: { group, protocol: "rdp", host, port, ...named(target_name), ...expected(certificate_sha256) },
      index: 0,
    });
  }
  if (s.vnc !== undefined) {
    const { port, target_name, certificate_sha256, security } = s.vnc;
    const safe = security === "vencrypt" ? { vencrypt: true } : {};
    all.push({
      asked: { group, protocol: "vnc", host, port, ...named(target_name), ...expected(certificate_sha256), ...safe },
      index: 0,
    });
  }
  const { web } = s;
  web?.origins.forEach((origin, index) => {
    const old = web.tls12 ? { tls12: true } : {};
    all.push({ asked: { group, protocol: "web", ...placeOf(origin), ...expected(web.spki_sha256[index]), ...old }, index });
  });
  return all;
}

/** `d`, that recognises from now on what the target presented. */
export function trust(d: Draft, { asked, index }: Trial, presented: string): void {
  switch (asked.protocol) {
    case "ssh":
      d.ssh.key = presented;
      break;
    case "rdp":
      d.rdp.pin = presented;
      break;
    case "vnc":
      d.vnc.pin = presented;
      break;
    case "web": {
      const pins = itemsOf(d.web.pins);
      const all = originsOf(d).map((_, i) => (i === index ? presented : (pins[i] ?? "")));
      d.web.pins = all.join("\n").trim();
    }
  }
}

/** A SHA-256 to compare by eye, four characters at a time. */
export const readable = (fingerprint: string): string =>
  /^[0-9a-f]{64}$/.test(fingerprint) ? (fingerprint.match(/.{4}/g) ?? []).join(" ") : fingerprint;

/** The command that prepares, on the vault, the sheet of an account. Where
 *  the machine is and what proves it are left to fill in: the vault holds
 *  them from the inventory of its own administrator, not from what the core
 *  shows (ADR-0038). `null` for an account no command should carry. */
export function sheetCommandOf(d: Destination, account: string, group: string): string | null {
  if (!/^[^'\p{Cc}]+$/u.test(account)) {
    return null;
  }
  const { rdp, vnc, web } = d.settings;
  // With SSH alone, the vault signs certificates and keeps no password.
  const certificate = rdp === undefined && vnc === undefined && web === undefined;
  const proof = certificate ? "ssh-host-key=SHA256:EMPREINTE" : "pki-name=NOM";
  return [
    `sudo ostena vault secret put${certificate ? " --type ssh-certificate" : ""}`,
    `  --resource ${d.id}`,
    `  --group ${group}`,
    `  --account '${account}'`,
    `  --destination 'ADRESSE:PORT,${proof}'`,
  ].join(" \\\n");
}

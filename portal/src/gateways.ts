// What the pages of the gateways compute (ADR-0053): apart from them, so
// that it is tested without a browser.
import type { GatewayGroup, GatewayMachine, GatewaySetup, MachineUpdate, Protocol, UpdateOrder } from "./api";

export type Os = "linux" | "windows";

/** What a machine can serve: RDP sessions are opened by Windows only. */
export const SERVED: Record<Os, readonly Protocol[]> = {
  linux: ["ssh", "vnc", "web"],
  windows: ["rdp", "ssh", "vnc", "web"],
};

/** The folder of the Windows command: without a space, and the same in a
 *  command prompt and in PowerShell. */
export const WINDOWS_FOLDER = "C:\\ostena-install";

/** How the new machine joins Ostena. */
export interface Joining {
  os: Os;
  group: string;
  /** The gateway, as people call it. */
  gateway: string;
  /** The name of Ostena, one of its certificate. */
  host: string;
  corePort: number;
  enrollmentPort: number;
  serve: readonly Protocol[];
  /** The networks it may reach at most, whatever the core allows. */
  reach: readonly string[];
  /** Whether it accepts to be a destination itself (ADR-0062). */
  ownHost: boolean;
}

const PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"];
const isPrivate = (n: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd])/i.test(n);

/** The ceiling of a new machine: the networks allowed today, or every
 *  private one with them, so that they can change without going back to
 *  the machine. */
export const reachOf = (networks: readonly string[], strict: boolean): string[] =>
  strict ? [...networks] : [...PRIVATE, ...networks.filter((n) => !isPrivate(n))];

const NETWORK = /^[0-9a-f.:/]+$/i;
const HOST = /^[A-Za-z0-9.-]+$/;

/** The packages to copy on the machine. */
export function packagesOf(os: Os, version: string): string[] {
  return os === "linux"
    ? [`ostena_${version}_amd64.deb`, `ostena-agent_${version}_amd64.deb`]
    : [`ostena-agent-${version}-x64.msi`];
}

/** The file of an invitation: its name goes into a command as it is. */
export const invitationName = (gateway: string): string => `${nameOf(gateway) || "passerelle"}.ostena`;

/** The invitation of one machine (ADR-0061), read by `ostena agent setup`:
 *  all it needs, its secret token included. `null` for an address that no
 *  machine could call. */
export function invitationOf(
  j: Joining,
  setup: Pick<GatewaySetup, "root_certificate">,
  given: { token: string; expires_at: number },
): string | null {
  if (!ready(j)) {
    return null;
  }
  const invitation = {
    ostena_invitation: 1,
    gateway: j.gateway,
    core_address: `${j.host}:${j.corePort}`,
    enrollment_address: `${j.host}:${j.enrollmentPort}`,
    gateway_group: j.group,
    serve: SERVED[j.os].filter((p) => j.serve.includes(p)),
    reach: j.reach,
    own_host: j.ownHost,
    root_certificate: setup.root_certificate,
    token: given.token,
    expires_at: given.expires_at,
  };
  return `${JSON.stringify(invitation, null, 2)}\n`;
}

/** Whether an invitation can be written with these choices. */
export const ready = (j: Joining): boolean => HOST.test(j.host) && j.reach.every((n) => NETWORK.test(n));

/** The command that installs, enrols and starts the machine without a
 *  window. The token is read from the invitation: a command line is seen by
 *  every program of the machine. */
export function commandOf(os: Os, version: string, file: string): string {
  const packages = packagesOf(os, version);
  if (os === "linux") {
    return [
      `sudo apt install ${packages.map((p) => `./${p}`).join(" ")} &&`,
      `sudo ostena agent setup --invitation ${file} && shred -u ${file}`,
    ].join(" \\\n");
  }
  // One line: the two shells of Windows do not continue a line alike.
  return (
    `msiexec /i ${WINDOWS_FOLDER}\\${packages[0]} /qn /l*v ${WINDOWS_FOLDER}\\install.log ` +
    `INVITATIONFILE=${WINDOWS_FOLDER}\\${file}`
  );
}

/** The name proposed for Ostena: the one of the page if a machine accepts
 *  it, else the first that is not the machine itself. A browser takes every
 *  `*.localhost` for its own machine, the other programs only `localhost`. */
export function hostOf(names: readonly string[], page: string): string {
  if (page.endsWith(".localhost") && names.includes("localhost")) {
    return "localhost";
  }
  return certified(names, page) ? page : (names.find((n) => n !== "localhost" && !n.startsWith("*.")) ?? page);
}

/** Whether a machine that calls `host` finds this name in the certificate;
 *  `null` for an IP address, which the core does not list. */
export function certified(names: readonly string[], host: string): boolean | null {
  if (/^[\d.]+$/.test(host)) {
    return null;
  }
  return names.includes(host) || names.includes(`*${host.slice(host.indexOf("."))}`);
}

/** Networks, ports or names, as people type a list. */
export const itemsOf = (text: string): string[] => text.split(/[\s,;]+/).filter((w) => w !== "");

/** A network so wide that the core notes it (ADV-E004): under /16 in IPv4,
 *  under /48 in IPv6. */
export function isWide(network: string): boolean {
  const [address = "", prefix] = network.split("/");
  return prefix !== undefined && /^\d+$/.test(prefix) && Number(prefix) < (address.includes(":") ? 48 : 16);
}

/** The technical name of what someone types. */
export const nameOf = (text: string): string =>
  text
    .normalize("NFD")
    .replace(/\p{M}/gu, "")
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, "-")
    .replace(/^[^a-z0-9]+|-+$/g, "")
    .slice(0, 63);

/** A line of networks being typed. */
export interface Line {
  label: string;
  networks: string;
  ports: string;
}
export const emptyLine = (ports = ""): Line => ({ label: "", networks: "", ports });
export const lineOf = (r: { label?: string; networks: string[]; ports?: string[] }): Line => ({
  label: r.label ?? "",
  networks: r.networks.join(", "),
  ports: (r.ports ?? []).join(", "),
});
const labelled = (l: Line) => (l.label.trim() === "" ? {} : { label: l.label.trim() });
const typed = (l: Line) => `${l.label}${l.networks}`.trim() !== "";
export const allowOf = (lines: readonly Line[]) =>
  lines.filter(typed).map((l) => ({ ...labelled(l), networks: itemsOf(l.networks), ports: itemsOf(l.ports) }));
export const denyOf = (lines: readonly Line[]) =>
  lines.filter(typed).map((l) => ({ ...labelled(l), networks: itemsOf(l.networks) }));

/** The orders that still have something to do. */
const UNDER_WAY: readonly (UpdateOrder["state"] | undefined)[] = ["waiting", "sent", "installing"];
export const underWay = (m: GatewayMachine): boolean => UNDER_WAY.includes(m.update.order?.state);
/** Whether the machine can be told to update now. */
export const updatable = (m: GatewayMachine): boolean => m.update.readiness === "ready" && !underWay(m);

/** When to read the gateways again, in milliseconds: an update is followed
 *  closely. */
export const refreshOf = (groups: readonly GatewayGroup[]): number =>
  groups.some((g) => g.machines.some(underWay)) ? 3_000 : 10_000;

/** The failures of an update that have their own sentence. */
export const EXPLAINED: readonly string[] = [
  "AGU-E001", "AGU-E002", "AGU-E003", "AGU-E004", "AGU-E005", "AGU-E006", "AGU-E007",
  "AGU-E008", "AGU-E009", "AGU-E010", "AGU-E011", "AGU-E012", "AGU-E013", "AGU-E014",
];

/** Where the machines stand with the update file (ADR-0063). */
export interface Updates {
  updatable: GatewayMachine[];
  underWay: GatewayMachine[];
  /** Those of `underWay` whose turn has not come. */
  waiting: GatewayMachine[];
  current: number;
  /** Those that need someone: the file or the machine does not allow it. */
  blocked: number;
}
export function updatesOf(groups: readonly GatewayGroup[]): Updates {
  const all = groups.flatMap((g) => g.machines);
  const count = (...of: MachineUpdate["readiness"][]) => all.filter((m) => of.includes(m.update.readiness)).length;
  return {
    updatable: all.filter(updatable),
    underWay: all.filter(underWay),
    waiting: all.filter((m) => m.update.order?.state === "waiting"),
    current: count("current"),
    blocked: count("refused", "no_package", "too_old"),
  };
}

/** What a machine says of its update: a sentence, how it looks, and the code
 *  whose own sentence (`updates.<code>`) follows. */
export interface UpdateNote {
  key: string;
  tone: "plain" | "good" | "bad";
  code?: string;
}
export function noteOf(m: GatewayMachine): UpdateNote | null {
  const { order, readiness, code, sessions } = m.update;
  const plain = (key: string): UpdateNote => ({ key, tone: "plain" });
  switch (order?.state) {
    case "waiting":
      return plain(
        m.link === undefined
          ? "updates.waitsLink"
          : order.when_idle && sessions > 0
            ? "updates.waitsIdle"
            : "updates.waits",
      );
    case "sent":
      return plain("updates.sent");
    case "installing":
      return plain("updates.installing");
    case "failed":
      return { key: "updates.failed", tone: "bad", ...(order.code === undefined ? {} : { code: order.code }) };
    default:
  }
  if (readiness === "current") {
    return { key: "updates.current", tone: "good" };
  }
  if (order?.state === "cancelled" && order.code !== undefined && readiness === "ready") {
    return plain("updates.stopped");
  }
  switch (readiness) {
    case "refused":
      return { key: "updates.refused", tone: "bad", ...(code === undefined ? {} : { code }) };
    case "no_package":
      return { key: "updates.noPackage", tone: "bad" };
    case "too_old":
      return plain("updates.tooOld");
    case "ready":
      return plain("updates.ready");
    default:
      return null;
  }
}

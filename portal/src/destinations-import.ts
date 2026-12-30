// The destinations of a CSV file (ADR-0054): read here, shown, then
// created one by one as if they were typed.
import type { DestinationSettings, DiscoveredMachine, Protocol } from "./api";
import { PROTOCOLS, emptyDraft, onlyWeb, originsOf } from "./destinations.ts";
import type { Draft } from "./destinations.ts";
import { itemsOf, nameOf } from "./gateways.ts";
import { plain } from "./targets.ts";

/** Most lines read at once. */
export const MAX_LINES = 500;
export const MAX_FILE = 1024 * 1024;

/** The columns, by the names people give them. */
const COLUMNS = {
  name: ["nom", "name", "machine"],
  label: ["nom affiche", "display name"],
  host: ["adresse", "address", "host", "ip"],
  gateway: ["passerelle", "gateway"],
  protocols: ["protocoles", "protocole", "protocols", "protocol"],
  url: ["adresse web", "web address", "url"],
  accounts: ["comptes", "compte", "accounts", "account"],
  key: ["cle ssh", "ssh key"],
  pin: ["empreinte", "fingerprint"],
  dns: ["nom dns", "dns name"],
} as const;
type Column = keyof typeof COLUMNS;

export type Problem =
  | "noName"
  | "badName"
  | "twice"
  | "taken"
  | "noHost"
  | "gateway"
  | "protocol"
  | "noUrl"
  | "tooWide";

export interface ImportLine {
  /** Its number in the file. */
  line: number;
  name: string;
  draft: Draft;
  accounts: string[];
  problem: Problem | null;
}
export interface Imported {
  lines: ImportLine[];
  /** The columns not understood, as they are written. */
  ignored: string[];
  /** Neither a name nor a display name among the columns, or no line. */
  empty: boolean;
  /** The lines beyond the first ones are not read. */
  cut: boolean;
}

/** The cells of a CSV text (RFC 4180), whatever its separator: a
 *  spreadsheet in French writes semicolons. */
export function cellsOf(text: string): { line: number; cells: string[] }[] {
  const clean = text.replace(/^\uFEFF/, "");
  const first = clean.slice(0, clean.search(/[\r\n]|$/));
  const separator = [";", "\t", ","].find((s) => first.includes(s)) ?? ";";
  const rows: { line: number; cells: string[] }[] = [];
  let cells: string[] = [];
  let cell = "";
  let quoted = false;
  let line = 1;
  let start = 1;
  const endRow = () => {
    cells.push(cell.trim());
    if (cells.some((c) => c !== "")) {
      rows.push({ line: start, cells });
    }
    cells = [];
    cell = "";
  };
  for (let i = 0; i < clean.length; i += 1) {
    const c = clean.charAt(i);
    if (c === "\n") {
      line += 1;
    }
    if (quoted) {
      if (c !== '"') {
        cell += c;
      } else if (clean.charAt(i + 1) === '"') {
        cell += c;
        i += 1;
      } else {
        quoted = false;
      }
    } else if (c === '"' && cell.trim() === "") {
      quoted = true;
      cell = "";
    } else if (c === separator) {
      cells.push(cell.trim());
      cell = "";
    } else if (c === "\n") {
      endRow();
      start = line;
    } else if (c !== "\r") {
      cell += c;
    }
  }
  endRow();
  return rows;
}

const columnOf = (title: string): Column | undefined => {
  const words = plain(title).replace(/[^a-z0-9]+/g, " ").trim();
  return (Object.keys(COLUMNS) as Column[]).find((c) => (COLUMNS[c] as readonly string[]).includes(words));
};

/** The protocols of a cell, each with its port if it is not the usual one:
 *  `ssh:2222 rdp`. */
function protocolsOf(d: Draft, text: string): boolean {
  d.serves = [];
  for (const word of itemsOf(text.replace(/[+|/]/g, " ").toLowerCase())) {
    const [name, port] = word.split(":");
    const protocol = PROTOCOLS.find((p) => p === name);
    const at = port === undefined ? null : /^\d{1,5}$/.test(port) ? Number(port) : 0;
    if (protocol === undefined || at === 0 || (at !== null && (at > 65_535 || protocol === "web"))) {
      return false;
    }
    if (at !== null && protocol !== "web") {
      d[protocol].port = at;
    }
    d.serves.push(protocol);
  }
  return true;
}

/** The accounts of a cell; a Windows account may hold a space. */
const accountsOf = (text: string) => [
  ...new Set(
    text
      .split(/[,;|\n]/)
      .map((a) => a.trim())
      .filter((a) => a !== ""),
  ),
];

/** The destinations of `text`. `gateways`: those that exist; `taken`: the
 *  names already used. */
export function readImport(text: string, gateways: readonly string[], taken: readonly string[]): Imported {
  const [header, ...rows] = cellsOf(text);
  const columns = (header?.cells ?? []).map(columnOf);
  const ignored = (header?.cells ?? []).filter((title, i) => columns[i] === undefined && title !== "");
  if (!(columns.includes("name") || columns.includes("label")) || rows.length === 0) {
    return { lines: [], ignored, empty: true, cut: false };
  }
  const used = new Set(taken);
  const seen = new Set<string>();
  const lines = rows.slice(0, MAX_LINES).map(({ line, cells }): ImportLine => {
    const get = (c: Column) => cells[columns.indexOf(c)] ?? "";
    const draft = emptyDraft();
    draft.label = get("label");
    const typed = get("name");
    const name = nameOf(typed === "" ? draft.label : typed);
    if (draft.label === "" && name !== typed) {
      draft.label = typed;
    }
    draft.host = get("host");
    draft.web.origins = get("url");
    const gateway = get("gateway");
    draft.group = gateways.find((g) => g === gateway || g === nameOf(gateway)) ?? "";
    if (gateway === "" && gateways.length === 1) {
      draft.group = gateways[0] ?? "";
    }
    const asked = get("protocols");
    const known = protocolsOf(draft, asked === "" ? (get("url") === "" ? "ssh" : "web") : asked);
    draft.ssh.key = get("key");
    const pin = get("pin");
    draft.rdp.pin = pin;
    draft.vnc.pin = pin;
    draft.web.pins = pin;
    draft.rdp.name = get("dns");
    draft.vnc.name = get("dns");
    let problem: Problem | null = null;
    if (cells.length > columns.length && cells.slice(columns.length).some((c) => c !== "")) {
      problem = "tooWide";
    } else if (typed === "" && draft.label === "") {
      problem = "noName";
    } else if (name === "") {
      problem = "badName";
    } else if (seen.has(name)) {
      problem = "twice";
    } else if (used.has(name)) {
      problem = "taken";
    } else if (draft.group === "") {
      problem = "gateway";
    } else if (!known) {
      problem = "protocol";
    } else if (draft.serves.includes("web") && originsOf(draft).length === 0) {
      problem = "noUrl";
    } else if (!onlyWeb(draft) && draft.host === "") {
      problem = "noHost";
    }
    seen.add(name);
    return { line, name, draft, accounts: accountsOf(get("accounts")), problem };
  });
  return { lines, ignored, empty: false, cut: rows.length > MAX_LINES };
}

/** The destinations of the machines of a directory (ADR-0067): Windows is
 *  opened with RDP under its DNS name, the others with SSH. */
export function linesOf(
  machines: readonly DiscoveredMachine[],
  group: string,
  accounts: string,
  taken: readonly string[],
): ImportLine[] {
  const seen = new Set<string>();
  return machines.map((m, i) => {
    const draft = emptyDraft(group);
    const name = nameOf(m.name);
    draft.label = m.name === name ? "" : m.name;
    draft.host = m.host;
    if (m.kind !== "other") {
      draft.serves = ["rdp"];
      draft.rdp.name = m.host;
    }
    const problem = name === "" ? "badName" : seen.has(name) ? "twice" : taken.includes(name) ? "taken" : null;
    seen.add(name);
    return { line: i + 1, name, draft, accounts: accountsOf(accounts), problem };
  });
}

/** The text of a file: UTF-8, or what older spreadsheets write. */
export function textOf(bytes: ArrayBuffer): string {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder("windows-1252").decode(bytes);
  }
}

const TITLES = {
  fr: ["Nom", "Nom affiché", "Adresse", "Passerelle", "Protocoles", "Comptes", "Clé SSH", "Empreinte", "Nom DNS", "URL"],
  en: ["Name", "Display name", "Address", "Gateway", "Protocols", "Accounts", "SSH key", "Fingerprint", "DNS name", "URL"],
};

const quote = (cell: string) => (/[";\n]/.test(cell) ? `"${cell.replaceAll('"', '""')}"` : cell);

/** A file to fill in, with one example of each kind. */
export function templateOf(lang: "fr" | "en", gateway: string): string {
  const shop = lang === "fr" ? "Serveur de la boutique" : "Shop server";
  const desk = lang === "fr" ? "Bureau de la compta" : "Accounting desktop";
  const console = lang === "fr" ? "Console de la baie" : "Rack console";
  const rows = [
    TITLES[lang],
    ["srv-web-01", shop, "10.0.0.11", gateway, "ssh", "deploy, root", "", "", "", ""],
    ["srv-compta", desk, "10.0.0.12", gateway, "rdp", "administrateur", "", "", "srv-compta.example.com", ""],
    ["baie-4", console, "", gateway, "web", "admin", "", "", "", "https://10.0.0.13"],
  ];
  // The mark has a spreadsheet read the accents.
  return `\uFEFF${rows.map((r) => r.map(quote).join(";")).join("\r\n")}\r\n`;
}

/** The protocols that nothing recognises yet: their identity is to read on
 *  the target. */
export function unknownOf(s: DestinationSettings): Protocol[] {
  return PROTOCOLS.filter(
    (p) =>
      (p === "ssh" && s.ssh_host_key === "") ||
      (p === "rdp" && s.rdp !== undefined && s.rdp.certificate_sha256 === null) ||
      (p === "vnc" && s.vnc?.security === "vencrypt" && s.vnc.certificate_sha256 === null) ||
      (p === "web" && s.web !== undefined && s.web.spki_sha256.length === 0),
  );
}

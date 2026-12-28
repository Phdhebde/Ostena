// Publishes the guides of docs/ on the site: one source, never copied by hand.
//
//   node scripts/docs.mjs
//
// Writes, all ignored by git:
// - src/content/docs/documentation/: the guides as Starlight pages, with a
//   title, a description and links that work on the site;
// - public/documentation/**.md: the same guides in Markdown, for the readers
//   that prefer it;
// - src/data/docs.json: the sidebar and the state of the requirements;
// - public/llms.txt: the list of the pages;
// - public/licences.txt: the licences of what the site serves and did not write.
//
// A link to a file that is not on the site goes to the repository. A link to a
// missing file stops the build.

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const site = fileURLToPath(new URL("../", import.meta.url));

export const REPO = "https://github.com/Phdhebde/Ostena";
export const BASE = "/Ostena";
export const ORIGIN = "https://phdhebde.github.io";

/** Pages of docs/ left in the repository: plans, minutes and notes of the work. */
const LEFT_OUT = new Set(["exploitation/laboratoire.md", "exploitation/campagne-fuzz.md"]);

const list = (dir) =>
    readdirSync(join(root, "docs", dir))
        .filter((name) => name.endsWith(".md"))
        .map((name) => `${dir}/${name}`)
        .filter((page) => !LEFT_OUT.has(page))
        .sort();

/** The parts of the sidebar. "rest" takes the guides that no other part names. */
export const PARTS = [
    { label: "Essayer", pages: ["exploitation/docker.md"] },
    {
        label: "Installer",
        pages: [
            "guide-installation.md",
            "exploitation/agent-installation.md",
            "exploitation/coffre-installation.md",
            "exploitation/paire-de-noeuds.md",
            "exploitation/appliance.md",
            "exploitation/core-installation.md",
        ],
    },
    { label: "Utiliser", pages: ["guide-utilisateur.md", "exploitation/connexion-administrateur.md"] },
    {
        label: "Auditer",
        pages: [
            "exploitation/audit-verification.md",
            "exploitation/siem.md",
            "exploitation/supervision.md",
            "exploitation/recertification.md",
            "exploitation/acces-urgence.md",
        ],
    },
    { label: "Exploiter", rest: "exploitation" },
    { label: "Protéger les données", dir: "conformite", collapsed: true },
    { label: "Preuves et mesures", pages: ["demo-m5.md", "bancs.md"], collapsed: true },
    { label: "Décisions d'architecture", dir: "adr", collapsed: true },
];

/** Shorter names for the sidebar, where the title of the page is a sentence. */
const SHORT = {
    "exploitation/docker.md": "Docker et Podman",
    "guide-installation.md": "Guide d'installation",
    "exploitation/agent-installation.md": "Agent passerelle",
    "exploitation/coffre-installation.md": "Coffre-fort",
    "exploitation/paire-de-noeuds.md": "Paire de nœuds",
    "exploitation/core-installation.md": "Core, pas à pas",
    "guide-utilisateur.md": "Guide de l'utilisateur",
    "exploitation/connexion-administrateur.md": "La commande ostena login",
    "exploitation/audit-verification.md": "Vérifier la chaîne d'audit",
    "exploitation/siem.md": "Export vers un SIEM",
    "exploitation/supervision.md": "Supervision en direct",
    "exploitation/recertification.md": "Revue des droits",
    "exploitation/acces-urgence.md": "Accès d'urgence",
    "exploitation/coffre-fort.md": "Coffre-fort au quotidien",
    "exploitation/identites-annuaires.md": "Annuaires LDAPS",
    "exploitation/identites-federees.md": "SSO : OIDC et SAML",
    "exploitation/kerberos.md": "Kerberos",
    "exploitation/scim.md": "SCIM",
    "exploitation/durcissement-windows.md": "Durcir Windows",
    "exploitation/ceremonie-racine.md": "Cérémonie de la racine",
    "conformite/README.md": "Par où commencer",
    "conformite/conservation-hors-produit.md": "Conservation hors du produit",
    "conformite/information-des-personnes.md": "Informer les personnes",
    "conformite/inventaire-des-donnees.md": "Inventaire des données",
    "conformite/modele-aipd.md": "Modèle d'AIPD",
    "conformite/note-cse.md": "Note au CSE",
    "conformite/registre-des-traitements.md": "Fiche de registre",
    "conformite/reglages-recommandes.md": "Réglages recommandés",
    "demo-m5.md": "Dossier de preuves",
    "bancs.md": "Mesures de performance",
    "adr/README.md": "Toutes les décisions",
};

export function parts() {
    const named = new Set(PARTS.flatMap((part) => part.pages ?? []));
    return PARTS.map(({ label, pages, dir, rest, collapsed = false }) => ({
        label,
        collapsed,
        pages:
            pages ??
            (dir
                ? list(dir).sort((a, b) => b.endsWith("README.md") - a.endsWith("README.md"))
                : list(rest).filter((p) => !named.has(p))),
    }));
}

/** The path of a page on the site, without the base. */
export function slug(page) {
    return `documentation/${page
        .replace(/(^|\/)README\.md$/, "$1")
        .replace(/\.md$/, "")
        .replace(/\/$/, "")}`;
}

/** The text of a line of Markdown. */
export function plain(text) {
    return text
        .replace(/!?\[((?:[^[\]]|\[[^\]]*\])*)\]\([^)]*\)/g, "$1")
        .replace(/<(https?:[^>]+)>/g, "$1")
        .replace(/\*\*|`/g, "")
        .replace(/(^|[\s(])\*(\S[^*]*)\*/g, "$1$2")
        .replace(/\s+/g, " ")
        .trim();
}

/** The first paragraph, cut between two words. */
export function describe(body, max = 158) {
    let fenced = false;
    const paragraph = [];
    for (const line of body.split("\n")) {
        if (line.startsWith("```")) fenced = !fenced;
        const text = !fenced && /^[^\s#>|`\-<\d*]|^\*\*/.test(line);
        if (text) paragraph.push(line);
        else if (paragraph.length) break;
    }
    const text = plain(paragraph.join(" "));
    if (text.length <= max) return text;
    return `${text.slice(0, max - 1).replace(/[\s,;:.(«]+\S*$/, "")}…`;
}

/** Calls `change` on the target of each link that is not in code. */
export function links(source, change) {
    let fenced = false;
    return source
        .split("\n")
        .map((line) => {
            if (/^\s*```/.test(line)) fenced = !fenced;
            if (fenced) return line;
            // The code spans are kept as they are.
            return line
                .split(/(`+[^`]+`+(?!\]))/)
                .map((part, i) =>
                    i % 2 ? part : part.replace(/\]\(([^()\s]+)\)/g, (_, to) => `](${change(to)})`),
                )
                .join("");
        })
        .join("\n");
}

/** Where a link of `page` goes; `on` is the set of the pages of the site. */
export function target(page, to, on, exists = (path) => existsSync(join(root, path))) {
    if (/^(https?:|mailto:|#)/.test(to)) return to;
    const [path, hash = ""] = to.split("#");
    const file = normalize(join("docs", dirname(page), path)).replace(/\/$/, "");
    if (!exists(file)) throw new Error(`docs/${page}: link to a missing file: ${to}`);
    const anchor = hash ? `#${hash}` : "";
    const inDocs = file.replace(/^docs\/?/, "");
    for (const candidate of [inDocs, `${inDocs}/README.md`]) {
        if (file.startsWith("docs/") && on.has(candidate)) return `${BASE}/${slug(candidate)}/${anchor}`;
    }
    return `${REPO}/${/\.\w+$/.test(file) ? "blob" : "tree"}/main/${file}${anchor}`;
}

/** The requirements of the evidence file, with what is not proven. */
export function requirements(source) {
    const rows = [...source.matchAll(/^\| \*\*(N?F-\d+)\*\* \|(.*)\|$/gm)].map(([, id, rest]) => {
        // A bar inside code is not a separator.
        const cells = rest.match(/(?:`[^`]*`|[^|`])+/g).map((cell) => cell.trim());
        if (cells.length !== 4) throw new Error(`${id}: ${cells.length} cells instead of 4`);
        const state = plain(cells[1]);
        if (!["prouvé", "partiel", "non tenu", "non mesuré"].includes(state))
            throw new Error(`${id}: unknown state: ${state}`);
        const missing = plain(cells[3]);
        return {
            id,
            name: plain(cells[0]),
            state,
            missing:
                missing === "—"
                    ? ""
                    : /^\W*`/.test(cells[3])
                      ? missing
                      : missing[0].toUpperCase() + missing.slice(1),
        };
    });
    if (rows.length === 0) throw new Error("no requirement found in the evidence file");
    return rows;
}

function changed(file) {
    try {
        return execFileSync("git", ["log", "-1", "--format=%cs", "--", file], {
            cwd: root,
            encoding: "utf8",
        }).trim();
    } catch {
        return "";
    }
}

function write(path, text) {
    const file = join(site, path);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, text);
}

function main() {
    for (const old of ["src/content/docs", "public/documentation"])
        rmSync(join(site, old), { recursive: true, force: true });
    const all = parts();
    const on = new Set(all.flatMap((part) => part.pages));
    const pages = {};
    for (const page of on) {
        const source = readFileSync(join(root, "docs", page), "utf8").replace(/\r/g, "");
        const heading = /^# (.+)$/m.exec(source);
        if (!heading) throw new Error(`docs/${page}: no title`);
        const title = plain(heading[1]);
        const body = links(source.replace(heading[0], "").trimStart(), (to) => target(page, to, on));
        const description = describe(body) || `${title}, documentation d'Ostena.`;
        const date = changed(`docs/${page}`);
        pages[page] = { title, description };
        const front = [
            `title: ${JSON.stringify(title)}`,
            `description: ${JSON.stringify(description)}`,
            `editUrl: ${REPO}/edit/dev/docs/${page}`,
            ...(date ? [`lastUpdated: ${date}`] : []),
        ];
        write(`src/content/docs/${slug(page)}.md`, `---\n${front.join("\n")}\n---\n\n${body}`);
        write(`public/${slug(page)}.md`, `# ${title}\n\n${body}`);
    }
    const sidebar = all.map(({ label, collapsed, pages: names }) => ({
        label,
        collapsed,
        items: names.map((page) => ({
            label: SHORT[page] ?? pages[page].title.replace(/^ADR-(\d+) : /, "$1 "),
            slug: slug(page),
        })),
    }));
    const evidence = readFileSync(join(root, "docs/demo-m5.md"), "utf8");
    write(
        "src/data/docs.json",
        `${JSON.stringify({ sidebar, requirements: requirements(evidence) }, null, 2)}\n`,
    );
    const line = (path, title, text) => `- [${title}](${ORIGIN}${BASE}/${path}): ${text}`;
    write(
        "public/llms.txt",
        [
            "# Ostena",
            "",
            "> Bastion d'administration (PAM) libre, installé sur site : accès SSH, RDP, VNC et web, limités dans le temps, enregistrés, avec un journal scellé que l'on vérifie hors du bastion. En développement, aucune version publiée, pas encore pour la production.",
            "",
            "## Site",
            "",
            line("", "Accueil", "ce que fait Ostena, mesures, limites, questions directes"),
            line("securite/", "Sécurité", "les choix de conception et leurs limites"),
            line("etat/", "État du projet", "chaque exigence, prouvée ou non, et ce qui manque"),
            line(
                "comprendre/bastion-administration/",
                "Qu'est-ce qu'un bastion d'administration ?",
                "définition, VPN, PAM, choix",
            ),
            ...all.flatMap((part) => [
                "",
                `## ${part.label}`,
                "",
                ...part.pages.map((page) =>
                    line(`${slug(page)}.md`, pages[page].title, pages[page].description),
                ),
            ]),
            "",
        ].join("\n"),
    );
    write(
        "public/licences.txt",
        ["@fontsource-variable/inter", "@fontsource/jetbrains-mono", "three"]
            .map(
                (name) =>
                    `${name}\n\n${readFileSync(join(site, "node_modules", name, "LICENSE"), "utf8").trim()}\n`,
            )
            .join(`\n${"-".repeat(72)}\n\n`),
    );
    console.log(`docs: ${on.size} pages`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();

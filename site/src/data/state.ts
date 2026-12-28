import docs from "./docs.json";
import translations from "./requirements.en.json";

/** The word engraved on the door of each requirement; its number if absent. */
const ENGRAVED: Record<string, string> = {
    "F-01": "SSH",
    "F-02": "RDP",
    "F-03": "VNC",
    "F-04": "Web",
    "F-05": "Droits",
    "F-06": "Horaires",
    "F-07": "Demandes",
    "F-08": "Suivi",
    "F-09": "Traces",
    "F-10": "Direct",
    "F-11": "Recherche",
    "F-12": "Coffre",
    "F-13": "Windows",
    "F-14": "API",
    "F-15": "SSO",
    "NF-01": "Latence",
    "NF-02": "5 s",
    "NF-03": "Sans agent",
    "NF-04": "Relais",
    "NF-05": "Charge",
    "NF-06": "Preuve",
    "NF-07": "Hors ligne",
    "NF-08": "30 min",
};

/** Every requirement of docs/demo-m5.md, as scripts/docs.mjs read it. */
export const requirements = docs.requirements.map((row) => ({
    ...row,
    engraved: ENGRAVED[row.id] ?? row.id,
    proven: row.state === "prouvé",
    label: row.state[0]!.toUpperCase() + row.state.slice(1),
}));

const WORDS =
    "zéro une deux trois quatre cinq six sept huit neuf dix onze douze treize quatorze quinze seize".split(
        " ",
    );
export const inWords = (n: number) => WORDS[n] ?? String(n);
export const capital = (text: string) => text[0]!.toUpperCase() + text.slice(1);

const ENGRAVED_EN: Record<string, string> = {
    "F-05": "Rights",
    "F-06": "Hours",
    "F-07": "Requests",
    "F-08": "Reviews",
    "F-09": "Records",
    "F-10": "Live",
    "F-11": "Search",
    "F-12": "Vault",
    "NF-01": "Latency",
    "NF-03": "Agentless",
    "NF-04": "Failover",
    "NF-05": "Load",
    "NF-06": "Proof",
    "NF-07": "Offline",
};
const STATES_EN: Record<string, string> = {
    prouvé: "Proven",
    partiel: "Partial",
    "non tenu": "Not met",
    "non mesuré": "Not measured",
};
interface Translation {
    /** The French name and reserve that were translated. */
    source: [string, string];
    name: string;
    missing: string;
}

/** The same in English. A line whose French has changed since stays in French: an honest page first. */
export const requirementsEn = requirements.map((row) => {
    const found = (translations as unknown as Record<string, Translation>)[row.id];
    const fresh = found && found.source[0] === row.name && found.source[1] === row.missing;
    if (!fresh) console.warn(`requirements.en.json: ${row.id} has no up-to-date translation`);
    return {
        ...row,
        ...(fresh && { name: found.name, missing: found.missing }),
        engraved: ENGRAVED_EN[row.id] ?? row.engraved,
        label: STATES_EN[row.state] ?? row.label,
    };
});

const ENGLISH =
    "zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen".split(
        " ",
    );
export const inEnglishWords = (n: number) => ENGLISH[n] ?? String(n);

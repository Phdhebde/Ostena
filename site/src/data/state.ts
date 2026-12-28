import docs from "./docs.json";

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

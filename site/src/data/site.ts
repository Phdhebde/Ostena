export const REPO = "https://github.com/Phdhebde/Ostena";

/** A path of the site, with its base. */
export const url = (path = "") => `${import.meta.env.BASE_URL.replace(/\/$/, "")}/${path}`;

/** The same, with the origin: what search engines and social networks need. */
export const absolute = (path = "") => new URL(url(path), import.meta.env.SITE).href;

export const NAV = [
    { path: "console/", label: "La console" },
    { path: "securite/", label: "Sécurité" },
    { path: "etat/", label: "État du projet" },
    { path: "comprendre/bastion-administration/", label: "Comprendre" },
    { path: "documentation/", label: "Documentation" },
];

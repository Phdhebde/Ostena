export const REPO = "https://github.com/Phdhebde/Ostena";

export type Lang = "fr" | "en";

/** The pages of the site, by the key both languages share. The guides keep their French path under en/. */
export const PATHS = {
    home: { fr: "", en: "en/" },
    console: { fr: "console/", en: "en/console/" },
    security: { fr: "securite/", en: "en/security/" },
    state: { fr: "etat/", en: "en/status/" },
    understand: { fr: "comprendre/bastion-administration/", en: "en/understand/bastion-host/" },
    docs: { fr: "documentation/", en: "en/documentation/" },
    legal: { fr: "mentions/", en: "en/legal/" },
} as const;
export type PageKey = keyof typeof PATHS;

/** A path of the site, with its base. */
export const url = (path = "") => `${import.meta.env.BASE_URL.replace(/\/$/, "")}/${path}`;

/** The same, with the origin: what search engines and social networks need. */
export const absolute = (path = "") => new URL(url(path), import.meta.env.SITE).href;

export const NAV: { key: PageKey; fr: string; en: string }[] = [
    { key: "console", fr: "La console", en: "The console" },
    { key: "security", fr: "Sécurité", en: "Security" },
    { key: "state", fr: "État du projet", en: "Project status" },
    { key: "understand", fr: "Comprendre", en: "Understand" },
    { key: "docs", fr: "Documentation", en: "Documentation" },
];

/** The breadcrumb of a page, for search engines. */
export const crumbs = (lang: Lang, name: string, path: string) => ({
    "@type": "BreadcrumbList",
    itemListElement: [
        { "@type": "ListItem", position: 1, name: "Ostena", item: absolute(PATHS.home[lang]) },
        { "@type": "ListItem", position: 2, name, item: absolute(path) },
    ],
});

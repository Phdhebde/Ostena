import { existsSync, readFileSync } from "node:fs";
import sitemap from "@astrojs/sitemap";
import starlight from "@astrojs/starlight";
import { defineConfig, passthroughImageService } from "astro/config";

// Written by scripts/docs.mjs, which every command of package.json runs first.
const docs = new URL("./src/data/docs.json", import.meta.url);
const { sidebar, english } = existsSync(docs)
    ? JSON.parse(readFileSync(docs, "utf8"))
    : { sidebar: [], english: [] };

/** A guide shown in French under en/, for want of a translation: only its French page is announced. */
const stand = (page) => {
    const guide = new URL(page).pathname.match(/^\/Ostena\/en\/(documentation\/.+)\/$/)?.[1];
    return guide !== undefined && !english.includes(guide);
};

export default defineConfig({
    site: "https://phdhebde.github.io",
    base: "/Ostena",
    trailingSlash: "always",
    image: { service: passthroughImageService() },
    integrations: [
        sitemap({ filter: (page) => !stand(page) }),
        starlight({
            title: "Ostena",
            description: "Documentation d'Ostena, bastion d'administration libre.",
            locales: { root: { label: "Français", lang: "fr" }, en: { label: "English", lang: "en" } },
            favicon: "/favicon.svg",
            customCss: ["./src/styles/fonts.css", "./src/styles/base.css", "./src/styles/docs.css"],
            components: {
                Header: "./src/components/DocsHeader.astro",
                MarkdownContent: "./src/components/DocsContent.astro",
                PageTitle: "./src/components/DocsTitle.astro",
                Head: "./src/components/DocsHead.astro",
            },
            disable404Route: true,
            credits: false,
            lastUpdated: true,
            sidebar,
        }),
    ],
});

import { existsSync, readFileSync } from "node:fs";
import starlight from "@astrojs/starlight";
import { defineConfig, passthroughImageService } from "astro/config";

// Written by scripts/docs.mjs, which every command of package.json runs first.
const docs = new URL("./src/data/docs.json", import.meta.url);
const sidebar = existsSync(docs) ? JSON.parse(readFileSync(docs, "utf8")).sidebar : [];

export default defineConfig({
    site: "https://phdhebde.github.io",
    base: "/Ostena",
    trailingSlash: "always",
    image: { service: passthroughImageService() },
    integrations: [
        starlight({
            title: "Ostena",
            description: "Documentation d'Ostena, bastion d'administration libre.",
            locales: { root: { label: "Français", lang: "fr" } },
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

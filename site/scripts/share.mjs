// Draws the pictures shown when a page is shared (public/partage/*.jpg, 1200 x 630),
// from the scenes themselves. To run again only when a scene or a title changes:
//
//   npm run build && npx astro preview &
//   node scripts/share.mjs
//
// It needs Playwright and Chromium, which the site does not depend on: the pictures are committed.
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright");
const origin = process.argv[2] ?? "http://localhost:4321/Ostena/";
const pages = {
    accueil: "",
    securite: "securite/",
    etat: "etat/",
    comprendre: "comprendre/bastion-administration/",
    documentation: "documentation/",
    console: "console/",
    "en-accueil": "en/",
    "en-securite": "en/security/",
    "en-etat": "en/status/",
    "en-comprendre": "en/understand/bastion-host/",
    "en-documentation": "en/documentation/",
    "en-console": "en/console/",
};

const browser = await chromium.launch({ args: ["--enable-unsafe-swiftshader"] });
for (const [name, path] of Object.entries(pages)) {
    const page = await browser.newPage({ viewport: { width: 1200, height: 630 } });
    await page.goto(origin + path);
    await page.addStyleTag({
        content:
            ".top nav, .top .btn, .btns, .dfind, .pitch .small, .now, .note2, .expanel { display: none !important } .gl { animation: none !important } .w-etat, .w-etat .stage { min-height: 0 !important } .etxt .lead { display: none } .w-etat .gl { transform: translateY(70px) }",
    });
    if (name.endsWith("console")) {
        await page.addStyleTag({ content: ".visit { padding: 90px 5vw 40px } .con { height: 480px }" });
        await page.waitForTimeout(500);
    } else {
        await page.waitForFunction(() => window.__scene);
        await page.evaluate(() => document.fonts.ready.then(() => window.__scene.draw(0, 9)));
    }
    await page.screenshot({ path: `public/partage/${name}.jpg`, type: "jpeg", quality: 84 });
    await page.close();
}
await browser.close();

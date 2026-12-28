// The scene weighs more than the rest of the page: it loads once the page is readable.
const load = () => import("./scene.js").catch(() => document.documentElement.classList.add("flat"));
for (const figure of document.querySelectorAll(".sim")) figure.hidden = false;
if ("requestIdleCallback" in window) requestIdleCallback(load, { timeout: 600 });
else setTimeout(load, 100);

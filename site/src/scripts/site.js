// Header, copy buttons, table of contents: what every page of the site shares.
import { tr } from "./lang.js";

const root = document.documentElement;
const top = document.querySelector(".top");
const menu = document.querySelector(".menu");
const opening = document.querySelector("main > :first-child");
const toc = document.querySelector(".toc");

menu.addEventListener("click", () => {
    menu.setAttribute("aria-expanded", String(top.classList.toggle("open")));
});
addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !top.classList.contains("open")) return;
    top.classList.remove("open");
    menu.setAttribute("aria-expanded", "false");
    menu.focus();
});

const onScroll = () => {
    if (top.dataset.over) {
        const over = opening.getBoundingClientRect().bottom > 72;
        top.classList.toggle("over", over);
        top.classList.toggle("ink", over && top.dataset.over === "light");
    }
    if (toc) {
        const links = [...toc.querySelectorAll('a[href^="#"]')];
        const past = links.filter(
            (link) =>
                document.getElementById(decodeURIComponent(link.hash.slice(1)))?.getBoundingClientRect().top <
                140,
        );
        const at = past.at(-1) ?? links[0];
        for (const link of links) link.classList.toggle("at", link === at);
    }
};
addEventListener("scroll", onScroll, { passive: true });
onScroll();

const calm = matchMedia("(prefers-reduced-motion: reduce)");
calm.addEventListener("change", () => root.classList.toggle("still", calm.matches));

for (const button of document.querySelectorAll(".code button")) {
    button.addEventListener("click", async () => {
        try {
            const text = button.parentNode.querySelector("pre").innerText;
            await navigator.clipboard.writeText(text.replace(/^#.*\n/gm, ""));
            button.textContent = tr("Copié", "Copied");
        } catch {
            button.textContent = tr("À copier à la main", "Copy it by hand");
        }
        setTimeout(() => (button.textContent = tr("Copier", "Copy")), 1800);
    });
}

// On a phone, each cell of a stacked table carries the name of its column.
for (const table of document.querySelectorAll(".stack")) {
    const names = [...table.querySelectorAll("th")].map((cell) => cell.textContent);
    for (const row of table.querySelectorAll("tbody tr"))
        [...row.cells].forEach((cell, i) => (cell.dataset.l = names[i]));
}

// Search of the documentation from its home page, with the index Starlight builds (Pagefind).
import { tr } from "./lang.js";

const field = document.querySelector("#dq");
const results = document.querySelector(".res");
let engine;
let turn = 0;

const line = (text) => {
    const p = document.createElement("p");
    p.style.padding = "12px 16px";
    p.textContent = text;
    results.replaceChildren(p);
};

const load = () => {
    engine ??= import(
        /* @vite-ignore */ `${import.meta.env.BASE_URL.replace(/\/$/, "")}/pagefind/pagefind.js`
    );
    return engine;
};
field.addEventListener("focus", () => load().catch(() => {}), { once: true });

field.addEventListener("input", async () => {
    const mine = ++turn;
    const query = field.value.trim();
    results.hidden = !query;
    if (!query) return;
    try {
        const { search } = await load();
        const found = await search(query);
        const pages = await Promise.all(found.results.slice(0, 6).map((result) => result.data()));
        if (mine !== turn) return;
        if (!pages.length)
            return line(
                tr(
                    "Aucun résultat. Essayez un mot plus court, ou un code d’erreur comme AUD-E013.",
                    "No result. Try a shorter word, or an error code such as AUD-E013.",
                ),
            );
        results.replaceChildren(
            ...pages.map((page) => {
                const section = page.sub_results.find((part) => part.url !== page.url) ?? page;
                const link = document.createElement("a");
                const note = document.createElement("span");
                link.href = section.url;
                link.textContent = page.meta.title;
                note.textContent =
                    section === page ? page.excerpt.replace(/<[^>]+>/g, "").slice(0, 110) : section.title;
                link.append(note);
                return link;
            }),
        );
    } catch {
        if (mine === turn)
            line(
                tr(
                    "La recherche n’a pas pu se charger. Le sommaire ci-dessous mène à chaque guide.",
                    "The search could not load. The list below leads to every guide.",
                ),
            );
    }
});

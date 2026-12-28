import { tr } from "./lang.js";

const $ = (s, r = document) => r.querySelector(s),
    $$ = (s, r = document) => [...r.querySelectorAll(s)];
const calm = matchMedia("(prefers-reduced-motion: reduce)");

/* ---------- the screens of the product ---------- */
const tabs = $$(".tabs button"),
    shots = $$(".shot img");
let cur = -1;
const sel = (i) => {
    if (i === cur) return;
    cur = i;
    tabs.forEach((b, j) => {
        b.setAttribute("aria-selected", j === i);
        b.tabIndex = j === i ? 0 : -1;
    });
    shots.forEach((m, j) => {
        const d = j - i;
        m.style.setProperty("--d", Math.max(0, d));
        m.classList.toggle("gone", d < 0);
        m.classList.toggle("on", !d);
        m.style.zIndex = 9 - d;
        m.toggleAttribute("aria-hidden", !!d);
    });
};
// on a large screen, scrolling leafs through the screens; elsewhere, one touches the tabs
const prod = $(".prod"),
    pinned = () => innerWidth > 1000 && innerHeight > 640 && !calm.matches;
function deck() {
    if (!pinned()) return;
    const r = prod.getBoundingClientRect(),
        q = -r.top / (r.height - innerHeight);
    sel(Math.max(0, Math.min(tabs.length - 1, Math.floor(q * tabs.length))));
}
const pickTab = (i) => {
    if (pinned()) {
        const y = prod.getBoundingClientRect().top + scrollY,
            h = prod.offsetHeight - innerHeight;
        scrollTo({ top: y + (h * (i + 0.5)) / tabs.length, behavior: "smooth" });
    } else sel(i);
};
tabs.forEach((b, i) => {
    b.onclick = () => pickTab(i);
    b.onkeydown = (e) => {
        const d = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
        if (d) {
            e.preventDefault();
            const n = (i + d + tabs.length) % tabs.length;
            pickTab(n);
            tabs[n].focus({ preventScroll: true });
        }
    };
});
sel(0);

addEventListener("scroll", deck, { passive: true });
deck();

/* ---------- the sealed chain: SHA-256 from the browser, in the page ---------- */
const base = [
    tr("09:02 ouvre srv-paie", "09:02 opens payroll"),
    "09:04 sudo -i",
    tr("09:11 export paie.csv", "09:11 export pay.csv"),
    "09:12 rm audit.log",
    tr("09:14 quitte srv-paie", "09:14 leaves payroll"),
];
let rec = base.slice(),
    seal = [],
    head = "",
    gone = -1;
const sha = async (s) =>
    [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))]
        .map((x) => x.toString(16).padStart(2, "0"))
        .join("");
const calc = async () => {
    let p = "0".repeat(64);
    const out = [];
    for (const [i, t] of rec.entries()) out.push(i === gone ? null : (p = await sha(p + t)));
    return out;
};
const box = $(".links");
box.innerHTML = base
    .map(
        (_, i) =>
            `<div class="link"><div class="bars" aria-hidden="true">${"<b></b>".repeat(16)}</div><label for="r${i}">${tr("Événement", "Event")} ${i + 1}</label><input id="r${i}" maxlength="60" autocomplete="off" spellcheck="false"><div class="h"></div></div>`,
    )
    .join("");
const links = $$(".link"),
    ver = $(".verdict"),
    btnF = $("#forge");
let turn = 0;
async function show() {
    const mine = ++turn,
        c = await calc();
    if (mine !== turn) return;
    let first = -1;
    links.forEach((l, i) => {
        const bad = c[i] !== seal[i];
        if (bad && first < 0) first = i;
        l.classList.toggle("bad", bad);
        l.classList.toggle("gone", i === gone);
        const inp = $("input", l);
        if (inp.value !== rec[i]) inp.value = rec[i];
        inp.disabled = i === gone;
        const h = c[i] || "0".repeat(64);
        $$("b", l).forEach(
            (b, j) =>
                (b.style.height = c[i]
                    ? 10 + (parseInt(h.slice(j * 2, j * 2 + 2), 16) / 255) * 62 + "%"
                    : "3px"),
        );
        $(".h", l).textContent = c[i] ? h.slice(0, 12) + "…" : tr("ligne effacée", "line deleted");
    });
    const end = c.filter(Boolean).pop();
    let t,
        d,
        bad = true;
    if (first >= 0) {
        t =
            gone >= 0
                ? tr("Une ligne manque.", "A line is missing.")
                : tr("Falsifié à partir de l’événement ", "Forged from event ") + (first + 1) + ".";
        d = tr(
            "L’empreinte ne correspond plus au sceau, et chaque maillon qui suit dépend du précédent : tout casse derrière.",
            "The fingerprint no longer matches the seal, and every later link depends on the one before it: everything breaks behind.",
        );
    } else if (end !== head) {
        t = tr("Refait, mais trahi.", "Rebuilt, but betrayed.");
        d = tr(
            "Vous avez tout recalculé et la chaîne se tient de nouveau. Mais la tête conservée hors du bastion dit autre chose. L’auditeur le voit.",
            "You recomputed everything and the chain holds again. But the head kept outside the bastion says otherwise. The auditor sees it.",
        );
    } else {
        bad = false;
        t = tr("Chaîne intacte.", "Chain intact.");
        d = tr(
            "Chaque événement est scellé avec l’empreinte du précédent. Changez un seul caractère.",
            "Each event is sealed with the fingerprint of the previous one. Change a single character.",
        );
    }
    ver.classList.toggle("bad", bad);
    $("strong", ver).textContent = t;
    $("p", ver).textContent = d;
    btnF.disabled = first < 0;
    btnF.style.opacity = first < 0 ? 0.45 : 1;
}
links.forEach(
    (l, i) =>
        ($("input", l).oninput = (e) => {
            rec[i] = e.target.value;
            show();
        }),
);
$("#drop").onclick = () => {
    gone = gone === 3 ? -1 : 3;
    $("#drop").textContent =
        gone === 3
            ? tr("Remettre la ligne", "Put the line back")
            : tr("Effacer « rm audit.log »", "Delete “rm audit.log”");
    show();
};
btnF.onclick = async () => {
    seal = await calc();
    show();
};
async function reset() {
    rec = base.slice();
    gone = -1;
    $("#drop").textContent = tr("Effacer « rm audit.log »", "Delete “rm audit.log”");
    seal = await calc();
    head = seal[4];
    show();
}
$("#reset").onclick = reset;
reset();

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
    "09:02 ouvre srv-paie",
    "09:04 sudo -i",
    "09:11 export paie.csv",
    "09:12 rm audit.log",
    "09:14 quitte srv-paie",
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
            `<div class="link"><div class="bars" aria-hidden="true">${"<b></b>".repeat(16)}</div><label for="r${i}">Événement ${i + 1}</label><input id="r${i}" maxlength="60" autocomplete="off" spellcheck="false"><div class="h"></div></div>`,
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
        $(".h", l).textContent = c[i] ? h.slice(0, 12) + "…" : "ligne effacée";
    });
    const end = c.filter(Boolean).pop();
    let t,
        d,
        bad = true;
    if (first >= 0) {
        t = gone >= 0 ? "Une ligne manque." : "Falsifié à partir de l’événement " + (first + 1) + ".";
        d =
            "L’empreinte ne correspond plus au sceau, et chaque maillon qui suit dépend du précédent : tout casse derrière.";
    } else if (end !== head) {
        t = "Refait, mais trahi.";
        d =
            "Vous avez tout recalculé et la chaîne se tient de nouveau. Mais la tête conservée hors du bastion dit autre chose. L’auditeur le voit.";
    } else {
        bad = false;
        t = "Chaîne intacte.";
        d = "Chaque événement est scellé avec l’empreinte du précédent. Changez un seul caractère.";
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
    $("#drop").textContent = gone === 3 ? "Remettre la ligne" : "Effacer « rm audit.log »";
    show();
};
btnF.onclick = async () => {
    seal = await calc();
    show();
};
async function reset() {
    rec = base.slice();
    gone = -1;
    $("#drop").textContent = "Effacer « rm audit.log »";
    seal = await calc();
    head = seal[4];
    show();
}
$("#reset").onclick = reset;
reset();

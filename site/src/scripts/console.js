// A playable visit: a small reconstruction of the portal, with the real sequence of a
// request, its approval, a session, its end and its trace. Nothing leaves the page.
const $ = (s, r = document) => r.querySelector(s),
    $$ = (s, r = document) => [...r.querySelectorAll(s)];
const con = $(".con"),
    desk = $(".desk"),
    calm = matchMedia("(prefers-reduced-motion: reduce)");
const LOGO =
    '<svg viewBox="12 12 104 104" aria-hidden="true"><path d="M83.08 90.53A36 36 0 1 0 44.92 90.53" fill="none" stroke="currentColor" stroke-width="10" stroke-linecap="round"/><rect x="59" y="70" width="10" height="38" rx="5"/></svg>';
const esc = (s) =>
    s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const STEPS = [
    {
        u: "k",
        t: "Demander un accès",
        w: "Vous êtes Karim, administrateur système. La base de production vous est fermée. Touchez sa tuile, dites pourquoi, et envoyez.",
    },
    {
        u: "m",
        t: "Donner l’accord",
        w: "Vous êtes Marc, responsable. La demande de Karim vient d’arriver, avec son motif et sa durée. Acceptez-la.",
    },
    {
        u: "k",
        t: "Travailler",
        w: "De retour chez Karim. La tuile s’est ouverte : entrez, puis tapez ce que vous voulez dans le terminal. Essayez « ls », « cat clients.csv » ou « rm audit.log ».",
    },
    {
        u: "m",
        t: "Couper la session",
        w: "Marc voit ce que tape Karim, au moment où il le tape. Karim en est prévenu. Coupez la session.",
    },
    {
        u: "m",
        t: "Retrouver la trace",
        w: "Tout est au journal, y compris l’accord de Marc et la coupure. Rejouez la session : ce sont vos propres frappes.",
    },
    {
        u: "m",
        t: "La trace reste.",
        w: "Karim n’a jamais eu le mot de passe de la base, son accès avait une fin, et ce qu’il a fait se revoit à la seconde près.",
    },
];
let S,
    timers = [];
const later = (f, ms) => {
    const i = setTimeout(f, ms);
    timers.push(i);
    return i;
};
const clock = () => new Date().toLocaleTimeString("fr-FR");
const log = (e, who, dest, tag = "") => S.log.unshift({ h: clock(), e, who, dest, tag });
const PROMPT = '<span class="pr">postgres@db-prod:~$</span> ';
const FILES = {
    "clients.csv": "id;nom;ville\n1;Atelier Morel;Lyon\n2;Boulangerie Sud;Nîmes\n3;Garage du Port;Brest",
    "sauvegarde.sh": "#!/bin/sh\npg_dump paie | gzip > /srv/sauvegardes/paie.sql.gz",
    "audit.log": "09:02 connexion postgres\n09:04 vacuum paie\n09:11 connexion postgres",
};
function run(c) {
    const [k, ...a] = c.trim().split(/\s+/),
        f = a.filter((x) => x[0] !== "-")[0];
    if (!k) return "";
    if (k === "ls") return Object.keys(S.fs).join("  ");
    if (k === "cat")
        return f ? (S.fs[f] ?? `cat: ${f}: Aucun fichier de ce nom`) : "cat: donnez un nom de fichier";
    if (k === "rm") {
        if (!f) return "rm: donnez un nom de fichier";
        if (!(f in S.fs)) return `rm: ${f}: Aucun fichier de ce nom`;
        delete S.fs[f];
        return "";
    }
    if (k === "whoami") return "postgres";
    if (k === "id") return "uid=26(postgres) gid=26(postgres)";
    if (k === "hostname") return "db-prod";
    if (k === "pwd") return "/var/lib/postgresql";
    if (k === "date") return new Date().toLocaleString("fr-FR");
    if (k === "echo") return a.join(" ");
    if (k === "uptime") return " 41 jours, charge moyenne : 0,42 0,38 0,35";
    if (k === "sudo") return "postgres n’est pas dans le fichier sudoers.";
    if (k === "psql")
        return "psql (16.4)\n base   | taille\n--------+--------\n paie   | 4,1 Go\n rh     | 812 Mo";
    if (k === "help") return "ls, cat, rm, whoami, hostname, uptime, psql, date, echo, clear, exit";
    return `${k}: commande introuvable. « help » donne la liste.`;
}
const head = (on) => {
    const k = S.u === "k",
        it = k
            ? ["Accueil", "Mes demandes", "Historique"]
            : ["Accueil", "Mes demandes", "Historique", "Administration"];
    return `<header class="ch"><span class="cl">${LOGO}ostena</span><nav>${it.map((x) => `<span class="${x === on ? "on" : ""}">${x}</span>`).join("")}</nav><span class="av" title="${k ? "Karim Benali" : "Marc Lefèvre"}">${k ? "KB" : "ML"}</span></header>`;
};
const side = (on) =>
    `<aside class="cs"><b>Accès</b>${[["Qui va où"], ["Demandes à valider", S.req && !S.ok ? 1 : 0], ["Accès à vérifier", 12]].map(i).join("")}<b>Suivi</b>${[["Sessions en cours", S.live ? 1 : 0], ["Toutes les sessions"], ["Journal"]].map(i).join("")}</aside>`
        .replace(`>${on}<`, ` class="on">${on}<`)
        .replace('<span class="it" class="on">', '<span class="it on">');
function i([n, c]) {
    return `<span class="it">${n}${c ? `<i>${c}</i>` : ""}</span>`;
}
const term = (id, ro) =>
    `<div class="tm" id="${id}"><pre></pre>${ro ? "" : `<label class="in">${PROMPT}<input aria-label="Commande" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="80"></label>`}</div>`;
const fill = () =>
    $$(".tm pre", con).forEach((p) => {
        if (!p.dataset.replay) {
            p.innerHTML = S.out;
            p.parentNode.scrollTop = 1e6;
        }
    });
const V = {
    home() {
        const ok = S.ok;
        return (
            head("Accueil") +
            `<div class="chome"><div class="chero"><h3>Bonjour Karim,<br>où allez-vous ?</h3>${LOGO}</div><div class="tiles">
 <button class="tl t1 " data-n><u class="ar a1"></u>Serveur de test<small>Terminal</small></button><button class="tl t2" data-n><u class="ar a2"></u>Mon poste au bureau<small>Bureau Windows</small></button><button class="tl t3" data-n><svg class="ar" viewBox="0 0 120 40" aria-hidden="true"><path d="M2 34 20 22 36 30 58 10 74 20 92 6 118 2"/></svg>Supervision<small>Application web</small></button>
 <button class="tl ${ok ? "t4 hint" : S.req ? "lock" : "lock hint"}" id="db">${ok ? '<u class="ar a4">~ $ <i></i></u>' : '<svg class="ar ck" viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="17"/><path d="M20 10v10l7 5"/></svg>'}Base de production<small>${ok ? "Ouverte pour " + S.dur : S.req ? "En attente de Marc" : "Sur demande"}</small></button>
 <button class="tl t4" data-n><u class="ar a4">~ $ <i></i></u>Commutateur central<small>Terminal</small></button><button class="tl t3" data-n><svg class="ar" viewBox="0 0 120 40" aria-hidden="true"><path d="M2 30 24 32 40 14 62 24 80 8 118 14"/></svg>Pare-feu Paris<small>Application web</small></button><button class="tl t2" data-n><u class="ar a2"></u>Console du rack 12<small>Écran distant</small></button></div></div>`
        );
    },
    ask() {
        return (
            V.home() +
            `<div class="dlg"><form class="card"><h3>Demander la base de production</h3><label>Pourquoi ?<input id="why" maxlength="70" value="${esc(S.why)}" autocomplete="off"></label><fieldset><legend>Pendant combien de temps ?</legend>${["30 min", "1 h", "2 h"].map((d) => `<label class="ch1"><input type="radio" name="d" value="${d}" ${d === S.dur ? "checked" : ""}><span>${d}</span></label>`).join("")}</fieldset><button class="cb hint" type="submit">Envoyer à Marc</button></form></div>`
        );
    },
    valid() {
        return (
            head("Administration") +
            `<div class="cb2">${side("Demandes à valider")}<div class="cm"><h3>Demandes à valider</h3><div class="card rq"><div class="map"><span class="p">KB</span><svg viewBox="0 0 200 40" preserveAspectRatio="none" aria-hidden="true"><path d="M0 20C70 20 130 20 200 20" class="${S.ok ? "go" : ""}"/></svg><span class="s">Base de production<small>postgres</small></span></div><p><b>Karim Benali</b> demande la base de production pendant <b>${S.dur}</b>.</p><blockquote>${esc(S.why)}</blockquote><div class="r"><button class="cb hint" id="yes">Accepter</button><button class="cb g" id="no">Refuser</button></div></div></div></div>`
        );
    },
    term() {
        return `<div class="tfull"><div class="pillbar">${LOGO}<b>Base de production</b><span class="rec">Enregistré</span>${S.watch ? '<span class="see">Observée en direct</span>' : ""}<span class="left">${S.dur}</span><button class="cb" id="quit">Quitter</button></div>${term("t1")}</div>`;
    },
    cut() {
        return `<div class="tfull"><div class="cutmsg"><h3>Session coupée par Marc Lefèvre.</h3><p>La connexion à la base de production est fermée.</p></div></div>`;
    },
    live() {
        return (
            head("Administration") +
            `<div class="cb2">${side("Sessions en cours")}<div class="cm"><h3>Sessions en cours</h3><div class="card lv"><div class="r sp"><div><b>Karim Benali</b> sur <b>Base de production</b><small>SSH, compte postgres, <span class="rec">en direct</span></small></div><button class="cb hint" id="kill">Couper la session</button></div>${term("t2", 1)}</div></div></div>`
        );
    },
    log() {
        return (
            head("Administration") +
            `<div class="cb2">${side("Journal")}<div class="cm"><h3>Journal</h3><div class="card jr">${S.log.map((l, n) => `<div class="lr" style="--n:${n}"><time>${l.h}</time><b>${l.e}${l.tag ? ` <em>${l.tag}</em>` : ""}</b><span>${l.who}</span><span>${l.dest}</span></div>`).join("")}</div><button class="cb hint" id="play">Rejouer la session</button></div></div>`
        );
    },
    replay() {
        return (
            head("Administration") +
            `<div class="cb2">${side("Toutes les sessions")}<div class="cm"><h3>Karim Benali, base de production</h3><div class="card lv">${term("t3", 1)}<div class="tl2"><i></i></div></div></div></div>`
        );
    },
};
function render(v) {
    S.v = v;
    con.dataset.s = v;
    con.innerHTML = V[v]();
    fill();
    $$("[data-n]", con).forEach(
        (b) =>
            (b.onclick = () =>
                say("Cette tuile s’ouvrirait aussi. Pour la visite, touchez « Base de production ».")),
    );
    const on = (id, f) => {
        const e = $("#" + id, con);
        if (e) e.onclick = f;
    };
    on("db", () => (S.ok ? open() : S.req ? 0 : render("ask")));
    on("yes", accept);
    on("no", () =>
        say("Karim serait prévenu et l’accès resterait fermé. Pour continuer la visite, acceptez."),
    );
    on("quit", quit);
    on("kill", kill);
    on("play", replay);
    const f = $("form", con);
    if (f) {
        f.onsubmit = (e) => {
            e.preventDefault();
            S.why = $("#why").value.trim() || S.why;
            S.dur = $("input[name=d]:checked", f).value;
            send();
        };
        if (matchMedia("(hover:hover)").matches) $("#why").focus({ preventScroll: true });
    }
    const t = $("#t1 input", con);
    if (t) {
        t.onkeydown = (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                const c = t.value;
                t.value = "";
                type(c);
            }
        };
        $("#t1").onclick = () => t.focus({ preventScroll: true });
        if (matchMedia("(hover:hover)").matches) t.focus({ preventScroll: true });
    }
}
const what = $(".now .what");
function say(t) {
    what.textContent = t;
    what.classList.remove("fl");
    void what.offsetWidth;
    what.classList.add("fl");
}
function step(n, v) {
    const flip = S.n !== undefined && STEPS[n].u !== S.u;
    S.n = n;
    S.u = STEPS[n].u;
    $(".now h2").textContent = STEPS[n].t;
    what.textContent = STEPS[n].w;
    $(".now .who").textContent = S.u === "k" ? "Écran de Karim" : "Écran de Marc";
    $$(".steps li").forEach((l, j) => {
        l.className = j < n ? "did" : j === n ? "at" : "";
        j === n ? l.setAttribute("aria-current", "step") : l.removeAttribute("aria-current");
    });
    $("#vdo").textContent = n === 5 ? "Installer en local" : "Faire à ma place";
    if (flip && !calm.matches) {
        desk.classList.add("fo");
        later(() => {
            render(v);
            desk.classList.remove("fo");
            desk.classList.add("fi");
            void desk.offsetWidth;
            desk.classList.remove("fi");
        }, 330);
    } else render(v);
    if (n && innerWidth <= 1000)
        $(".now").scrollIntoView({ block: "start", behavior: calm.matches ? "auto" : "smooth" });
}
function send() {
    if (S.req) return;
    S.req = true;
    log("Accès demandé", "k.benali", "Base de production");
    step(1, "valid");
}
function accept() {
    if (S.ok) return;
    S.ok = true;
    log("Accès accordé, " + S.dur, "m.lefevre", "Base de production");
    const p = $(".map path", con);
    p && p.classList.add("go");
    later(() => step(2, "home"), calm.matches ? 300 : 1000);
}
function open() {
    if (S.live) return;
    S.live = true;
    S.out = '<span class="dim">Session enregistrée. Fin prévue dans ' + S.dur + ".</span>\n";
    log("Session ouverte", "k.benali", "Base de production");
    render("term");
}
function type(c) {
    if (!S.live) return;
    S.cmds.push(c);
    if (c.trim() === "exit") {
        quit();
        return;
    }
    if (c.trim() === "clear") {
        S.out = "";
    } else {
        const r = run(c);
        S.out += PROMPT + esc(c) + "\n" + (r ? esc(r) + "\n" : "");
    }
    S.hist.push(c);
    fill();
    if (/^rm\s+audit\.log/.test(c.trim()))
        say("Le fichier a disparu du serveur. Pas la trace : elle est déjà hors de sa portée.");
    if (S.n === 2 && S.hist.filter((x) => x.trim()).length >= 3 && !S.adv) {
        S.adv = true;
        later(watch, 1800);
    }
}
function watch() {
    if (!S.live || S.n !== 2) return;
    S.watch = true;
    log("Session observée", "m.lefevre", "Base de production");
    render("term");
    later(() => S.n === 2 && S.live && step(3, "live"), 1300);
}
function quit() {
    if (S.n !== 2) return;
    if (!S.hist.length) return say("Tapez au moins une commande avant de partir : « ls », par exemple.");
    watch();
}
function kill() {
    if (!S.live) return;
    S.live = false;
    log("Session coupée", "m.lefevre", "Base de production", "Coupée");
    S.out += '<span class="bad">Session coupée par Marc Lefèvre.</span>\n';
    fill();
    const b = $("#kill", con);
    if (b) {
        b.disabled = true;
        b.textContent = "Session coupée";
    }
    later(() => step(4, "log"), calm.matches ? 500 : 1500);
}
function replay() {
    render("replay");
    const p = $("#t3 pre", con),
        bar = $(".tl2 i", con);
    p.dataset.replay = 1;
    p.innerHTML = "";
    const cmds = S.hist.slice(-7),
        keep = S.fs;
    S.fs = { ...FILES };
    let html = "",
        tot = cmds.join("").length + cmds.length * 8 || 1,
        did = 0;
    const end = () => {
        S.fs = keep;
        p.innerHTML = html + '<span class="bad">Session coupée par Marc Lefèvre.</span>';
        bar.style.width = "100%";
        log("Enregistrement regardé", "m.lefevre", "Base de production");
        later(() => step(5, "log"), 1700);
    };
    const next = (n) => {
        if (n >= cmds.length) return end();
        const c = cmds[n];
        let k = 0;
        (function tick() {
            p.innerHTML = html + PROMPT + esc(c.slice(0, k)) + '<i class="cu"></i>';
            p.parentNode.scrollTop = 1e6;
            bar.style.width = (did / tot) * 100 + "%";
            if (k++ < c.length) {
                did++;
                later(tick, 45);
            } else {
                const r = c.trim() === "clear" ? ((html = ""), "") : run(c);
                html += c.trim() === "clear" ? "" : PROMPT + esc(c) + "\n" + (r ? esc(r) + "\n" : "");
                did += 8;
                later(() => next(n + 1), 380);
            }
        })();
    };
    calm.matches
        ? (cmds.forEach((c) => {
              const r = run(c);
              html += PROMPT + esc(c) + "\n" + (r ? esc(r) + "\n" : "");
          }),
          end())
        : next(0);
}
function auto() {
    if (S.busy) return;
    const v = S.v;
    if (S.n === 0) return v === "home" ? (render("ask"), later(() => S.v === "ask" && send(), 900)) : send();
    if (S.n === 1) return accept();
    if (S.n === 2) {
        if (!S.live) open();
        S.busy = true;
        const list = ["ls", "cat clients.csv", "rm audit.log"];
        const go = (n) => {
            if (n >= list.length || S.n !== 2) {
                S.busy = false;
                return;
            }
            const t = $("#t1 input", con),
                c = list[n];
            if (!t) {
                S.busy = false;
                return;
            }
            let k = 0;
            (function tick() {
                t.value = c.slice(0, k);
                if (k++ < c.length) later(tick, 55);
                else
                    later(() => {
                        t.value = "";
                        type(c);
                        later(() => go(n + 1), 450);
                    }, 200);
            })();
        };
        return later(() => go(0), 400);
    }
    if (S.n === 3) return kill();
    if (S.n === 4) return v === "log" ? replay() : 0;
    location.href = con.dataset.next;
}
function start() {
    timers.forEach(clearTimeout);
    timers = [];
    S = {
        u: "k",
        req: false,
        ok: false,
        live: false,
        watch: false,
        why: "Vérifier la sauvegarde de cette nuit",
        dur: "1 h",
        log: [],
        cmds: [],
        hist: [],
        fs: { ...FILES },
        out: "",
    };
    log("Connexion à Ostena", "k.benali", "Portail");
    step(0, "home");
}
$(".steps").innerHTML = STEPS.slice(0, 5)
    .map((s) => `<li>${s.t}</li>`)
    .join("");
$("#vdo").onclick = auto;
$("#vre").onclick = start;
start();
// the window follows the mouse a little, and stands straight as soon as one works in it
const wrap = $(".deskwrap");
addEventListener(
    "pointermove",
    (e) => {
        if (e.pointerType !== "mouse" || calm.matches || innerWidth <= 1000) return;
        const inn = wrap.contains(e.target);
        desk.style.setProperty("--ry", inn ? "0deg" : -7 + (e.clientX / innerWidth - 0.5) * 6 + "deg");
        desk.style.setProperty("--rx", inn ? "0deg" : 3 - (e.clientY / innerHeight - 0.5) * 5 + "deg");
    },
    { passive: true },
);

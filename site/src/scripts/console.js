// A playable visit: a small reconstruction of the portal, with the real sequence of a
// request, its approval, a session, its end and its trace. Nothing leaves the page.
import { tr } from "./lang.js";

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
        t: tr("Demander un accès", "Request access"),
        w: tr(
            "Vous êtes Karim, administrateur système. La base de production vous est fermée. Touchez sa tuile, dites pourquoi, et envoyez.",
            "You are Karim, a system administrator. The production database is closed to you. Touch its tile, say why, and send.",
        ),
    },
    {
        u: "m",
        t: tr("Donner l’accord", "Approve it"),
        w: tr(
            "Vous êtes Marc, responsable. La demande de Karim vient d’arriver, avec son motif et sa durée. Acceptez-la.",
            "You are Marc, Karim’s manager. Karim’s request has just arrived, with its reason and duration. Approve it.",
        ),
    },
    {
        u: "k",
        t: tr("Travailler", "Work"),
        w: tr(
            "De retour chez Karim. La tuile s’est ouverte : entrez, puis tapez ce que vous voulez dans le terminal. Essayez « ls », « cat clients.csv » ou « rm audit.log ».",
            "Back to Karim. The tile is open: go in, then type whatever you like in the terminal. Try “ls”, “cat clients.csv” or “rm audit.log”.",
        ),
    },
    {
        u: "m",
        t: tr("Couper la session", "Cut the session"),
        w: tr(
            "Marc voit le terminal de Karim en direct. Karim en est prévenu. Coupez la session.",
            "Marc sees Karim’s terminal live, and Karim is told so. Cut the session.",
        ),
    },
    {
        u: "m",
        t: tr("Retrouver la trace", "Find the trace"),
        w: tr(
            "Tout est au journal, y compris l’accord de Marc et la coupure. Rejouez la session : ce sont vos propres commandes.",
            "Everything is in the audit log, including Marc’s approval and the cut. Replay the session: those are your own commands.",
        ),
    },
    {
        u: "m",
        t: tr("La trace reste.", "The trace remains."),
        w: tr(
            "Karim n’a jamais eu le mot de passe de la base, son accès avait une fin, et ce qu’il a fait se revoit à la seconde près.",
            "Karim never had the database password, the access had an end, and everything can be replayed to the second.",
        ),
    },
];
let S,
    timers = [];
const later = (f, ms) => {
    const i = setTimeout(f, ms);
    timers.push(i);
    return i;
};
const clock = () => new Date().toLocaleTimeString(tr("fr-FR", "en-GB"));
const log = (e, who, dest, tag = "") => S.log.unshift({ h: clock(), e, who, dest, tag });
const PROMPT = '<span class="pr">postgres@db-prod:~$</span> ';
const FILES = {
    "clients.csv": "id;name;city\n1;Atelier Morel;Lyon\n2;Boulangerie Sud;Nîmes\n3;Garage du Port;Brest",
    "sauvegarde.sh": "#!/bin/sh\npg_dump paie | gzip > /srv/sauvegardes/paie.sql.gz",
    "audit.log": "09:02 connexion postgres\n09:04 vacuum paie\n09:11 connexion postgres",
};
function run(c) {
    const [k, ...a] = c.trim().split(/\s+/),
        f = a.filter((x) => x[0] !== "-")[0];
    if (!k) return "";
    if (k === "ls") return Object.keys(S.fs).join("  ");
    if (k === "cat")
        return f
            ? (S.fs[f] ?? `cat: ${f}: ${tr("Aucun fichier de ce nom", "No such file")}`)
            : tr("cat: donnez un nom de fichier", "cat: give a file name");
    if (k === "rm") {
        if (!f) return tr("rm: donnez un nom de fichier", "rm: give a file name");
        if (!(f in S.fs)) return `rm: ${f}: ${tr("Aucun fichier de ce nom", "No such file")}`;
        delete S.fs[f];
        return "";
    }
    if (k === "whoami") return "postgres";
    if (k === "id") return "uid=26(postgres) gid=26(postgres)";
    if (k === "hostname") return "db-prod";
    if (k === "pwd") return "/var/lib/postgresql";
    if (k === "date") return new Date().toLocaleString(tr("fr-FR", "en-GB"));
    if (k === "echo") return a.join(" ");
    if (k === "uptime")
        return tr(" 41 jours, charge moyenne : 0,42 0,38 0,35", " 41 days, load average: 0.42 0.38 0.35");
    if (k === "sudo")
        return tr("postgres n’est pas dans le fichier sudoers.", "postgres is not in the sudoers file.");
    if (k === "psql")
        return tr(
            "psql (16.4)\n base   | taille\n--------+--------\n paie   | 4,1 Go\n rh     | 812 Mo",
            "psql (16.4)\n name    | size\n---------+--------\n payroll | 4.1 GB\n hr      | 812 MB",
        );
    if (k === "help") return "ls, cat, rm, whoami, hostname, uptime, psql, date, echo, clear, exit";
    return `${k}: ${tr("commande introuvable. « help » donne la liste.", "command not found. “help” lists them.")}`;
}
const HOME = [tr("Accueil", "Home"), tr("Mes demandes", "My requests"), tr("Historique", "History")];
const head = (on) => {
    const k = S.u === "k",
        it = k ? HOME : [...HOME, "Administration"];
    return `<header class="ch"><span class="cl">${LOGO}ostena</span><nav>${it.map((x) => `<span class="${x === on ? "on" : ""}">${x}</span>`).join("")}</nav><span class="av" title="${k ? "Karim Benali" : "Marc Lefèvre"}">${k ? "KB" : "ML"}</span></header>`;
};
const side = (on) =>
    `<aside class="cs"><b>${tr("Accès", "Access")}</b>${[[tr("Qui va où", "Who goes where")], [tr("Demandes à valider", "Requests to approve"), S.req && !S.ok ? 1 : 0], [tr("Accès à vérifier", "Access to review"), 12]].map(i).join("")}<b>${tr("Suivi", "Oversight")}</b>${[[tr("Sessions en cours", "Live sessions"), S.live ? 1 : 0], [tr("Toutes les sessions", "All sessions")], [tr("Journal", "Audit log")]].map(i).join("")}</aside>`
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
            head(HOME[0]) +
            `<div class="chome"><div class="chero"><h3>${tr("Bonjour Karim,<br>où allez-vous ?", "Hello Karim,<br>where to?")}</h3>${LOGO}</div><div class="tiles">
 <button class="tl t1 " data-n><u class="ar a1"></u>${tr("Serveur de test", "Test server")}<small>Terminal</small></button><button class="tl t2" data-n><u class="ar a2"></u>${tr("Mon poste au bureau", "My office PC")}<small>${tr("Bureau Windows", "Windows desktop")}</small></button><button class="tl t3" data-n><svg class="ar" viewBox="0 0 120 40" aria-hidden="true"><path d="M2 34 20 22 36 30 58 10 74 20 92 6 118 2"/></svg>${tr("Supervision", "Monitoring")}<small>${tr("Application web", "Web application")}</small></button>
 <button class="tl ${ok ? "t4 hint" : S.req ? "lock" : "lock hint"}" id="db">${ok ? '<u class="ar a4">~ $ <i></i></u>' : '<svg class="ar ck" viewBox="0 0 40 40" aria-hidden="true"><circle cx="20" cy="20" r="17"/><path d="M20 10v10l7 5"/></svg>'}${tr("Base de production", "Production database")}<small>${ok ? tr("Ouverte pour ", "Open for ") + S.dur : S.req ? tr("En attente de Marc", "Waiting for Marc") : tr("Sur demande", "On request")}</small></button>
 <button class="tl t4" data-n><u class="ar a4">~ $ <i></i></u>${tr("Commutateur central", "Core switch")}<small>Terminal</small></button><button class="tl t3" data-n><svg class="ar" viewBox="0 0 120 40" aria-hidden="true"><path d="M2 30 24 32 40 14 62 24 80 8 118 14"/></svg>${tr("Pare-feu Paris", "Paris firewall")}<small>${tr("Application web", "Web application")}</small></button><button class="tl t2" data-n><u class="ar a2"></u>${tr("Console du rack 12", "Rack 12 console")}<small>${tr("Écran distant", "Remote screen")}</small></button></div></div>`
        );
    },
    ask() {
        return (
            V.home() +
            `<div class="dlg"><form class="card"><h3>${tr("Demander la base de production", "Request the production database")}</h3><label>${tr("Pourquoi ?", "Why?")}<input id="why" maxlength="70" value="${esc(S.why)}" autocomplete="off"></label><fieldset><legend>${tr("Pendant combien de temps ?", "For how long?")}</legend>${["30 min", "1 h", "2 h"].map((d) => `<label class="ch1"><input type="radio" name="d" value="${d}" ${d === S.dur ? "checked" : ""}><span>${d}</span></label>`).join("")}</fieldset><button class="cb hint" type="submit">${tr("Envoyer à Marc", "Send to Marc")}</button></form></div>`
        );
    },
    valid() {
        return (
            head("Administration") +
            `<div class="cb2">${side(tr("Demandes à valider", "Requests to approve"))}<div class="cm"><h3>${tr("Demandes à valider", "Requests to approve")}</h3><div class="card rq"><div class="map"><span class="p">KB</span><svg viewBox="0 0 200 40" preserveAspectRatio="none" aria-hidden="true"><path d="M0 20C70 20 130 20 200 20" class="${S.ok ? "go" : ""}"/></svg><span class="s">${tr("Base de production", "Production database")}<small>postgres</small></span></div><p><b>Karim Benali</b> ${tr("demande la base de production pendant", "requests the production database for")} <b>${S.dur}</b>.</p><blockquote>${esc(S.why)}</blockquote><div class="r"><button class="cb hint" id="yes">${tr("Accepter", "Approve")}</button><button class="cb g" id="no">${tr("Refuser", "Deny")}</button></div></div></div></div>`
        );
    },
    term() {
        return `<div class="tfull"><div class="pillbar">${LOGO}<b>${tr("Base de production", "Production database")}</b><span class="rec">${tr("Enregistré", "Recorded")}</span>${S.watch ? `<span class="see">${tr("Observée en direct", "Watched live")}</span>` : ""}<span class="left">${S.dur}</span><button class="cb" id="quit">${tr("Quitter", "Leave")}</button></div>${term("t1")}</div>`;
    },
    cut() {
        return `<div class="tfull"><div class="cutmsg"><h3>${tr("Session coupée par Marc Lefèvre.", "Session cut by Marc Lefèvre.")}</h3><p>${tr("La connexion à la base de production est fermée.", "The connection to the production database is closed.")}</p></div></div>`;
    },
    live() {
        return (
            head("Administration") +
            `<div class="cb2">${side(tr("Sessions en cours", "Live sessions"))}<div class="cm"><h3>${tr("Sessions en cours", "Live sessions")}</h3><div class="card lv"><div class="r sp"><div><b>Karim Benali</b> ${tr("sur", "on")} <b>${tr("Base de production", "Production database")}</b><small>${tr("SSH, compte postgres", "SSH, postgres account")}, <span class="rec">${tr("en direct", "live")}</span></small></div><button class="cb hint" id="kill">${tr("Couper la session", "Cut the session")}</button></div>${term("t2", 1)}</div></div></div>`
        );
    },
    log() {
        return (
            head("Administration") +
            `<div class="cb2">${side(tr("Journal", "Audit log"))}<div class="cm"><h3>${tr("Journal", "Audit log")}</h3><div class="card jr">${S.log.map((l, n) => `<div class="lr" style="--n:${n}"><time>${l.h}</time><b>${l.e}${l.tag ? ` <em>${l.tag}</em>` : ""}</b><span>${l.who}</span><span>${l.dest}</span></div>`).join("")}</div><button class="cb hint" id="play">${tr("Rejouer la session", "Replay the session")}</button></div></div>`
        );
    },
    replay() {
        return (
            head("Administration") +
            `<div class="cb2">${side(tr("Toutes les sessions", "All sessions"))}<div class="cm"><h3>${tr("Karim Benali, base de production", "Karim Benali, production database")}</h3><div class="card lv">${term("t3", 1)}<div class="tl2"><i></i></div></div></div></div>`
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
                say(
                    tr(
                        "Cette tuile s’ouvrirait aussi. Pour la visite, touchez « Base de production ».",
                        "That tile would open too. For the tour, touch “Production database”.",
                    ),
                )),
    );
    const on = (id, f) => {
        const e = $("#" + id, con);
        if (e) e.onclick = f;
    };
    on("db", () => (S.ok ? open() : S.req ? 0 : render("ask")));
    on("yes", accept);
    on("no", () =>
        say(
            tr(
                "Karim serait prévenu et l’accès resterait fermé. Pour continuer la visite, acceptez.",
                "Karim would be told and the access would stay closed. To go on with the tour, approve.",
            ),
        ),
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
    $(".now .who").textContent =
        S.u === "k" ? tr("Écran de Karim", "Karim’s screen") : tr("Écran de Marc", "Marc’s screen");
    $$(".steps li").forEach((l, j) => {
        l.className = j < n ? "did" : j === n ? "at" : "";
        j === n ? l.setAttribute("aria-current", "step") : l.removeAttribute("aria-current");
    });
    $("#vdo").textContent =
        n === 5 ? tr("Installer en local", "Run it locally") : tr("Faire à ma place", "Do it for me");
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
    log(tr("Accès demandé", "Access requested"), "k.benali", tr("Base de production", "Production database"));
    step(1, "valid");
}
function accept() {
    if (S.ok) return;
    S.ok = true;
    log(
        tr("Accès accordé, ", "Access approved, ") + S.dur,
        "m.lefevre",
        tr("Base de production", "Production database"),
    );
    const p = $(".map path", con);
    p && p.classList.add("go");
    later(() => step(2, "home"), calm.matches ? 300 : 1000);
}
function open() {
    if (S.live) return;
    S.live = true;
    S.out = `<span class="dim">${tr("Session enregistrée. Fin prévue dans", "This session is recorded. It ends in")} ${S.dur}.</span>\n`;
    log(tr("Session ouverte", "Session opened"), "k.benali", tr("Base de production", "Production database"));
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
        say(
            tr(
                "Le fichier a disparu du serveur. Pas la trace : elle est déjà hors de sa portée.",
                "The file is gone from the server. The trace is not: it is already out of reach.",
            ),
        );
    if (S.n === 2 && S.hist.filter((x) => x.trim()).length >= 3 && !S.adv) {
        S.adv = true;
        later(watch, 1800);
    }
}
function watch() {
    if (!S.live || S.n !== 2) return;
    S.watch = true;
    log(
        tr("Session observée", "Session watched"),
        "m.lefevre",
        tr("Base de production", "Production database"),
    );
    render("term");
    later(() => S.n === 2 && S.live && step(3, "live"), 1300);
}
function quit() {
    if (S.n !== 2) return;
    if (!S.hist.length)
        return say(
            tr(
                "Tapez au moins une commande avant de partir : « ls », par exemple.",
                "Type at least one command before leaving: “ls”, for example.",
            ),
        );
    watch();
}
function kill() {
    if (!S.live) return;
    S.live = false;
    log(
        tr("Session coupée", "Session cut"),
        "m.lefevre",
        tr("Base de production", "Production database"),
        tr("Coupée", "Cut"),
    );
    S.out += `<span class="bad">${tr("Session coupée par Marc Lefèvre.", "Session cut by Marc Lefèvre.")}</span>\n`;
    fill();
    const b = $("#kill", con);
    if (b) {
        b.disabled = true;
        b.textContent = tr("Session coupée", "Session cut");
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
        p.innerHTML =
            html +
            `<span class="bad">${tr("Session coupée par Marc Lefèvre.", "Session cut by Marc Lefèvre.")}</span>`;
        bar.style.width = "100%";
        log(
            tr("Enregistrement regardé", "Recording viewed"),
            "m.lefevre",
            tr("Base de production", "Production database"),
        );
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
        why: tr("Vérifier la sauvegarde de cette nuit", "Check last night’s backup"),
        dur: "1 h",
        log: [],
        cmds: [],
        hist: [],
        fs: { ...FILES },
        out: "",
    };
    log(tr("Connexion à Ostena", "Signed in to Ostena"), "k.benali", tr("Portail", "Portal"));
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

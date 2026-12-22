# Bancs de performance des accès (NF-01, NF-02)

Cette page décrit comment sont mesurées la latence ajoutée par Ostena (NF-01) et la durée d'établissement d'une session (NF-02), donne les chiffres relevés et dit ce qui n'est pas couvert. Un critère n'est écrit « tenu » que s'il est mesuré.

```bash
cargo xtask bench native   # SSH, RDP, VNC et tunnel, sur la boucle locale (environ 3 min)
cargo xtask bench portal   # terminal SSH du portail dans Chromium (environ 6 min)
```

Le second demande l'environnement de `tests/portal/e2e.sh` (PostgreSQL 16, sshd, Node, `npm ci` et Chromium dans `portal/e2e/`) et un binaire optimisé qui embarque le portail (`cargo xtask portal`, puis `cargo build --release -p ostena-cli`, puis `OSTENA_BIN=target/release/ostena` en chemin absolu). Le tableau et les échantillons bruts vont dans `target/bench/`.

## 1. Seuils

| Accès | Latence ajoutée au p99 | Établissement au p95 |
|---|---|---|
| SSH natif | ≤ 3 ms | < 5 s |
| RDP passthrough | ≤ 5 ms | < 5 s |
| VNC ([ADR-0029](adr/0029-acces-vnc.md)) | ≤ 8 ms | < 5 s |
| Navigateur | ≤ 10 ms | < 5 s |

Un seuil dépassé **ou non mesuré** (banc absent, trop peu d'échantillons) fait échouer la tâche. Le tunnel seul (≤ 1 ms) est affiché, sans bloquer. Les seuils sont dans `CRITERIA` (`xtask/src/bench.rs`).

## 2. Méthode

- **Latence ajoutée, pas latence absolue.** Chaque échantillon par Ostena a son échantillon direct (même client, même cible de test, sans Ostena), pris juste avant ou juste après, dans le même processus ; l'ordre s'inverse à chaque paire. Une lenteur de la machine touche les deux chemins.
- **Échantillon.** 7 répétitions de 2 000 paires par mesure (500 paires dans le navigateur), après un échauffement écarté : le p99 d'une répétition a 20 valeurs au-dessus de lui (5 dans le navigateur).
- **Valeur retenue.** Pour chaque répétition, p99 par Ostena moins p99 direct ; puis la médiane des 7. C'est elle que l'on compare au seuil. Il faut que la machine soit perturbée pendant 4 répétitions sur 7 pour la fausser : c'est ainsi que le bruit d'un exécuteur partagé est traité, sans relever de seuil.
- **Incertitude.** Les extrêmes des 7 répétitions, entre crochets dans les tableaux, encadrent la médiane vraie avec une probabilité de 98 % (1 − 2⁻⁶), si les répétitions sont indépendantes. Une perturbation longue, qui les touche toutes, n'y est pas visible. La différence de deux p99 n'est pas le p99 des différences : elle dit de combien le p99 vu par l'utilisateur se déplace.
- **Établissement.** Durée absolue par Ostena, p95 de 200 connexions (5 × 40), de la connexion TCP au premier résultat utile ; 40 ouvertures dans le navigateur, du clic à la première sortie du terminal.
- **Navigateur.** Chromium remet un message WebSocket reçu après une frappe avec un retard qui lui est propre, de l'ordre de 10 ms. La référence directe est donc une vraie frappe dans la même page, dont le gestionnaire envoie autant d'octets à un écho WebSocket local : le retard du navigateur est dans les deux chemins, et l'écart est celui du bastion et de la cible.

| Banc | Chemin mesuré | Cible |
|---|---|---|
| `ostena-ssh`, `relay` | client → agent (transcript compris) → cible | serveur SSH de test, écho |
| `ostena-rdp`, `native` | client → agent (TLS, enregistrement compris) → cible ; frappe → trame H.264 | serveur RDP de test |
| `ostena-rfb`, `relay` | client → agent (TLS, enregistrement compris) → cible ; frappe → rectangle, écran 1280 × 720 | serveur VNC de test |
| `ostena-tunnel`, `latency` | agent ↔ core, QUIC et repli TCP | écho |
| `portal/e2e/bench` | Chromium → core (TLS, WebSocket) → tunnel → agent → sshd → processus de la cible, et retour | OpenSSH |

## 3. Résultats

### Machine de développement, 2026-12-22

Machine virtuelle partagée, Intel Xeon à 2,10 GHz, 4 cœurs, Linux ; binaires optimisés ; durées en millisecondes.

| Latence ajoutée | Direct p50 / p99 | Par Ostena p50 / p99 | **Ajout au p99** [extrêmes] | Seuil | État |
|---|---|---|---|---|---|
| SSH natif, aller-retour de 64 octets | 0,067 / 0,162 | 0,120 / 0,269 | **0,090** [0,061 ; 0,142] | 3 | tenu |
| RDP passthrough, frappe → trame d'un caractère | 0,100 / 0,309 | 0,149 / 0,410 | **0,101** [0,018 ; 0,175] | 5 | tenu |
| RDP passthrough, frappe → trame de 31 Ko | 0,568 / 0,824 | 1,000 / 1,397 | **0,568** [0,522 ; 0,609] | 5 | tenu |
| VNC natif, frappe → rectangle | 0,037 / 0,084 | 0,054 / 0,140 | **0,055** [0,028 ; 0,073] | 8 | tenu |
| Navigateur, terminal SSH de bout en bout dans la page | 10,110 / 12,940 | 11,750 / 14,445 | **1,510** [1,385 ; 1,690] | 10 | tenu |
| Navigateur, bureau RDP : **part de l'agent seule** | 0,080 / 0,272 | 0,093 / 0,290 | **−0,001** [−0,062 ; 0,047] | 10 | tenu pour cette part |
| Navigateur, bureau VNC : **part de l'agent seule** | 0,043 / 0,089 | 0,058 / 0,132 | **0,044** [0,033 ; 0,048] | 8 | tenu pour cette part |
| Tunnel QUIC, 64 octets | 0,029 / 0,062 | 0,066 / 0,128 | **0,057** [0,047 ; 0,080] | 1 | indicatif |
| Tunnel TCP, 64 octets | 0,029 / 0,057 | 0,066 / 0,119 | **0,060** [0,047 ; 0,093] | 1 | indicatif |

| Établissement | Direct p50 / p95 | Par Ostena p50 / **p95** / max | Seuil | État |
|---|---|---|---|---|
| SSH natif, sans la décision du core | 2,4 / 3,0 | 4,9 / **6,0** / 6,9 | 5 000 | tenu |
| RDP passthrough, sans la décision du core | 3,8 / 5,0 | 5,9 / **7,3** / 7,9 | 5 000 | tenu |
| VNC natif, sans la décision du core | 9,3 / 12,6 | 24,1 / **37,7** / 46,8 | 5 000 | tenu |
| Navigateur, terminal SSH, décision du core comprise | — | 130 / **142** / 192 | 5 000 | tenu |

Contrôle du seuil : avec un retard artificiel de 3 ms par paquet dans le relais SSH, le banc mesure 4,372 ms [4,335 ; 4,552] et échoue.

### Exécuteurs GitHub, 2026-12-22

[Exécution 51084192879](https://github.com/Phdhebde/Ostena/actions/runs/51084192879), machines virtuelles partagées de 4 cœurs ; durées en millisecondes. Ajout au p99, médiane [extrêmes].

| Latence ajoutée | Linux (Xeon 6975P-C) | Windows Server 2022 (EPYC) | Seuil | État |
|---|---|---|---|---|
| SSH natif | **0,029** [0,026 ; 0,030] | **0,029** [0,026 ; 0,037] | 3 | tenu |
| RDP passthrough, un caractère | **0,039** [0,031 ; 0,045] | **0,047** [0,036 ; 0,179] | 5 | tenu |
| RDP passthrough, 31 Ko | **0,186** [0,175 ; 0,227] | **0,195** [0,181 ; 0,497] | 5 | tenu |
| VNC natif | **0,018** [0,012 ; 0,021] | **0,023** [0,017 ; 0,033] | 8 | tenu |
| Navigateur, bureau RDP : **part de l'agent seule** | **0,011** [0,007 ; 0,014] | **0,017** [−0,035 ; 0,023] | 10 | tenu pour cette part |
| Navigateur, bureau VNC : **part de l'agent seule** | **0,011** [0,005 ; 0,019] | **0,009** [0,005 ; 0,054] | 8 | tenu pour cette part |
| Navigateur, terminal SSH de bout en bout | **1,570** [1,380 ; 2,240] (EPYC 7763) | non mesuré | 10 | tenu sous Linux |
| Tunnel QUIC / TCP | **0,024** / **0,019** | **0,021** / **0,032** | 1 | indicatif |

| Établissement au p95 | Linux | Windows Server 2022 | Seuil | État |
|---|---|---|---|---|
| SSH natif, sans la décision du core | 2,8 | 3,7 | 5 000 | tenu |
| RDP passthrough, sans la décision du core | 3,2 | 3,0 | 5 000 | tenu |
| VNC natif, sans la décision du core | 23,0 | 25,1 | 5 000 | tenu |
| Navigateur, terminal SSH, décision du core comprise | 153 | non mesuré | 5 000 | tenu sous Linux |

L'agent RDP de production tourne sous Windows : c'est la colonne Windows qui compte pour lui.

Une autre exécution, sur d'autres modèles de processeurs ([51096714872](https://github.com/Phdhebde/Ostena/actions/runs/51096714872)), donne le même ordre de grandeur : au plus 0,073 ms pour SSH, 0,426 ms pour le RDP, 0,050 ms pour le VNC et 1,290 ms dans le navigateur. Le plus grand extrême d'une répétition y est de 0,611 ms hors navigateur et de 1,850 ms dans le navigateur, loin des seuils.

## 4. Ce qui n'est pas couvert

- **Vraie cible Windows et client RDP de Windows.** Le passthrough est mesuré avec un client et une cible de test. L'établissement contre Windows est relevé à part (job `rdp-windows`, démonstration M2) : 1,3 s jusqu'à la première image, mais jusqu'à 10,5 s sur Windows Server 2022 quand une session laissée déconnectée doit d'abord être fermée ([demo-m2](demo-m2.md), section 5).
- **RDP et VNC dans le navigateur, de bout en bout.** L'agent RDP n'existe que sous Windows, et le banc du portail tourne sous Linux. Sont mesurées séparément la part de l'agent et, avec le terminal SSH, celle de la page, du core et du tunnel. Leur addition est une estimation, pas une mesure ; le décodage et le dessin de l'image par le navigateur n'y sont pas.
- **Décision du core dans l'établissement natif.** Elle n'est comprise que dans la mesure du portail.
- **Réseau réel.** Tout passe par la boucle locale : ni perte, ni gigue, ni débit limité.
- **Charge.** Une session à la fois : ces bancs ne disent rien de la latence sous forte charge.
- **Firefox.** Le banc du navigateur tourne dans Chromium seul.
- **Mémoire de l'agent pour un écran VNC de 1920 × 1080** (ADR-0029) : pas encore mesurée.

## 5. Exécution

- **Chaque nuit** : `.github/workflows/bench.yml`, à 05:43 UTC, après la fin de `fuzz-nightly` (01:17, quatre heures au plus), sur 3 machines : Linux et Windows Server 2022 pour `native`, Linux pour `portal`. Les tableaux sont dans le résumé et dans une annotation de l'exécution, les échantillons bruts dans les artefacts (90 jours).
- **Avant la fusion dans `main`** : GitHub ne lance un workflow planifié que depuis `main`. Le job `bench` de `ci.yml` appelle donc le même fichier sur les PR qui modifient un banc (avec le navigateur) et à chaque passage de `dev` (sans le navigateur).
- La règle de régression de 10 % (CLAUDE.md) reste à brancher : elle compare des valeurs absolues d'un jour à l'autre et demande une machine de référence stable ([ADR-0005](adr/0005-perimetre-et-anti-ssrf.md)).

## 6. Le « p99 » frappe → image de 3,9 s de la démonstration M2

La démonstration M2 a relevé, sur 50 frappes dans un bureau RDP du portail, un p50 de 3,7 ms et une valeur isolée de 3 857,8 ms ([exécution 46925407163](https://github.com/Phdhebde/Ostena/actions/runs/46925407163)) ; l'exécution 46890541817 avait donné 5,2 et 4 006,5 ms.

**L'attente est dans la cible, pas dans Ostena.** Pour le savoir, l'agent mesure désormais le temps que met la cible à dessiner après une entrée (`target_answer_max_ms` et `target_answers_slow` dans `rdp.session_ended`), et la démonstration garde les frappes dans l'ordre. Elle a été rejouée dans le laboratoire le 2026-12-22 ([exécution 51103595514](https://github.com/Phdhebde/Ostena/actions/runs/51103595514)) :

| | Vu dans la page | Vu par l'agent |
|---|---|---|
| Frappes de plus d'une seconde, à l'ouverture de la session | 3 sur 50 (n° 1, 9 et 10) : 3 433,7, 3 068,2 et 1 601,3 ms | 3 attentes de la cible de plus d'une seconde, la plus longue de 3 431 ms |
| Relais de l'agent, pendant toute la session | — | p99 0,99 ms, maximum 3,3 ms |
| 50 frappes de plus, dans la même session, 20 s plus tard | p50 3,2 ms, maximum 7,1 ms, aucune lente | aucune autre attente |

- **Établi** : les frappes lentes sont celles que la cible a mis plus d'une seconde à dessiner, et elles n'existent que dans les premières secondes de la session. Aucun défaut n'a été trouvé dans Ostena, donc rien n'a été corrigé.
- **Hypothèse** : la console de Windows Server 2022 (édition Core, 2 processeurs virtuels) charge PowerShell à l'ouverture de session et ne traite pas le clavier pendant ce temps. L'outil SConfig, lancé au même moment, ne semble pas en cause : avec son lancement automatique désactivé, les frappes 1, 9 et 10 restent lentes ([exécution 51096689061](https://github.com/Phdhebde/Ostena/actions/runs/51096689061)) ; l'effet de ce réglage sur la session n'a pas été vérifié à part. Le processus de Windows en cause n'a pas été identifié.
- **Non vérifiable** : les exécutions de M2 n'avaient ni la mesure de l'agent ni l'ordre des frappes. Le même symptôme y a très probablement la même cause.

Avec 50 échantillons, un « p99 » est leur maximum. Cette mesure de la démonstration reste un aller-retour complet, cible comprise, et ne juge pas l'objectif de 10 ms **ajoutés**.

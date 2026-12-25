# ADR-0013 : Applications web par navigateur isolé

- **Statut** : Proposé ; amendé par l'[ADR-0030](0030-applications-web-par-proxy-isole.md) (accepté le 2026-12-07)
- **Date** : 2026-11-16
- **Révision** : 2026-12-07, ADR-0030 : le navigateur isolé n'est plus le seul mode. Il devient le **mode 3**, réservé aux consoles non fiables et prévu pour la v1 ; le jalon M3 livre le **mode 1**, un proxy isolé (origine dédiée par session, cookies gardés par le bastion, en-têtes imposés, origines autorisées par application), décrit par l'ADR-0030, qui répond à l'objection ci-dessous. Le reste de cet ADR décrit le mode 3 et reste sa référence.
- **Amendement** : 2026-12-25, résultats du prototype du bac à sable (jalon M5, ligne 9) : racine minimale, `MemoryDenyWriteExecute` conservé, politique corrigée, latence mesurée au-delà de l'objectif (fin du document)
- **Amendement** : 2026-12-25, mise en œuvre de l'affichage et des entrées (jalon M5, ligne 13a) : configuration en deux fichiers, unité éprouvée, événements réels, limites (fin du document)
- **Amendement** : 2026-12-25, enregistrement de l'écran avec les requêtes, observation en direct, recherche (jalon M5, ligne 13b) (fin du document)
- **Amendement** : 2026-12-25, presse-papiers, fichiers et impression en PDF ; preuve que rien ne subsiste (jalon M5, ligne 13c) (fin du document)

## Contexte

Une bonne part de l'administration passe par des consoles web : hyperviseurs, contrôleurs de serveurs (BMC), équipements réseau et de stockage, supervision, consoles d'automates et d'IHM en environnement industriel. Le grant prévoit déjà le protocole 4 « Web » (ADR-0004) et le framing prévoit les sessions « application web » dans le portail (ADR-0006). Reste à décider comment la passerelle les sert.

Deux approches sont possibles :

- **Proxy HTTP inverse** : la passerelle relaie les requêtes, et c'est **le navigateur de l'administrateur qui exécute** le HTML et le JavaScript de la console. C'est léger. Mais une console compromise, ou simplement vulnérable (XSS, dépendance JavaScript piégée), exécute alors son code sur le poste d'administration, celui qui détient les accès les plus sensibles. Le proxy doit aussi réécrire les URL, les cookies et les en-têtes `Origin` pour faire passer la cible sous l'origine du portail, ce qui crée une surface de confusion entre le portail et les cibles.
- **Navigateur isolé** : un navigateur tourne sur la passerelle, dans un bac à sable jetable propre à la session. Le poste d'administration ne reçoit que des images et n'envoie que des entrées clavier et souris, par les trames de l'ADR-0006, comme pour RDP ou VNC. Aucun code de la cible ne s'exécute sur le poste.

Contraintes particulières :

- **Empreinte** : un navigateur coûte des centaines de Mio par session. C'est sans commune mesure avec les quelques Mio de l'agent (ADR-0007).
- **Latence** : la cible est de 10 ms ajoutées au p99 côté navigateur, alors qu'il faut capturer et encoder l'écran.
- **Unité de l'agent** : elle est durcie avec `MemoryDenyWriteExecute`, `RestrictNamespaces` et un filtre d'appels système (ADR-0007). Ces protections s'héritent : un navigateur lancé par l'agent ne peut ni compiler son JavaScript à la volée ni créer son propre bac à sable. Il ne faut pas les retirer de l'agent.
- **Périmètre** : le contrôle de l'ADR-0005 s'applique à tous les drivers. Or un navigateur ouvre des connexions de lui-même (sous-ressources, redirections) et résout les noms lui-même.
- **Hors ligne** : le navigateur n'est pas une dépendance Cargo. `cargo deny` ne le contrôle pas, et il faut pouvoir le mettre à jour en air gap.

## Décision

### Navigateur isolé uniquement

> **Amendé par l'ADR-0030** : cette section valait choix d'un mode unique. Le proxy inverse revient comme mode 1 (jalon M3), avec les mesures de l'ADR-0030 contre l'objection ci-dessous ; le navigateur isolé devient le mode 3 (v1), pour les consoles qu'on ne veut pas laisser s'exécuter sur le poste.

`ostena-webproxy` sert les applications web **uniquement par navigateur isolé**. Le proxy HTTP inverse est écarté : il ferait exécuter le code des cibles sur le poste d'administration, ce qui va contre l'objectif même du bastion. Il n'existe donc pas d'accès « natif » aux applications web : elles passent toujours par le portail.

Le navigateur est **Chromium**, sans affichage (`--headless`), piloté par le **Chrome DevTools Protocol** (CDP). C'est un logiciel libre (licence BSD), il est disponible dans les dépôts Debian, et le CDP fournit tout ce qu'il faut : capture de l'écran, injection des entrées, interception des téléchargements et des sélecteurs de fichiers.

### Linux seulement

Le rôle n'existe que sur l'agent **Debian 12+**. Sous Windows, la configuration qui l'active est refusée au démarrage. Un bac à sable de même niveau sous Windows (AppContainer, objets job, pare-feu par processus) demandera un ADR à part.

### Séparation des privilèges : un service d'isolement

Le navigateur n'est **jamais un enfant du processus de l'agent**. Un second service, `ostena-webiso`, lancé par le même binaire (`ostena webiso run`), s'en charge :

- **Compte** : utilisateur système `ostena-web`, distinct d'`ostena`. Il n'a accès ni à la clé de l'agent, ni à sa configuration, ni au journal anti-rejeu.
- **Unité** : mêmes protections que l'agent, sauf trois qui sont levées parce que le bac à sable en a besoin :
  - `RestrictNamespaces` autorise les espaces de noms utilisateur, réseau, montage, PID et IPC ;
  - `SystemCallFilter` admet ce qu'il faut pour les créer ;
  - `MemoryDenyWriteExecute` est conservé si le prototype montre que Chromium en mode sans JIT (voir plus bas) fonctionne avec, et retiré sinon. La mesure tranchera, et cet ADR sera complété en conséquence.
- **Dialogue** : l'agent parle au service par un socket Unix dans `/run/ostena-webiso/` (mode 0660, groupe partagé), avec contrôle de l'uid de l'appelant (`SO_PEERCRED`), comme pour le plan de contrôle (ADR-0007). L'agent envoie la description de la session (URL de départ, origines autorisées, empreintes épinglées, droits, limites) et reçoit en retour le flux CDP.
- **Absence de pouvoir** : le service ne voit ni grant, ni secret, ni le core. C'est l'agent qui vérifie le grant et qui décide.

### Bac à sable de chaque session

Pour chaque session, le service crée un processus dans de **nouveaux espaces de noms utilisateur, réseau, montage, PID et IPC**, puis y lance Chromium. Le code qui crée ces espaces de noms vit dans `ostena-platform`, seule crate autorisée à utiliser `unsafe` (avec `// SAFETY:` et un test par bloc).

- **Système de fichiers** : racine en lecture seule. Le profil Chromium (`--user-data-dir`) et le dossier de téléchargement sont dans un `tmpfs` propre à la session, détruit à la fin. Aucun état ne survit d'une session à l'autre : ni cookies, ni cache, ni mots de passe.
- **Réseau** : l'espace de noms réseau ne contient **que la boucle locale**. La seule sortie est un relais qui écoute sur `127.0.0.1` dans la session et transmet au proxy de périmètre de l'agent (paragraphe suivant), par un socket Unix sur le système de fichiers.
- **Ressources** : un cgroup v2 par session, avec un plafond de mémoire (`memory.max`), de CPU (`cpu.max`) et de nombre de processus (`pids.max`). Dépasser le plafond de mémoire tue la session, pas l'agent.
- **Bac à sable propre de Chromium** : il reste actif. `--no-sandbox` est interdit, sans option pour le permettre.
- **Pilotage** : le CDP passe par `--remote-debugging-pipe` (descripteurs 3 et 4). **Aucun port de débogage n'est ouvert**, même sur la boucle locale.
- **JavaScript sans JIT** : Chromium est lancé avec `--js-flags=--jitless`. Cela retire la compilation à la volée, d'où vient une grande partie des failles exploitées dans les moteurs JavaScript, au prix de performances moindres sur les consoles lourdes.

### Politique de Chromium

Une politique gérée, montée en lecture seule dans l'espace de noms de montage de la session, fixe :

- les seuls schémas `https` et `http` vers les origines autorisées (`URLAllowlist`), tout le reste étant bloqué (`URLBlocklist` à `*`), y compris `file:`, `chrome:` et `devtools:` ;
- outils de développement, extensions, gestionnaire de mots de passe, remplissage automatique, synchronisation, impression et audio désactivés ;
- QUIC désactivé (`--disable-quic`) : tout passe par le proxy de périmètre en TCP.

### Proxy de périmètre dans l'agent

Chromium est configuré pour tout envoyer à un proxy HTTP (`--proxy-server`). **Ce proxy tourne dans l'agent**, pas dans le service d'isolement. Il n'accepte que `CONNECT hôte:port` (et les requêtes HTTP en clair si la cible est déclarée en `http`) et, pour chaque connexion :

1. vérifie que l'hôte et le port font partie des **origines autorisées de la session** ;
2. passe la cible par `ostena-scope` : analyse stricte, résolution unique, plancher, épinglage de l'adresse (ADR-0005) ;
3. se connecte uniquement à l'adresse épinglée.

Chromium ne résout donc jamais un nom lui-même, et le contrôle de périmètre s'applique à chaque sous-ressource et à chaque redirection, pas seulement à l'URL de départ. Le proxy **ne déchiffre pas TLS** : il n'a pas besoin de crypto, et la vérification du certificat de la cible reste à Chromium.

L'analyseur des requêtes `CONNECT` lit des données réseau : il a sa cible `cargo-fuzz`.

### Certificats des cibles

Sécurité par défaut, comme pour RDP (ADR-0003) : une cible web doit présenter un certificat valide pour la PKI du client, ou une clé épinglée.

- **PKI du client** : les autorités de la configuration sont importées dans le magasin du profil de la session.
- **Épinglage** : pour une cible sans PKI (certificat autosigné d'un contrôleur de serveur, par exemple), l'inventaire porte l'empreinte SHA-256 de la clé publique (SPKI), passée à Chromium par `--ignore-certificate-errors-spki-list`. Seule cette clé est acceptée, et seulement pour cette session.
- **Refus** : ignorer toutes les erreurs de certificat n'est pas proposé.

### Affichage et entrées

- **Affichage** : capture par `Page.startScreencast`, en JPEG (codec `Jpeg` de l'ADR-0006), chaque image acquittée (`Page.screencastFrameAck`). Cet acquittement régule le débit naturellement : Chromium n'envoie pas plus d'images que le lien n'en écoule. L'H.264 viendra avec `ostena-recorder`.
- **Entrées** : les trames clavier, souris et tactiles sont traduites en `Input.dispatchKeyEvent`, `Input.dispatchMouseEvent` et `Input.dispatchTouchEvent`. L'ordonnanceur de l'ADR-0006 garde la priorité des entrées sur les images.
- **Taille** : une demande de changement de taille du portail devient `Emulation.setDeviceMetricsOverride`.

### Droits du grant

Chaque droit est refusé par défaut et appliqué par l'agent :

| Droit (ADR-0004) | Effet |
|---|---|
| presse-papiers vers la cible (bit 0) | collage par `Input.insertText` |
| presse-papiers depuis la cible (bit 1) | non pris en charge dans un premier temps : toujours refusé |
| dépôt de fichiers (bit 2) | sélecteur de fichiers intercepté (`Page.setInterceptFileChooserDialog`) et alimenté par les trames fichier |
| récupération de fichiers (bit 3) | téléchargements autorisés (`Browser.setDownloadBehavior`) dans le `tmpfs`, puis transmis par les trames fichier |
| redirections de lecteurs, imprimante, audio, ports et agent SSH (bits 4 à 8) | sans objet : toujours refusées |

### Navigateur figé et contrôlé

- **Source** : le paquet `chromium` de Debian, installé par le gestionnaire de paquets du client, depuis son miroir local en air gap. Il suit les correctifs de sécurité Debian.
- **Version minimale** : le service refuse de démarrer sous une version minimale fixée dans la configuration, et rapporte la version au core à chaque session. Une version plus ancienne que `agent.web.max_browser_age_days` (60 jours par défaut) déclenche une alerte, sans bloquer.
- **SBOM** : `cargo xtask sbom` ajoute la version de Chromium attendue, hors de l'arbre Cargo.

### Configuration

Nouvelle section `[agent.web]`, désactivée par défaut :

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `false` | active le rôle (refusé sous Windows) |
| `browser_path` | `/usr/bin/chromium` | binaire du navigateur |
| `min_browser_version` | à fixer | version minimale acceptée |
| `max_sessions` | 2 | sessions web simultanées |
| `memory_max_mib` | 1536 (1024 avant l'amendement du 2026-12-25) | plafond de mémoire par session |
| `cpu_max_percent` | 100 | plafond de CPU par session (100 = un cœur) |
| `allow_jit` | `false` | réactive le JIT JavaScript : **affaiblissement**, journalisé et refusé en mode production |

Les codes de validation (`CFG-V0xx`, `CFG-P0xx`) sont attribués dans la PR de configuration.

### Événements d'audit

| Événement | Contenu |
|---|---|
| `web.session_started` | jti, cible, version du navigateur, limites appliquées |
| `web.navigation` | origine et chemin de chaque navigation de premier niveau, **sans la requête ni le fragment**, qui peuvent porter des jetons |
| `web.connect_denied` | hôte, port et cause (origine non autorisée, ou code `SCP-E0xx`) |
| `web.certificate_denied` | hôte et empreinte SPKI présentée |
| `web.clipboard_to_target` | longueur seulement |
| `web.file_uploaded`, `web.file_downloaded` | nom, taille, SHA-256 |
| `web.transfer_denied` | sens et droit manquant |
| `web.sandbox_failed` | cause (mémoire, plantage, version refusée) |
| `web.session_ended` | raison, durée, mémoire maximale atteinte |

### Hors du champ de cet ADR

- **Injection d'identifiants** dans la console : elle dépend du coffre-fort. Elle fera l'objet d'un ADR à part. Contrainte déjà posée : le secret entre dans le bac à sable de la session, jamais sur le poste d'administration.
- **Enregistrement vidéo** des sessions : avec `ostena-recorder`.
- **Presse-papiers depuis la cible**.
- **Agent Windows**.

### Découpage en PR

1. Cet ADR.
2. Section `[agent.web]` : lecture et validation, tests.
3. Proxy de périmètre dans l'agent, testable sans navigateur, avec sa cible de fuzz.
4. Service `ostena-webiso` et bac à sable (`ostena-platform`), testés sous Debian 12.
5. Client CDP minimal (sur le `serde_json` déjà présent dans le *workspace*), capture d'écran et entrées vers les trames de l'ADR-0006.
6. Droits du grant, transferts et événements d'audit.

## Conséquences

- Le poste d'administration n'exécute jamais de code des cibles web. Une console compromise reste confinée dans un bac à sable jetable, sans accès réseau autre que les origines autorisées, sans état persistant et sans voie vers l'agent.
- Le contrôle de périmètre s'applique à chaque connexion du navigateur, sous-ressources et redirections comprises.
- **Empreinte** : chaque session coûte de l'ordre de quelques centaines de Mio, **à mesurer** au prototype et à publier dans cet ADR. Le plafond `max_sessions` et le cgroup bornent la consommation. Les sessions web relèvent d'un dimensionnement à part de l'agent, et l'empreinte au repos de l'agent ne change pas : le navigateur ne tourne que pendant une session, dans un autre service.
- **Latence** : la capture par images JPEG n'atteindra probablement pas 10 ms ajoutées au p99. **C'est un écart à mesurer et à signaler**, avec deux pistes s'il est confirmé : l'H.264, ou ne renvoyer que les zones modifiées.
- **Établissement** : le lancement de Chromium dans un bac à sable neuf doit tenir dans les 5 s d'établissement. À mesurer également.
- **Sans JIT**, les consoles très lourdes en JavaScript seront plus lentes. Réactiver le JIT reste possible en développement, pas en production.
- **Dépendance extérieure** : la sécurité repose en partie sur un Chromium tenu à jour, que `cargo deny` ne contrôle pas. Le contrôle de version et l'alerte de vieillissement en tiennent lieu. Le client doit intégrer ce paquet à son cycle de correctifs.
- **Second service** : il y a une unité systemd de plus à installer et à durcir, et un groupe partagé entre `ostena` et `ostena-web`.
- **Vérification** :
  - tests unitaires du proxy de périmètre et de la traduction des entrées ;
  - propriétés proptest et cible de fuzz sur l'analyse des requêtes `CONNECT` ;
  - tests d'intégration sous Debian 12 : une page qui tente de joindre une origine non autorisée, une adresse de métadonnées, `file:` ou un port local est bloquée et journalisée ; un certificat non épinglé est refusé ; le `tmpfs` est vide après la session ;
  - bancs d'empreinte par session, de latence entrée → image et de temps d'établissement, affichés en CI.

## Amendement du 2026-12-25 : ce que montre le prototype (jalon M5, ligne 9)

Un prototype jetable a lancé Chromium 159 dans le bac à sable décrit plus haut, piloté par le CDP. **Le mode 3 est faisable sans affaiblir l'agent**, avec des corrections à la décision d'origine.

### Ce qui est éprouvé

Compte ordinaire, `no_new_privs`, nouveaux espaces de noms utilisateur, réseau, montage, PID, IPC et UTS, aucune capacité.

| Question | Constat |
|---|---|
| Le bac à sable propre de Chromium reste-t-il actif, imbriqué dans le nôtre ? | Oui : les processus de rendu ont leur propre espace de noms utilisateur et un filtre seccomp |
| Le pilotage passe-t-il par des descripteurs ? | Oui : aucun port de débogage n'écoute |
| `MemoryDenyWriteExecute` tient-il ? | **Oui avec `--jitless`** (`PR_SET_MDWE` du noyau). Sans `--jitless`, la page ne s'affiche pas. L'unité garde donc cette protection, et `allow_jit` obligerait à la lever |
| Le réseau est-il fermé ? | Oui : la boucle locale seule. Une page qui vise `127.0.0.1`, `[::1]`, `169.254.169.254`, `10.0.0.1` ou un autre nom n'atteint que le proxy de périmètre, qui refuse |
| Reste-t-il quelque chose ? | Aucun processus, aucun fichier hors du `tmpfs` de la session après sa fin |

### Mesures

Machine virtuelle de 4 cœurs sans GPU, page de 720 cellules en 1280 × 800, 100 frappes, proxy local.

| | Une session | Quatre à la fois |
|---|---|---|
| Lancement jusqu'au CDP | 0,3 s | 0,5 à 0,7 s |
| Lancement jusqu'à la première image de la page | 0,4 à 0,5 s | 0,8 à 1,2 s |
| Mémoire (PSS) | 418 Mio | 276 à 417 Mio chacune |
| Frappe jusqu'à l'image reçue, p50 | 16 à 17 ms | 17 ms |
| Frappe jusqu'à l'image reçue, p99 | 19 à 22 ms | 22 à 24 ms |

Sans JIT, une boucle de calcul est 5 à 6 fois plus lente (520 ms au lieu de 91 ms).

### Ce qui change dans la décision

1. **La racine n'est plus celle du système en lecture seule.** Dans une première version, `file:///etc/passwd` s'affichait. La racine de la session est maintenant un `tmpfs` qui ne contient que `/usr`, les polices, le navigateur, quatre périphériques inertes et la politique, en lecture seule ; l'ancienne racine est détachée (`pivot_root`).
2. **`DeveloperToolsAvailability` n'est pas posé.** À sa valeur « désactivé », Chromium refuse aussi le pilotage par descripteurs. Les outils restent hors d'atteinte : aucun port, aucune interface, `devtools:` bloqué.
3. **`URLBlocklist` à `*` ne bloque pas `chrome:`.** Ces pages seront nommées dans la politique, et l'agent contrôle en plus chaque navigation de premier niveau par le CDP.
4. **Chromium appelle ses propres services** (mises à jour de composants, heure, suggestions) malgré les options qui les coupent. Le proxy les refuse : ce refus est attendu, journalisé en détail seulement, et ne remplit pas la chaîne d'audit.
5. **Empreinte** : `memory_max_mib` passe de 1 024 à 1 536 par défaut, pour laisser vivre une console lourde ; compter 0,5 Gio par session au dimensionnement.

### Écart à signaler : la latence

La frappe met 16 à 17 ms au p50 et 19 à 24 ms au p99 à produire une image **avant** le réseau. L'objectif de 10 ms au p99 côté navigateur n'est donc **pas tenu** en mode 3, comme l'ADR le craignait. L'exigence globale (moins de 20 ms) ne l'est pas non plus au p99 dans tous les cas. Une image complète pèse 181 Kio à ce format. L'essai avec les options qui lèvent la limite de cadence n'a rien amélioré.

Ces 16 ms sont le temps que met Chromium à dessiner la page, que la personne attendrait en partie sur son propre poste. La part du bastion se mesurera par comparaison en PR 13a. Pistes, dans l'ordre : n'envoyer que les zones modifiées, puis H.264.

### Non éprouvé

- `cgroup v2` : la machine du prototype est en v1. Plafonds et mort de la session au dépassement restent à montrer.
- Le paquet `chromium` de Debian 12 : le prototype emploie un Chromium de même origine, construit autrement.
- L'unité systemd elle-même, son filtre d'appels système, l'épinglage SPKI et les transferts de fichiers.

## Amendement du 2026-12-25 : mise en œuvre, affichage et entrées (jalon M5, ligne 13a)

Le mode 3 s'ouvre depuis le portail, de bout en bout. Mode d'emploi : [navigateur-isole.md](../exploitation/navigateur-isole.md).

### Ce qui remplace la décision d'origine

1. **Deux configurations.** Le service lit `/etc/ostena/webiso.toml`, section `[webiso]` (les clés de la table « Configuration », sans `enabled`, plus `socket_dir` et `agent_account`), refusée à côté d'un autre rôle (`CFG-V031`). L'agent n'a que deux chemins, dans `[agent.web.isolated]`. `browser_path` vaut `/usr/lib/chromium/chromium` : `/usr/bin/chromium` est un script qui lit des options hors de notre contrôle.
2. **Pas de groupe partagé.** Chaque côté crée son socket dans son propre dossier (`/run/ostena-webiso` et `/run/ostena-egress`, mode 0711) et vérifie l'uid de l'autre (`SO_PEERCRED`). L'agent n'admet à la sortie d'une session que le compte qui lui a répondu comme service.
3. **La page présente le grant elle-même**, comme pour un bureau (ADR-0020) : pas d'URL de lancement, pas d'origine jetable, donc pas besoin de `core.web.apps_domain`. La reprise après une coupure (ADR-0041) fonctionne. `POST /api/v1/access` et le catalogue portent `isolated`.
4. **Aucun secret** : une application isolée est en `auth = none`. Toute autre valeur est refusée à l'inscription.
5. **Messages du tunnel, version 8** (ADR-0008) : le champ `isolated` des paramètres web. Le core ne présente pas un tel grant à un agent plus ancien (`INV-E008`), qui le prendrait pour une application du proxy.
6. **Images entières** en JPEG, avec la taille de la page du portail. Les zones modifiées et l'H.264 restent des pistes.

### L'unité systemd

`ostena-webiso.service`, livrée par le paquet `ostena-agent` et désactivée. Éprouvée avec systemd, avec ces écarts à l'unité de l'agent :

- **levés parce que le noyau refuse sinon le `/proc` d'une session** : `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectProc`, `ProcSubset`. Le compte est ordinaire et sans capacité : il n'écrit rien dans `/proc/sys` ;
- **levés pour les cgroups et le nom de machine de chaque session** : `ProtectControlGroups` (le sous-arbre est délégué par `Delegate=`), `ProtectHostname` ;
- **filtre d'appels** : `@system-service`, plus `@mount`, `seccomp`, `capset` et `sethostname` ;
- **ajouté** : `PrivateNetwork=yes`. Le service n'a pas de réseau du tout.

`MemoryDenyWriteExecute` est conservé.

### Événements réels

La table « Événements d'audit » est remplacée par :

| Où | Événements |
|---|---|
| chaîne d'audit du core | ceux de toute session : `access.web_granted`, `gateway.opened`, `access.session_opened`, `gateway.closed`, `transcript.sealed` |
| journal scellé de la session (`web-jsonl-v1`) | chaque requête sans ses paramètres, chaque refus avec son code (`WPX-E0xx`), chaque destination refusée une fois (`CONNECT`, 256 au plus) |
| journal de l'agent | `web.isolated_opened`, `web.isolated_closed`, `web.isolated_refused`, `web.connect_denied`, `web.browser_outdated`, `web.egress_stranger` |
| journal du service | `webiso.started`, `webiso.session_ended`, `webiso.refused`, `webiso.stranger`, `webiso.browser_outdated` |

### Mesures

Même machine que le prototype, page de 800 × 600 avec un champ, 200 frappes, deux passages :

| | p50 | p99 |
|---|---|---|
| Chromium seul, piloté directement | 7,1 et 7,5 ms | 9,3 et 10,9 ms |
| Par le bac à sable, le service et l'agent | 7,7 et 8,0 ms | 10,2 et 15,7 ms |

**La part du bastion est d'environ 0,5 ms au p50.** Au p99, elle se perd dans la dispersion de Chromium. Le reste est le temps que met le navigateur à dessiner, qu'il faut ajouter au réseau. L'écart à l'objectif de 10 ms, signalé plus haut, demeure.

### Limites

- **Les droits sur les requêtes sont tenus dans Chromium** (lecture seule, chemins, téléchargements), par le CDP. Une page qui prendrait le contrôle du navigateur leur échapperait. Les origines, le périmètre et l'absence de réseau sont tenus hors de lui.
- **Les autorités publiques restent admises** par Chromium, même quand l'application a une empreinte : il faudrait à l'attaquant un certificat public valide pour ce nom **et** une position sur le chemin de l'agent.
- **Une empreinte vaut pour toutes les origines de l'application**, pas pour la sienne seule : l'option de Chromium n'est pas par nom.
- **La lecture seule** refuse aussi les WebSocket, les *workers* et les cadres d'une autre origine : certaines consoles ne s'affichent pas.
- **Les échanges WebSocket** ne sont pas journalisés un par un, seulement leur ouverture.
- Enregistrement de l'écran et surveillance en direct : amendement suivant. Presse-papiers et fichiers : ligne 13c.

## Amendement du 2026-12-25 : enregistrement, observation, recherche (jalon M5, ligne 13b)

Une session du navigateur isolé enregistre maintenant **ce que la personne a vu**, avec les requêtes, dans un seul fichier. Format : [mkv-web.md](../formats/mkv-web.md).

### Décision

1. **Un fichier Matroska par session**, `<session>.mkv`, `format = "mkv-web"` dans `transcript.sealed`. Il remplace le journal `web-jsonl-v1` pour ce mode : les mêmes lignes y sont, à leur instant, entre les images. Un seul flux, un seul sceau, une seule conservation. L'application servie par le proxy garde son journal.
2. **Le JPEG tel que Chromium l'a fait.** L'agent en vérifie la taille dans l'en-tête, sans jamais le décoder ni le réencoder : une page hostile ne lui fait lire aucune image. L'H.264 aurait demandé un décodeur JPEG dans l'agent, donc une dépendance et une surface de plus.
3. **Une image toutes les 500 ms au plus, 128 Kio/s en moyenne au plus** : la session la plus longue (8 h 10) tient dans la limite de 4 Gio d'un enregistrement. Une image qui vient trop tôt attend ; la dernière est toujours gardée. Ce qui reste à l'écran est donc enregistré, un affichage plus court que 500 ms peut manquer.
4. **Pas d'enregistrement, pas de session.** Au-delà de 1 Mio que le core n'a pas pris, la session se fige : rien ne s'affiche et rien n'est transmis. Au-delà de 16 Mio, ou si le core refuse, elle est coupée (`web.recording_lost`).
5. **Le core sait quel enregistrement il attend**, d'après l'accès : celui d'un bureau n'est pas pris pour une application, ni l'inverse.
6. **La session s'observe** ([ADR-0045](0045-supervision-des-sessions-en-direct.md)) : elle s'affiche dans la page du portail, qui avertit la personne. Elle est donc aussi admise là où un superviseur est exigé, et reçoit ses messages. `access.session_opened` porte `isolated`.
7. **Les requêtes se cherchent** ([ADR-0046](0046-recherche-dans-l-historique.md)), et un résultat ouvre la relecture à cet instant. Le texte des images n'est pas lu.
8. **Ni clavier ni souris** ne sont enregistrés. Un mot de passe tapé dans un champ masqué n'apparaît pas ; dans un champ en clair, il est dans l'image.

### Deux défauts trouvés en chemin

- **Une page immobile gardait son ancienne taille** quand la fenêtre changeait : Chromium ne donne pas de nouvelle image à une capture en cours si rien ne bouge. L'agent arrête et relance la capture. Le curseur clignotant d'un champ le cachait ; il ne clignote plus, pour qu'une page au repos ne produise pas d'image.
- **Le binaire livré n'ouvrait pas la sortie du bac à sable**, alors que celui des tests le faisait : avec musl, la bibliothèque standard de Rust prend `O_PATH` pour un mode d'accès et l'efface. L'appel est fait directement, et le test du paquet le couvre.

### Limites

- La relecture ne revient pas en arrière sans reprendre au début, comme pour RDP.
- Un superviseur voit les images enregistrées : deux par seconde au plus.
- Presse-papiers, envoi, téléchargement et impression : amendement suivant.

## Amendement du 2026-12-25 : presse-papiers, fichiers, impression (jalon M5, ligne 13c)

### Décision

1. **Une fonction par sens**, comme pour un bureau : `clipboard-to-target`, `clipboard-from-target`, `upload`, `download`. Rien par défaut. L'impression est un téléchargement : elle rend un PDF, et demande `download`.
2. **Le presse-papiers ne vaut qu'ici.** Derrière le proxy, l'application s'affiche dans le navigateur du poste, et aucun droit ne retient une copie. Le core retire donc ces deux fonctions du grant d'une application en mode `proxy`, même si la règle les donne : un droit affiché doit tenir.
3. **Du texte seulement**, 256 Kio au plus. Pas de HTML ni d'images : ils demanderaient de lire un contenu hostile dans l'agent ou sur le poste.
4. **La page ne lit jamais le presse-papiers seule.** Le texte de la personne y entre quand elle colle, avant la touche. Ce que la page copie ne sort, et elle n'imprime, que dans les 10 secondes qui suivent une action de la personne.
5. **L'agent n'écrit aucun fichier** ; le bac à sable, lui, n'a qu'un système de fichiers en mémoire. Un téléchargement est lu dans la réponse arrêtée par le contrôle des requêtes, et relayé par morceaux ; un envoi entre dans la page par morceaux. 256 Mio au plus par fichier, moins si le droit le dit.
6. **Le contenu ne traverse aucun analyseur** de l'agent. Le nom est réduit à un nom simple avant d'être montré ou proposé à l'enregistrement.
7. **Chaque fichier a sa ligne** dans l'enregistrement : sens, nom, taille, SHA-256, ou la raison de l'arrêt. Le presse-papiers n'y est pas : il laisse à l'agent son sens, sa taille et son empreinte.
8. **Rien ne subsiste.** Un essai avec un vrai Chromium le vérifie : après une session qui a gardé un cookie, du stockage, un cache, un texte collé et un fichier, il ne reste ni processus, ni fichier nouveau sur la machine, et la session suivante du même service ne retrouve rien.

### Deux défauts trouvés en chemin

- **Un navigateur pouvait survivre à sa session.** Quand l'agent partait pendant que la page était immobile, le service n'en voyait rien : la fermeture de l'entrée du navigateur n'avait pas d'effet, et la session gardait sa place et sa mémoire. Le service arrête maintenant le navigateur dès que l'agent ferme son côté. L'essai du point 8 l'a montré.
- **Une touche pouvait dépasser le texte collé** dans la page du portail, en VNC et en RDP : l'application collait alors l'ancien contenu. Les touches attendent maintenant que le texte soit parti.

### Limites

- Ces droits sont appliqués par l'agent sur ce que dit le navigateur. Une faille de Chromium permettrait de faire passer un contenu pour un autre, mais pas de sortir sans la fonction : l'agent n'ouvre au portail que ce que le grant annonce.
- Un droit `clipboard-from-target` ou `download` refusé n'empêche pas de photographier l'écran, ni de recopier.
- **Un lien `download`** vers un fichier de l'application est demandé deux fois à celle-ci : par la page, puis par l'agent.
- Le bastion n'analyse pas les fichiers : ce n'est pas un antivirus.
- Glisser-déposer, dossiers et choix d'un fichier par une API de système de fichiers ne sont pas servis.

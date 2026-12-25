# ADR-0006 : Framing binaire entre la passerelle et le navigateur

- **Statut** : Accepté
- **Date** : 2026-11-11
- **Révision** : 2026-11-30, PR 12 (SSH web) et PR 13 (RDP navigateur) : version 2, trois types pour le terminal et deux pour le graphique (« Types v2 »)
- **Révision** : 2026-11-30, PR 17 (canaux RDP) : type v2 `0x32` pour le presse-papiers texte, et fonctions de la session dans le HelloAck v2 (« Types v2 (presse-papiers texte) »)
- **Révision** : 2026-12-24 — version 4, un type pour le message d'un superviseur (« Types v4 »)
- **Révision** : 2026-12-25 — version 5, deux types pour la connexion de la personne chez son fournisseur d'identité (« Types v5 »)
- **Révision** : 2026-12-25 — version 4 encore, deux types pour les fichiers que demande une application en navigateur isolé, et les types de fichiers servis pour la première fois (« Types v4 (fichiers) »)
- **Révision** : 2026-12-22 — version 3, un type pour la disposition du clavier d'une session RDP (« Types v3 »)

## Contexte

Le portail web ouvre une session (SSH, RDP, VNC, application web) dans le navigateur. La passerelle et le client web échangent des trames sur une WebSocket chiffrée par TLS : entrées clavier, souris et tactiles dans un sens, mises à jour de l'écran dans l'autre, plus le presse-papiers, les fichiers et l'audit en direct.

Contraintes :
- moins de 20 ms de latence ajoutée, donc **une entrée ne doit jamais attendre une image** ;
- décodage sans copie et sans allocation sur le chemin chaud ;
- un seul code pour la passerelle et pour le navigateur, compilé en WebAssembly (`no_std` + `alloc`) ;
- un format qui permette de reprendre une session après une coupure ;
- aucun secret dans les trames.

## Décision

### En-tête

Tout est en big-endian. **Cet en-tête est figé pour toutes les versions** ; seules les charges utiles évoluent.

| Offset | Taille | Champ |
|---|---|---|
| 0 | 1 | version : 0 pendant la négociation, ensuite la version négociée |
| 1 | 1 | type |
| 2 | 1 | drapeaux : bit 0 `MORE` (un fragment suit), les autres réservés à 0 |
| 3 | 1 | réservé, 0 |
| 4 | 2 | canal |
| 6 | 2 | longueur de la charge utile |
| 8 | 8 | numéro de séquence |

- **Bornes** : chaque type a une longueur maximale. Un en-tête qui annonce plus est refusé dès sa lecture, avant même que la charge utile arrive.
- **Deux modes de décodage** :
  - message : un tampon contient exactement une trame, c'est le cas d'un message WebSocket. Une trame tronquée ou allongée est refusée ;
  - flux : le décodeur rend « incomplet » tant que les octets n'ont pas tous été reçus.

### Types v1

| Code | Type | Sens | Charge maximale |
|---|---|---|---|
| `0x01` | Hello : masque des versions supportées, capacités (0 en v1) | navigateur → passerelle | 8 o |
| `0x02` | HelloAck : version retenue | passerelle → navigateur | 8 o |
| `0x03` | Close : code de raison | les deux | 4 o |
| `0x04` | Error : code (numéro `FRM-E0xx` ou autre) et détail, **sans texte** | les deux | 4 o |
| `0x05`, `0x06` | Ping, Pong : jeton u64 | les deux | 8 o |
| `0x07` | Ack : plus haut numéro de séquence reçu sans trou | les deux | 8 o |
| `0x08` | Resume : plus haut numéro de séquence reçu avant la coupure | les deux | 8 o |
| `0x10` | Clavier : scancode ou keysym, appui ou relâchement, modificateurs | navigateur → passerelle | 8 o |
| `0x11` | Souris : position absolue, boutons, molettes | navigateur → passerelle | 9 o |
| `0x12` | Tactile : identifiant, phase, position, pression | navigateur → passerelle | 9 o |
| `0x20` | Mise à jour d'affichage : codec, rectangle, données (fragmentable) | passerelle → navigateur | 9 o + 16 Kio |
| `0x21` | Taille imposée | passerelle → navigateur | 6 o |
| `0x22` | Demande de changement de taille | navigateur → passerelle | 6 o |
| `0x30` | Presse-papiers : offre de formats | les deux | 4 o |
| `0x31` | Presse-papiers : données (fragmentable) | les deux | 1 o + 16 Kio |
| `0x40` | Fichier : annonce (identifiant, taille, nom) | les deux | 13 o + 255 o |
| `0x41` | Fichier : morceau (identifiant, offset, données) | les deux | 12 o + 16 Kio |
| `0x42` | Fichier : fin (empreinte de 32 octets calculée hors de ce crate) | les deux | 36 o |
| `0x43` | Fichier : annulation | les deux | 6 o |
| `0x50` | Présence d'observateurs et enregistrement en cours ([ADR-0045](0045-supervision-des-sessions-en-direct.md), section 5) | passerelle → navigateur | 4 o |

- **Sens** : chaque type indique les sens où il est permis. Le décodeur refuse un type reçu dans un sens interdit (`FRM-E005`), et l'encodeur refuse de le produire.
- **Canaux** : le contrôle et l'audit sont toujours sur le canal 0.
- **Champs** : tous ont un domaine. Les valeurs inconnues (codec, phase, bouton, format) et les champs réservés non nuls sont refusés. Décoder puis réencoder une trame acceptée redonne exactement les mêmes octets.

### Types v2 (terminal)

La version 2 ajoute le terminal du SSH web (ADR-0020, § 4). Les trames v1 ne portent pas de terminal : leurs trames clavier sont des scancodes ou des keysyms, alors que le terminal du navigateur produit du texte, collages et saisie IME compris. L'en-tête ne change pas ; la v1 reste négociable.

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x13` | Entrée de terminal : octets tapés ou collés (fragmentable) | navigateur → passerelle | 1 Kio par fragment, 1 o au moins | entrées |
| `0x23` | Sortie de terminal : octets de la cible (fragmentable) | passerelle → navigateur | 16 Kio par fragment, 1 o au moins | affichage (masse) |
| `0x24` | Taille du terminal : colonnes, lignes (u16 chacune, de 1 à 10 000) | navigateur → passerelle | 4 o | entrées |

- **Version d'apparition** : chaque type porte la première version qui le connaît. Une trame de version 1 qui porte un type v2 est refusée (`FRM-E003`), à la lecture comme à l'écriture. Le masque des versions annoncées par le crate couvre toutes les versions jusqu'à la sienne (`0b11`) : un pair qui ne parle que la v1 négocie la v1, sans terminal.
- **Entrée** : les fragments de 1 Kio au plus bornent l'attente d'une frappe derrière un long collage. Les octets ne sont pas vérifiés en UTF-8 : une séquence peut être coupée entre deux fragments, et la cible les reçoit comme d'un client SSH. La passerelle transmet chaque fragment dès sa réception, sans réassemblage.
- **Taille** : une taille en attente est remplacée par la plus récente, comme `0x22`. Les bornes sont celles des transcripts (ADR-0016).
- **Fermeture** : une session de terminal se termine par `Close`, dont la raison dit pourquoi : 1 fermée (par l'utilisateur ou la cible), 2 durée maximale atteinte, 3 inactivité, 4 révoquée, 5 arrêt de l'agent, 6 erreur (dont la perte du transcript), 7 trame refusée, 8 cible injoignable. Un type que la session ne sert pas (clavier, souris, presse-papiers, fichiers) est refusé par `Error` (code 4, détail : le type), puis `Close` 7.

**Presse-papiers et fichiers dans les deux sens** : le format permet le presse-papiers et le transfert de fichiers dans les deux sens. **Le filtrage selon les droits du grant (presse-papiers vers ou depuis la cible, dépôt ou récupération de fichiers) relève de la couche session, pas de ce crate.** Le décodeur accepte une trame bien formée ; c'est la session qui décide de la transmettre ou de la refuser, selon les droits portés par le grant.

### Types v2 (graphique RDP)

La version 2 ajoute aussi le relais graphique du RDP dans le navigateur (ADR-0019, § 5), avec les mêmes règles de version d'apparition (`FRM-E003` pour un type v2 dans une trame v1).

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x14` | Acquittement graphique : `FRAME_ACKNOWLEDGE` (trame, profondeur de file, trames décodées) ou `QOE_FRAME_ACKNOWLEDGE` (trame, horodatage, écarts) du navigateur | navigateur → passerelle | 16 o | contrôle |
| `0x25` | PDU graphique : nature (EGFX, bitmap), puis PDU décompressées et validées par l'agent (fragmentable) | passerelle → navigateur | 1 o + 16 Kio | affichage |

- **Capacités de décodage** : en v2, le champ capacités du Hello porte ce que le navigateur décode (bit 0 : AVC420 par WebCodecs, bit 1 : AVC444, bit 2 : tuiles en WebAssembly) ; un autre bit est refusé (`FRM-E007`). Celui du HelloAck porte les fonctions de la session (section suivante).

### Types v2 (presse-papiers texte)

La version 2 ajoute le presse-papiers texte d'une session RDP (ADR-0019, § 11), avec les mêmes règles de version d'apparition : un `0x32` dans une trame v1 est refusé (`FRM-E003`).

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x32` | Presse-papiers texte : texte UTF-8 copié d'un côté, à coller de l'autre (fragmentable ; vide admis) | les deux | 16 Kio | presse-papiers |

- **Pourquoi un type de plus** : `0x30` et `0x31` (v1) décrivent un échange différé à plusieurs formats (offre, puis données d'un format choisi) que rien n'emploie encore. Le presse-papiers de M2 est du texte seul, envoyé dès la copie : un type dédié n'a pas d'identifiant de format à valider ni à détourner, et la passerelle n'a qu'un cas à borner.
- **Fonctions de la session** : en v2, le champ capacités du HelloAck porte les fonctions que le droit accorde au navigateur (bit 0 : presse-papiers vers la cible, bit 1 : presse-papiers depuis la cible) ; un autre bit est refusé (`FRM-E007`), et le champ reste 0 en v1. Le navigateur n'appelle l'API Clipboard que dans les sens annoncés, et refuse un `0x32` reçu sans le bit 1 (`FRM-E008`, la session est fermée). La passerelle vérifie de nouveau : un texte reçu sans le droit, au-delà de la taille maximale ou qui n'est pas de l'UTF-8 est refusé par une trame Error (code `0x0100`, hors des numéros `FRM-E0xx` qui ferment la session ; détail `0x32`) et la session continue.
- **Taille** : le navigateur borne un texte à 256 Kio (réassemblage compris) ; l'agent applique sa propre borne, `[rdp] clipboard_max_size`.

### Types v3 (disposition du clavier)

La version 3 ajoute un type, avec les mêmes règles de version d'apparition : un `0x15` dans une trame v1 ou v2 est refusé (`FRM-E003`).

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x15` | Disposition du clavier : identifiant Windows (u32), 0 pour celle de la cible | navigateur → passerelle | 4 o | contrôle |

- **Place** : première trame du navigateur après le HelloAck d'une session RDP. L'agent l'attend avant de joindre la cible, qui reçoit la disposition à la connexion et plus ensuite.
- **Compatibilité** : un agent resté en v2 ne reçoit rien ; un navigateur resté en v2 n'est pas attendu. Dans les deux cas la cible garde sa disposition, comme avant.
- **Contrôle** : la trame accepte tout u32 ; la liste admise est appliquée par l'agent (ADR-0019, section 14).

### Types v4 (message d'un superviseur)

La version 4 ajoute un type : un `0x51` dans une trame v1 à v3 est refusé (`FRM-E003`).

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x51` | Message d'un superviseur : une ligne de texte UTF-8, sans caractère de contrôle (`FRM-E008` sinon) | passerelle → navigateur | 1 Kio | audit |

- **Compatibilité** : l'agent n'envoie rien à un navigateur resté en v3 ; dans un terminal, il écrit alors le message dans le flux affiché (ADR-0045, section 3).
- **Fermeture** : la raison 9 de la trame Close dit qu'un superviseur a coupé la session. Elle ne demande pas la version 4 : un portail plus ancien affiche une fin de session sans autre précision.

### Types v4 (fichiers)

Le navigateur isolé (ADR-0013) est le premier à servir les fichiers. Il emploie les types `0x40` à `0x43` de la version 1, et deux autres, ajoutés à la version 4 avant sa première publication :

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x44` | Fichier : demande de l'application (numéro, plusieurs fichiers ou un seul) | passerelle → navigateur | 5 o | fichiers |
| `0x45` | Fichier : réponse de la personne (numéro, nombre de fichiers qui suivent, 0 pour refuser) | navigateur → passerelle | 6 o | fichiers |

- **Envoi** : réponse, puis chaque fichier l'un après l'autre : annonce, morceaux dans l'ordre, fin. Un envoi que rien n'a demandé est refusé.
- **Taille inconnue** : l'annonce d'un téléchargement dont la source ne dit pas la taille porte `2^64 - 1`. La fin fait foi.
- **Empreinte** : SHA-256 du fichier entier, vérifiée par celui qui reçoit.
- **Annulation** : dans les deux sens ; celui qui la reçoit jette ce qu'il a déjà.

### Types v5 (connexion à Entra ID)

La version 5 ajoute deux types, pour ouvrir une machine jointe à Entra ID ([ADR-0049](0049-acces-aux-parcs-windows-existants.md), section 3) :

| Code | Type | Sens | Charge maximale | Classe |
|---|---|---|---|---|
| `0x52` | Connexion demandée : l'adresse `https` où la personne se connecte | passerelle → navigateur | 8 Kio | contrôle |
| `0x16` | Réponse du fournisseur, telle qu'elle est revenue à la page | navigateur → passerelle | 8 Kio | contrôle |

- **Contenu** : des caractères ASCII visibles seulement (`FRM-E008` sinon). La page n'ouvre l'adresse que si elle est en `https`.
- **Compatibilité** : l'agent refuse la session d'une page restée en v4, avec un message qui demande de la recharger. Aucune autre session n'est concernée.

### Fragmentation

- **16 Kio est un maximum, pas une taille fixe.** La taille des fragments est un paramètre de l'émetteur, par exemple 4 Kio sur un lien lent, sans changement de format ; le décodeur accepte toute taille jusqu'à 16 Kio.
- **Ce que ça garantit** : une entrée n'attend jamais plus qu'un fragment en cours d'envoi. Au pire, environ 13 ms derrière 16 Kio à 10 Mbit/s, et 3 ms avec des fragments de 4 Kio.
- **Mécanique** : chaque fragment répète les métadonnées du message (codec et rectangle, ou format). `MORE` est posé sur tous sauf le dernier.
- **Réassemblage** : il se fait par type et par canal, hors du chemin chaud, avec une taille et un nombre de messages en cours bornés (`FRM-E011`). Les fichiers ne sont pas fragmentés : chaque morceau porte son offset.

### Numéros de séquence et reprise

- **Numérotation** : la séquence est un u64 par sens. **Elle commence à 0** avec la première trame de chaque sens (Hello pour le navigateur, HelloAck pour la passerelle) et augmente de 1 à chaque trame, tous canaux confondus.
- **Ordre** : le numéro est attribué à la sortie de l'ordonnanceur, donc l'ordre sur le réseau est toujours l'ordre des numéros.
- **Contrôle** : le récepteur exige des numéros consécutifs ; un doublon ou un trou est refusé (`FRM-E010`).
- **Acquittement** : Ack permet d'acquitter. L'émetteur conserve ce qui n'a pas été acquitté.
- **Reprise** : après une reconnexion, Resume indique le dernier numéro reçu, et l'émetteur renvoie la suite. Le récepteur reprend alors au numéro attendu. **La reprise elle-même n'est pas implémentée ici**, mais le format la permet sans changement.

### Négociation de version

1. Le navigateur envoie Hello en version 0, avec le masque des versions qu'il supporte (bit `v-1` pour la version `v`).
2. La passerelle retient **la plus haute version commune** et répond HelloAck, ou Error `FRM-E009` (« aucune version commune ») puis Close.
3. Seules Hello et HelloAck utilisent toujours la version 0 ; Error et Close l'acceptent aussi, pour pouvoir refuser une négociation.
4. Toute autre trame avant la négociation est refusée (`FRM-E013`), de même qu'une seconde négociation.

### Ordonnancement

- **Structure** : un `Scheduler` pur, sans runtime. La boucle de session, tokio sur la passerelle ou la boucle d'événements du navigateur, lui confie des trames et les reprend quand le transport peut écrire.
- **Priorité stricte** : contrôle > entrées > audit > données en masse.
- **Données en masse** : affichage, presse-papiers et fichiers se partagent le reste par un tourniquet pondéré par octets (*deficit round robin*), pour qu'un transfert de fichier n'affame pas l'écran.
- **Fusion** : un mouvement de souris en attente est remplacé par le suivant si les boutons n'ont pas changé ; un clic n'est jamais perdu. Une demande de changement de taille en attente est remplacée par la plus récente.
- **Saturation** : une file pleine est refusée (`FRM-E012`) et c'est à l'appelant de décider.

### Aucun secret dans les trames

- **Aucune trame ne porte de secret ni de jeton.** L'authentification a lieu dans la poignée de main WebSocket, avant la première trame. Le crate n'a donc besoin d'aucun type `Secret`, ce qui le laisse `no_std`.
- **Contrat pour la passerelle** (implémentation à venir) :
  - **le grant ne passe JAMAIS dans l'URL de la WebSocket** : les URL se retrouvent dans les journaux des proxys et des serveurs, dans l'historique du navigateur et dans les en-têtes `Referer`. Il passe soit par l'en-tête `Sec-WebSocket-Protocol`, soit par un **cookie `HttpOnly`, `SameSite=Strict`, à usage unique**, posé par le portail juste avant l'ouverture et invalidé dès son premier usage ;
  - **la passerelle vérifie l'en-tête `Origin` contre une liste autorisée** avant d'accepter la WebSocket. C'est la protection contre le détournement de WebSocket entre sites (*cross-site WebSocket hijacking*) : un navigateur envoie les cookies avec une WebSocket ouverte par n'importe quel site ;
  - le futur ticket de reprise suivra les mêmes règles.
- **Données de l'utilisateur** : le clavier, le presse-papiers et les fichiers transportent, par nature, ce que l'utilisateur tape ou copie, mots de passe compris. Leurs types ont un `Debug` qui n'affiche rien (`KeyInput([REDACTED])`) ou seulement la longueur (`Opaque(n octets)`), et pas de `Display`. Il n'existe aucun champ de texte libre : les erreurs sont des codes.
- **Nom de fichier** : c'est le seul champ texte. Il doit être en UTF-8, faire de 1 à 255 octets et ne contenir qu'un seul composant de chemin. Sont refusés :
  - les caractères de contrôle et `< > : " / \ | ? *` ;
  - `.` et `..` ;
  - un point ou une espace final ;
  - les noms réservés de Windows (`CON`, `PRN`, `AUX`, `NUL`, `COM1` à `COM9`, `LPT1` à `LPT9`, et leurs variantes en exposant), avec ou sans extension, quelle que soit la casse.

### Codes

| Code | Refus |
|---|---|
| `FRM-E001` | trame tronquée |
| `FRM-E002` | octets en trop |
| `FRM-E003` | version inconnue, non négociée, ou négociation répétée |
| `FRM-E004` | type inconnu |
| `FRM-E005` | type interdit dans ce sens |
| `FRM-E006` | longueur hors bornes pour le type |
| `FRM-E007` | drapeau inconnu, octet ou champ réservé non nul |
| `FRM-E008` | champ hors domaine (dont le nom de fichier) |
| `FRM-E009` | aucune version commune |
| `FRM-E010` | séquence inattendue (doublon ou trou) |
| `FRM-E011` | fragmentation invalide |
| `FRM-E012` | file d'émission pleine |
| `FRM-E013` | trame reçue avant la négociation |
| `FRM-E014` | canal invalide pour le type |

### Implémentation

- **`ostena-frame`** : `#![no_std]` avec `alloc`, `#![forbid(unsafe_code)]`, **sans aucune dépendance**. `Display` et `core::error::Error` sont écrits à la main.
- **Décodage** : `Frame<'a>` emprunte le tampon et les charges utiles sont lues à des positions fixes. Un test avec `dhat` prouve l'absence d'allocation au décodage et dans le contrôle des séquences.
- **WebAssembly** : la CI construit le crate pour `wasm32-unknown-unknown`.

## Conséquences

- La passerelle et le client web partagent le même code de format : une divergence entre les deux est impossible.
- La version 2 (terminal, graphique RDP) est négociée comme prévu, sans changer l'en-tête : les trames v1 restent valides en v2.
- Faire évoluer le format exige une nouvelle version, négociée. L'en-tête ne change jamais.
- Le contrôle des droits (presse-papiers, fichiers) et la reprise de session restent à écrire dans la couche session.
- **Vérification** :
  - tests unitaires par type et par règle ;
  - propriétés proptest : encoder puis décoder redonne la trame à l'identique ; toute trame tronquée ou allongée est refusée ; un type reçu dans le mauvais sens est refusé ; l'ordonnanceur ne laisse jamais partir une trame d'une classe inférieure tant qu'une trame d'une classe supérieure attend ;
  - deux cibles de fuzz (`frame_decode`, `frame_reassembly`), qui vérifient aussi que décoder puis réencoder redonne les mêmes octets ; leurs corpus sont rejoués sur la toolchain stable ;
  - un banc : environ 26 ns pour décoder une trame d'entrée sur le poste de développement, pour un objectif de 50 ns. Il est affiché en CI sans seuil bloquant, comme pour l'ADR 0005.

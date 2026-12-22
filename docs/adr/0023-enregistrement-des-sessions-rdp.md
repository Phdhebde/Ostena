# ADR-0023 : Enregistrement des sessions RDP

- **Statut** : Proposé
- **Date** : 2026-11-30
- **Complète** : ADR-0016 (transcripts), ADR-0019 (driver RDP, section 6), ADR-0012 (chaîne d'audit)
- **Mise en œuvre** : PR 14a (format, capture par l'agent, fuzz, `REG-RDP-07` côté agent), PR 14b (réception et scellement par le core, vérification hors ligne, route REST et lecteur du portail), PR 13d (câblage dans l'agent Windows, section 9)
- **Révision** : 2026-12-22, jalon M3 (PR 14b) : lecture par fenêtres (`?from=`), le lecteur du portail rejoue les enregistrements au-delà de 256 Mio en mémoire bornée ; la lecture d'un fichier entier est réduite à une fenêtre et les lectures simultanées sont bornées (constat PT-M3-03)
- **Révision** : 2026-12-07, jalon M3 (lot RGPD, R5b, ADR-0035) : enregistrements chiffrés au repos ; le rejeu du portail déchiffre en flux depuis le disque, la limite de 256 Mio du corps en mémoire reste
- **Révision** : 2026-12-22, jalon M3 (PR 14a) : page « Sessions (audit) » du portail et formulaire du motif ; rejeu des transcripts SSH par la même route (ADR-0016)
- **Révision** : 2026-12-08, jalon M3 (lot RGPD, R8, écart E8) : motif obligatoire pour rejouer la session d'un autre utilisateur (paramètre `reason`, `WEB-E013` sans lui), écrit dans `recording.viewed`

## Contexte

Une session RDP par navigateur doit être enregistrée comme une session SSH : ce que l'utilisateur a vu, scellé dans la chaîne d'audit, vérifiable hors ligne, et rejouable dans le portail. L'ADR-0019 (section 6) prévoyait que le core écrive le fichier à partir du flux qu'il relaie au navigateur.

Contraintes :

- l'agent ne décode aucune image (ADR-0019) et ne garde rien sur son disque (ADR-0016) ;
- l'enregistrement ne doit rien ajouter de sensible à la latence de la session ;
- le flux H.264 est enregistré **tel quel**, sans transcodage ;
- une session en repli sans EGFX (mises à jour bitmap) doit aussi être enregistrée ;
- le fichier doit être lisible par un lecteur courant et rejouable exactement par le portail.

## Décision

### 1. Capture par l'agent, transport et scellement de l'ADR-0016

**Écart à l'ADR-0019, section 6** : l'enregistrement est écrit par l'**agent**, sur le point d'extension `GraphicsObserver` d'`ostena-rdp` (PR 13), et non par le core à partir du relais.

- Un seul chemin pour le navigateur et, plus tard, le RDP natif, où le flux ne passe pas par le core.
- Le core relaie `ostena-frame` sans l'analyser ; il n'a pas à décoder les PDU graphiques du relais pour les enregistrer.
- Le flux reprend tout le transport des transcripts SSH : flux `Recording` du tunnel, préambule, accusés applicatifs du core, tampon de l'agent jusqu'à l'accusé, grâce de reconnexion, échec fermé (`ostena_tunnel::recording`). Le bilan de la session passe, comme pour SSH, par la file chiffrée de l'agent (PR 11d) ; l'enregistrement lui-même n'est jamais écrit sur le disque de l'agent.
- **Coût** : le flux graphique monte deux fois de l'agent au core (relais et enregistrement), soit 1 à 10 Mbit/s de plus par session active. C'est l'objection de l'ADR-0019, acceptée ici pour l'unicité du chemin. Le core écrit des octets qu'il ne fait que valider.

L'observateur ne fait qu'ajouter au tampon de l'enregistrement, en mémoire, sous un verrou jamais disputé. Le tampon est remis à une file non bornée mais comptée en octets à la fin de chaque trame EGFX (`EndFrame`), hors d'une trame, ou tous les 64 Kio. Une tâche le déverse dans la file de la pompe du tunnel. Le chemin critique ne fait donc qu'une copie mémoire et aucune attente.

**Échec fermé** : une PDU ou une mise à jour que l'enregistrement ne peut pas prendre est refusée. C'est le cas si la file dépasse son budget (8 Mio par défaut, `rdp.recording_lost`), ou si la pompe a disparu. L'observateur rend `false`, le relais est refusé et la session se termine (`RDP-E020`). Rien n'est montré que l'enregistrement n'a pas pris. La file de l'observateur s'ajoute à la borne de l'ADR-0016 (tampon de la pompe) : au plus 8 Mio et une trame, en mémoire de l'agent.

**Fin** : `Recording::finish(raison)` écrit le bloc de fin et ferme la file. Sans lui (agent arrêté, session perdue), le core scelle l'enregistrement incomplet (`REC-E005`), comme un transcript.

### 2. Format : Matroska écrit en direct, une forme canonique

Le fichier est un **Matroska** (EBML, RFC 8794 ; éléments, RFC 9559). Il est écrit **par l'agent**, au fil de la session (`ostena_recorder::graphics`, écrivain EBML sans dépendance), et stocké **octet pour octet** par le core après une lecture stricte. Les octets scellés sont donc ceux que l'agent a envoyés.

- **En-tête** : `EBML` (DocType `matroska`, version 4, lecture 2), `Segment` de taille inconnue (écrit en direct). `Info` contient l'identifiant de la session comme `SegmentUUID`, son début (horloge de l'agent) comme `DateUTC`, la milliseconde comme unité de temps, et le titre `ostena <session>`. `Tracks` déclare deux pistes.
- **Piste 1, `S_OSTENA/RDPGFX`** (métadonnées, privée) : chaque message relayé, un bloc chacun, dans l'ordre. Le premier octet donne la sorte :
  - 1 : PDU EGFX entière ;
  - 2 : PDU EGFX dont le flux H.264 est le bloc suivant de la piste 2 (`offset u32 ‖ PDU sans ce flux`) ;
  - 3 : mise à jour bitmap ;
  - 15 : fin (`raison u8`, mêmes raisons que l'ADR-0016).

  C'est ce que le lecteur du portail rejoue exactement.
- **Piste 2, `V_MPEG4/ISO/AVC`** : le flux H.264 principal d'une surface, **tel que la cible l'a envoyé** (Annex B, paramètres dans le flux), lisible par un lecteur courant (vérifié avec `ffmpeg` dans `REG-RDP-07`). Pour éviter de le stocker deux fois, il est **découpé** de sa PDU : la PDU se reconstruit en remettant le bloc vidéo à l'offset indiqué. Le drapeau d'image clé suit la présence d'une image IDR.
  - La surface est la première qui envoie du H.264 ; à sa suppression, la suivante prend la piste.
  - Les autres surfaces, et le flux auxiliaire d'AVC444, restent entiers dans la piste 1.
  - Pour AVC444, la piste 2 porte le flux principal (vue YUV 4:2:0), lisible seul.
- **Clusters** de taille inconnue : un cluster s'ouvre au premier bloc, puis au premier bloc à 5 s ou plus du début du cluster courant. Les blocs sont des `SimpleBlock` sans laçage, temps relatif au cluster.
- **Forme canonique** : tailles et entiers sur le moins d'octets possible ; seuls le segment et les clusters ont une taille inconnue. Le lecteur n'accepte que ce que l'écrivain produit : un fichier n'a qu'un encodage. Il vérifie l'ordre des temps, la règle des clusters, l'appariement des blocs découpés, la longueur propre de chaque PDU reconstruite, le bloc de fin en dernier et rien après. Il n'accepte aucune taille de bloc au-delà de 4 Mio (taille maximale d'un message, ADR-0019).
- **Pas d'index** (`Cues`) ni de durée dans l'en-tête : le fichier est écrit en direct, sans retour en arrière. Un lecteur courant le lit en entier ; le portail aussi.

Alternatives écartées :

- un format binaire propre, dont le MKV serait dérivé par le core : deux formats, et ce qui est scellé n'est pas ce qui est lu ;
- le H.264 dans les deux pistes : double le volume ;
- une piste vidéo par surface : les pistes doivent être déclarées dans l'en-tête, avant que les surfaces existent.

### 3. Repli sans EGFX : les mises à jour telles que relayées

Une cible qui peint par des bitmaps (repli sans EGFX) est enregistrée dans la piste 1, chaque mise à jour **telle que relayée** : rectangles, en RLE ou bruts, déjà validés par l'agent. C'est la forme compacte voulue, sans travail de plus.

**Pas d'images clés périodiques** : il faudrait que l'agent décode les bitmaps dans une image du bureau. Cela contredit l'ADR-0019 (l'agent ne décode aucune image) et coûterait environ 3,7 Mo par session en 1280 × 720, plus le décodage de chaque mise à jour. Conséquence : pour se placer à un instant, le lecteur rejoue depuis le début (décodage WebAssembly du client web, bien plus rapide que le temps réel). Si cela devient un problème sur de longues sessions, le core pourra calculer des images clés hors ligne, sans toucher au fichier scellé.

### 4. Entrées : rien en clair, rien du tout

L'observateur n'est que sur le chemin graphique : **aucune entrée** (clavier, souris, tactile) n'est enregistrée, ni en clair ni en métadonnées.

Même les instants des frappes trahissent une saisie (rythme d'un mot de passe) : ils ne sont pas gardés. Ce que l'utilisateur tape et qui s'affiche est dans l'image, comme pour SSH. Le bilan de la session compte déjà les trames d'entrée (`inputs`, ADR-0019). Le presse-papiers et les lecteurs redirigés relèvent de la PR 17.

### 5. Réception, stockage et scellement par le core (PR 14b)

Le core réutilise la réception des transcripts (ADR-0016) : flux `Recording`, préambule, accusés, reprise pendant la grâce, écriture hors des workers async, fichier en ajout seul puis immuable (`core.audit.worm`), sceau dans la même transaction que la ligne.

- Le lecteur est choisi d'après le **protocole de la session** (`access_grant.protocol`) : asciicast pour SSH, `GraphicsReader` pour RDP. Une session RDP ouverte par cet agent est la seule acceptée (`REC-E002` sinon).
- Le fichier `<session>.mkv` est créé dans le répertoire des transcripts, avec les mêmes droits. Le core y écrit les unités validées, telles que reçues.
- La ligne `session_transcript` gagne une colonne `format` (`asciicast`, `mkv`), migration 0014 ; `events` y compte les messages, `output_bytes` les octets de la piste H.264.
- Au jalon M2, le répertoire est `[core.ssh] transcripts_dir` : la réception des flux `Recording` n'est active qu'avec `[core.ssh]`. Une section de configuration RDP du core viendra avec la décision d'accès RDP (PR 13c).
- Le sceau reste `transcript.sealed`, avec le champ `format = "mkv"`, le SHA-256, la taille, le nombre de messages et d'octets vidéo. Un seul vérificateur sert donc les deux formats.
- Limites : 4 Gio et 8 h 10 min par défaut (`REC-E003`).

### 6. Vérification hors ligne (PR 14b)

`ostena audit verify --transcripts <répertoire>` couvre les fichiers `.mkv`. Un sceau d'un `format` inconnu est mal formé (`AUD-E020`). Les codes restent ceux des transcripts : absent `AUD-E017`, modifié `AUD-E018`, sans sceau `AUD-W005`, incomplet `AUD-W006`. Toute session RDP ouverte dans l'export doit avoir son sceau (`AUD-E019`, ou `AUD-W007` tant qu'elle peut durer). Le vérificateur ne relit que les empreintes : la lecture stricte a eu lieu à la réception.

### 7. Rejeu dans le portail (PR 14b)

- **Route** `GET /api/v1/access-sessions/{id}/recording` : le fichier tel que scellé, `video/x-matroska` pour RDP (`application/x-asciicast` pour SSH, servi de même).
  - Accès : l'utilisateur de la session, ou un compte de rôle audit (ADR-0022) ; sinon 404 `WEB-E005`, sans dire si la session existe. Un enregistrement en cours ou sans fichier donne la même réponse. L'usage du rôle audit cumulé avec un autre est consigné (`admin.role_cumulation_used`).
  - Seuls les enregistrements scellés, complets ou non, sont servis. Le core relit le fichier et vérifie sa taille et son SHA-256 contre la ligne du sceau : un fichier altéré n'est pas servi (`WEB-E012`, journal `web.recording_altered`).
  - Sans paramètre `from`, le fichier n'est servi que s'il tient dans **une fenêtre (4 Mio)** ; au-delà, `WEB-E012` avant toute lecture et tout événement : il se lit par fenêtres.
  - **Lecture par fenêtres** (jalon M3, PR 14b) : avec `from=<octet>.<morceau>`, le core sert une fenêtre de **4 Mio au plus** du fichier déchiffré (des morceaux entiers pour un enregistrement chiffré, ADR-0035) et la position de la suivante dans l'en-tête `Ostena-Recording-Next` (absent après la dernière). Le lecteur du portail ne lit que par fenêtres et ne demande la suivante qu'une fois la précédente lue : le core et le navigateur tiennent une fenêtre à la fois, quelle que soit la taille de l'enregistrement (4 Gio au plus, la limite de l'enregistreur).
    - **Ouverture** : à `from=0.0`, ou quand le core ne connaît plus l'ouverture (autre session de connexion, 30 min sans fenêtre, 1 024 lectures ouvertes au plus, puis la plus ancienne est oubliée), le fichier entier est haché par tampon de taille fixe et comparé au sceau (`WEB-E012` sinon), puis `recording.viewed` est écrit, accordant. Les fenêtres suivantes de la même session de connexion n'écrivent rien : une lecture, un événement. Recommencer le rejeu rouvre la lecture (nouvel événement).
    - **Fenêtres suivantes** : droits et motif vérifiés à chaque requête, taille du fichier comparée au sceau ; pour un enregistrement chiffré, chaque morceau s'authentifie (nonce et donnée associée liés au numéro du morceau et à l'enregistrement : une position que le core n'a pas donnée ne déchiffre rien, `WEB-E012`) ; une position hors du fichier ou mal formée est refusée (`WEB-E006`). Un enregistrement en clair (antérieur au chiffrement, ou mode développement) n'a pas cette authentification par morceau : entre l'ouverture et une fenêtre suivante, son intégrité repose sur l'attribut immuable du stockage WORM (ADR-0012) et sur le contrôle de taille.
    - **Mémoire du core** : une fenêtre (4 Mio et un morceau) par lecture en cours, **16 lectures au plus pour tout le core, dont 4 par utilisateur**, soit environ 64 Mio. Une lecture compte de la vérification du sceau jusqu'au dernier octet envoyé : un client qui lit lentement garde sa place, pas celles des autres. Au-delà, la requête attend 5 s, puis reçoit 503 `WEB-E014` (journal `web.recording_busy`).
  - **Motif** (jalon M3, R8) : le rôle audit qui rejoue la session d'un autre utilisateur donne un motif, `?reason=…` (10 à 256 caractères après retrait des espaces de début et de fin, sans caractère de contrôle, encodage de formulaire). Sans motif : 400 `WEB-E013`, rien n'est lu ni écrit ; motif mal formé ou hors bornes : 400 `WEB-E006`. Le motif n'est demandé qu'une fois le rôle vérifié : pour tout autre compte, la session reste cachée (404). L'utilisateur qui rejoue sa propre session n'en donne pas (un motif fourni est ignoré). Le motif est écrit **en clair** dans la chaîne : il sert à contrôler les consultations, et la personne enregistrée le retrouve dans l'export de ses données (`ostena audit user-export`, R6). La page « Mes sessions » ne liste que les sessions de l'utilisateur. Le rôle audit a sa page, « Sessions (audit) » (jalon M3, PR 14a) : `GET /api/v1/audit/access-sessions` (rôle `audit`, filtre `q` sur l'identifiant de l'utilisateur ou `compte@ressource`, 100 sessions au plus, chacune avec son `user`) ; le bouton « Rejouer » d'une session d'un autre utilisateur ouvre d'abord un formulaire de motif (10 à 256 caractères, bouton inactif hors bornes), puis le lecteur avec `?reason=…`. Lire la liste n'écrit rien dans la chaîne ; l'usage du rôle audit cumulé est consigné par le routeur (`admin.role_cumulation_used`).
  - Chaque consultation écrit `recording.viewed` dans la chaîne d'audit (session d'accès, session de connexion, format, taille, canal, adresse ; `role = audit` et `reason` quand la session n'est pas celle de l'utilisateur). L'événement est **accordant** : s'il ne peut pas être écrit, rien n'est servi (`AUTH-E006`, 503).
  - La route est décrite dans l'OpenAPI (`getRecording`).
- **Lecteur** : le fichier est lu par le même `GraphicsReader`, compilé en WebAssembly dans `ostena-web-client` (`Replay`). `ostena-recorder` y est pris sans sa fonctionnalité `seal`, donc sans `ostena-crypto`. Les messages sont lus un par un, au fil du rejeu : le navigateur ne garde le fichier qu'une fois. Chaque message est dessiné à son temps par le visualiseur de la session en direct (`portal/src/rdp/viewer.ts`) : WebCodecs pour H.264, décodeur bitmap du client web. Rien n'est acquitté. Commandes : lecture, pause, recommencer, vitesse ×1 à ×8. Un enregistrement incomplet est rejoué jusqu'où il va, avec son code (`REC-E005`).
- La colonne « Rejeu » de la page « Mes sessions » ouvre le lecteur pour une session RDP dont l'enregistrement est scellé ou incomplet. Le rejeu des transcripts SSH est venu au jalon M3 (PR 14a, ADR-0016, section « Rejeu dans le portail »), par la même route.

### 8. Tests et mesures

- **`REG-RDP-07`** :
  - côté agent (PR 14a) : session navigateur de bout en bout contre la cible de test ; l'enregistrement est relu octet pour octet contre ce que le navigateur a reçu, sa piste H.264 est décodée par `ffmpeg` quand il est présent, et chaque image est non noire et non uniforme ;
  - côté core (PR 14b, `an_rdp_recording_is_written_as_received_and_sealed`) : l'enregistrement est écrit tel que reçu et scellé avec `format = "mkv"` ; un flux non canonique est refusé et scellé incomplet (`REC-E001`) avec ce qui était valide ;
  - hors ligne (`reg_rdp_07_rdp_recordings_are_checked_against_their_seals`) : toute modification du fichier est détectée (`AUD-E018`) ;
  - lecteur (`recordings_are_served_to_their_user_and_the_audit_role`) : servi à son utilisateur et au rôle audit seulement, tel que scellé, un fichier altéré refusé (`WEB-E012`), chaque consultation dans la chaîne ; le `Replay` WebAssembly rend les messages à leur temps et s'arrête sur `REC-E005` pour un fichier coupé. Le lecteur a été essayé dans Chrome sans interface sur l'enregistrement de `REG-RDP-07` : les trois images H.264 sont décodées par WebCodecs et dessinées ;
  - AVC444 suivra avec la PR 13c.
- **Fuzz** : `recorder_graphics`, le lecteur sur une entrée arbitraire découpée au hasard. Il vérifie que le résultat ne dépend pas du découpage, que les unités sont le flux lui-même et que chaque PDU reconstruite a sa propre longueur. Le corpus est rejoué en CI stable. Le lecteur du portail est le même code.
- **Mesures** : banc `cargo bench -p ostena-rdp --bench graphics`, troisième passe avec l'enregistrement (section « Mesures » ci-dessous).

### 9. Câblage dans l'agent Windows (PR 13d)

Les sessions RDP du portail sont servies par l'agent Windows seul (ADR-0019, section 12). Chaque session y est enregistrée :

1. **Ouverture d'abord.** Une fois la session admise par le gestionnaire (quotas), l'agent ouvre le flux `Recording` de la session sur le tunnel et démarre l'enregistrement (`Recording::start` : en-tête avec l'identifiant de la session, l'heure de l'agent et la taille du bureau demandée par le portail). Cela se fait **avant** la négociation avec le navigateur et avant tout contact avec la cible. Si le flux ne peut pas être ouvert, la session est refusée (`RDP-E026`, `rdp.recording_unavailable`) : aucun identifiant n'est envoyé à la cible.
2. **Pendant la session.** L'observateur est remis au pipeline graphique du driver (`Graphics::observer`). Une tâche déverse sa file dans la pompe des transcripts (`ostena_tunnel::recording::run`), une autre tâche. Si la pompe s'arrête en erreur (flux refusé ou arrêté par le core, lien perdu, core qui n'accuse plus), la session est coupée sans attendre la PDU suivante : `RDP-E026`. Une pompe déjà arrêtée au moment de se connecter empêche la connexion à la cible. Après une connexion, la coupure passe par la fermeture normale, qui ferme la session Windows (ADR-0026).
3. **Fin.** La raison de fin de la session est écrite dans le bloc de fin : fermée, expirée (inactivité comprise, comme pour SSH), révoquée, arrêt, erreur. L'agent attend ensuite que le core ait accusé tous les octets (borné par la pompe : 5 s une fois l'enregistrement complet, 15 s sans accusé). Puis la session quitte le gestionnaire : un arrêt de l'agent attend donc l'enregistrement, dans la grâce d'arrêt, avant de fermer le lien. Un enregistrement incomplet est journalisé (`agent.transcript_lost`) ; le core le scelle incomplet (`REC-E005`). Le bilan est `rdp.recording_ended` (PDU, PDU découpées, mises à jour bitmap, octets, pic de la file).
4. **Pas de grâce de reconnexion** pour une session du portail : le flux du navigateur passe par la même connexion du tunnel et ne lui survit pas. Le préambule annonce une grâce nulle ; le core scelle aussitôt un enregistrement dont le flux est perdu.
5. **Empreinte au repos** : rien n'est alloué avant une session. Le tampon de 64 Kio, les files et les deux tâches n'existent que pendant une session.

**Test** : `crates/ostena-cli/tests/agent_rdp.rs`. L'agent réel (`ostena agent run`) est lancé contre le core de test d'`ostena_tunnel::testing`, qui répond maintenant les paramètres RDP d'une ressource (`issue_rdp_grant`). Le test joue le navigateur : négociation, accusé de chaque image pendant 3 s, puis fermeture. Il vérifie que l'enregistrement reçu par le core est terminé par l'agent, lisible par le lecteur strict, qu'il porte la session et la taille dans son en-tête et le bloc de fin `closed`, et qu'il contient chaque octet graphique reçu par le navigateur, dans l'ordre. Un core de test qui refuse les enregistrements (`Behaviour::refuse_recordings`) fait couper la session, avec un bilan `RDP-E026`. Le core de test ne scelle pas : le scellement des `.mkv` par le vrai core est couvert sous Linux avec PostgreSQL (section 8).

**Limite** : ce test ne tourne pas dans le job CI `rdp-windows`. La cible de ce job écoute sur la boucle locale du runner, qui est aussi l'hôte de l'agent. Or le contrôle de périmètre de l'agent refuse la boucle locale et ses propres adresses (plancher, ADR-0005). Une exception de plancher locale n'y change rien : la politique poussée par le core garde le plancher et ne peut pas le lever (`TUN-E010`). Le test demande donc une cible distincte de l'agent, celle du laboratoire (ADR-0025), désignée par les variables `OSTENA_AGENT_RDP_TARGET_*`. Son branchement dans le laboratoire reste à faire, et le choix est laissé au responsable du projet : branchement dans le laboratoire, ou exception de plancher du développement reconnue par la vérification de la politique poussée.

### Codes et événements

| Code | Signification |
|---|---|
| `RDP-E020` | PDU ou mise à jour non remise à l'enregistrement (file au-delà du budget, pompe disparue) : session coupée |
| `RDP-E026` | enregistrement impossible à démarrer (session refusée avant tout contact avec la cible) ou perdu pendant la session (session coupée) ; événement `rdp.recording_unavailable` |
| `REC-E001` | flux d'enregistrement mal formé (forme non canonique, ordre, appariement, longueur de PDU) |
| `REC-E003` | taille ou durée maximale dépassée |
| `REC-E005` | enregistrement sans bloc de fin, ou coupé au milieu d'un bloc |

| `WEB-E012` | enregistrement non servi au lecteur : plus de 4 Mio demandés sans `from`, ou différent de son sceau |
| `WEB-E013` | session d'un autre utilisateur demandée par le rôle audit sans motif (R8) |
| `WEB-E014` | trop de lectures d'enregistrements en cours (503), à réessayer |

Événements : `rdp.recording_lost`, `rdp.recording_unavailable`, `rdp.recording_ended`, `agent.transcript_lost` (journal de l'agent) ; `transcript.sealed` avec le champ `format` (`mkv`), `transcript.refused` pour un enregistrement refusé, `recording.viewed` (chaîne d'audit) ; `web.recording_too_large`, `web.recording_busy`, `web.recording_altered`, `web.recording_unreadable` (journal du core).

## Conséquences

- Les sessions RDP sont enregistrées et scellées par les mécanismes éprouvés des transcripts ; la grâce de reconnexion leur profite.
- Le flux montant de l'agent double pour les sessions graphiques. À mesurer sur le laboratoire ; si le lien de l'agent est le goulot, revenir à l'écriture par le core (section 6 de l'ADR-0019) reste possible sans changer le format.
- Un enregistrement se lit avec un lecteur courant (piste H.264), et exactement avec le portail.
- Le fichier contient ce que la session a affiché, secrets compris : il est aussi sensible que la session.
- Le stockage grossit de 1 à 10 Mbit/s par session active ; les enregistrements sont purgés à échéance de `core.retention.recordings_days` (ADR-0033).

### Mesures (PR 14a)

Banc en mémoire, sans réseau, release, machine de développement partagée à 4 cœurs (voir la description de la PR pour les chiffres bruts) :

- **latence ajoutée** par l'enregistrement, de la trame MCS de la cible au dernier octet lu par le navigateur : p50 2,2 µs et p99 2,9 µs pour une trame P de 879 octets ; p50 28 µs et p99 51 µs pour une rangée de macroblocs de 31 Ko. La mesure est un majorant : dans le banc à un seul fil, la tâche qui déverse la file tourne parfois pendant la mesure. Le p99 de l'agent avec l'enregistrement reste à 15 µs et 176 µs, pour un budget de 0,5 ms ;
- **CPU** : +42 % et +30 % du temps de l'agent sur le chemin graphique, soit environ 2 µs par petite trame et 18 µs par trame de 31 Ko (deux copies mémoire et l'encodage des blocs). À 60 trames par seconde de 31 Ko, environ 1 ms de CPU par seconde de session ;
- **mémoire** : un tampon de 64 Kio par session, plus la file tant que la pompe ne l'a pas prise (pic mesuré : 31 Kio, une trame ; borne : 8 Mio). Aucune image du bureau ;
- **volume** : le fichier ne dépasse ce que le navigateur a reçu que de quelques octets par message (en-têtes de blocs, 1 % au plus dans `REG-RDP-07`).

### Limites connues

- Une seule piste vidéo : une session à plusieurs surfaces H.264 simultanées n'a que la première dans la piste lisible par un lecteur courant (toutes restent dans la piste 1).
- Le changement de taille du bureau en cours de session (désactivation-réactivation, ou [MS-RDPEDISP]) n'est pas noté : la piste 2 garde la taille du début. Le flux H.264 porte la nouvelle taille, qu'un lecteur courant suit.
- Le curseur n'est pas enregistré (pointeur dessiné par le navigateur, mises à jour du pointeur non relayées).
- Pas de saut rapide dans une session en repli bitmap (section 3).
- AVC444 et les codecs de tuiles EGFX attendent la PR 13c : leurs PDU sont déjà enregistrées entières, mais non rejouées.
- Le lecteur du portail lit par fenêtres de 4 Mio (jalon M3, PR 14b) : sans `from`, l'API ne sert qu'un fichier d'une fenêtre au plus. Revenir en arrière recommence depuis le début (pas d'image clé dans le fichier, § 3) : un long enregistrement se relit depuis le début.
- Pas de saut en arrière rapide dans le lecteur : il recommence depuis le début (section 3).
- `ostena-rdp` n'est pas encore lié au binaire de l'agent : le démarrage de l'enregistrement et de sa pompe pour chaque session navigateur se branche avec la PR 13c.

# ADR-0029 : Accès VNC

- **Statut** : Accepté. L'écart cryptographique des authentifications héritées (section 4) est accepté par le mainteneur du projet le 2026-12-07 (admis, confinés et journalisés). Mise en œuvre : sections 1 à 7 (PR 2, crate `ostena-rfb`) ; sections 8 à 10 par la PR 6 (`m3/vnc-native-web`), scindée (section 11) : PR 6a, socle protocolaire de l'écoute native ; PR 6b1, inventaire, PDP, grant et configuration ; PR 6b2, écoute native dans l'agent ; PR 6c (`m3/vnc-web-recording`), client web du portail ; PR 6d1 (`m3/vnc-recording`), format et encodeur de l'enregistrement. L'écoute native et les bureaux VNC du portail restent refusés en production jusqu'à l'enregistrement (PR 6d).
- **Date** : 2026-12-07

## Contexte

Le lot L8 du jalon M3 ouvre l'accès VNC : consoles d'hyperviseurs (QEMU/KVM), postes Linux (x11vnc, TigerVNC), postes macOS. La démonstration de M3 ouvre une session VNC vers un hyperviseur. Comme pour SSH et RDP, l'agent passerelle ouvre la session vers la cible, y joue l'authentification, et l'utilisateur ne voit jamais le secret.

Exigences :

- latence ajoutée **≤ 8 ms p99** (objectif du plan M3), établissement **< 5 s** ;
- empreinte minimale sur l'agent, Debian comme Windows : le VNC est léger, il est lié aux deux agents ;
- contrôle de périmètre `ostena-scope` sur toute connexion (ADR-0005) ;
- crate protocolaire sans base ni API, `#![forbid(unsafe_code)]`, analyseurs bornés, tests de propriétés et cibles de fuzz ;
- cryptographie dans `ostena-crypto` seulement ; le bastion s'adapte à l'existant : beaucoup de cibles VNC ne savent que l'authentification VNC (DES) ou, pour macOS, l'authentification Apple Remote Desktop.

Les références sont publiques : RFC 6143 (RFB 3.8), le registre IANA des types de sécurité RFB, la spécification communautaire du protocole RFB (VeNCrypt, Tight, ExtendedDesktopSize, LastRect, type 30).

## Décision

### 1. Une crate à nous, `ostena-rfb`

Le protocole RFB est petit (une dizaine de messages, quatre encodages utiles) : il est écrit dans `ostena-rfb`, sans bibliothèque RFB tierce, en Rust sûr. La crate ne dépend ni de la base ni de l'API. Nouvelle dépendance : **`miniz_oxide`** (MIT, Zlib ou Apache-2.0, déjà dans le graphe, sans code `unsafe`) pour les flux zlib de ZRLE et Tight. TLS passe par `tokio-rustls`, qui ne fait que porter la configuration construite par `ostena-crypto` (`deny.toml` ajoute `ostena-rfb` à ses parents admis).

### 2. Versions et poignée de main

- Versions **3.3, 3.7 et 3.8** ; le 3.889 des serveurs Apple est traité en 3.8 ; 3.4 à 3.6 sont lues comme 3.3 (RFC 6143, § 7.1.1). Tout autre majeur est refusé (`RFB-E002`).
- Le client partage le bureau (`shared = 1`) : il ne déconnecte pas les autres clients de la cible.
- Initialisation : écran **borné avant toute allocation** (8 192 pixels par côté, 16 Mi pixels, soit 64 Mio : un écran 4096 × 4096 ou deux écrans 4K), nom du bureau borné à 64 Kio, textes de la cible assainis (ASCII imprimable, 200 caractères) avant d'atteindre les journaux.
- Le client impose son format : 32 bits par pixel, profondeur 24, petit-boutiste, vraies couleurs, `0x00RRGGBB`. Tous les décodeurs en dépendent.

### 3. Sécurité : décidée par règle, jamais par la cible

| Déclaration de la cible (inventaire) | Types acceptés |
|---|---|
| VeNCrypt (épinglage ou PKI) | **VeNCrypt seul**, sous-type X.509 selon le secret : X509Plain (compte), X509Vnc (mot de passe), X509None (aucun) |
| Héritée (une ou plusieurs déclarations) | dans l'ordre : Apple Remote Desktop (compte), authentification VNC (mot de passe), None, VeNCrypt Plain (développement seulement) |

- **VeNCrypt** (type 19, version 0.2) : TLS **1.3** seul (`ostena_crypto::tls::target::vnc_client_config`), mêmes suites, groupes et signatures que le profil des cibles RDP (AES-256-GCM, P-256 et P-384, certificats RSA 2 048 à 8 192 ou ECDSA P-256). Le certificat de la cible est vérifié **avant tout envoi d'identifiant** : empreinte SHA-256 épinglée, ou chaîne vers l'autorité du client (nom ou adresse de la cible dans le SAN, `serverAuth`). Il n'existe pas d'option « sans vérification » : un certificat ni épinglé ni validé par une PKI est refusé, en production comme en développement (`RFB-E006`).
- **Pas de repli** : une cible déclarée en VeNCrypt qui ne le propose pas est refusée (`RFB-E003`). La liste des types n'est pas protégée : un repli serait une rétrogradation qu'un attaquant sur le chemin pourrait imposer en retirant VeNCrypt de la liste.
- **Toujours refusés** : les sous-types TLS anonymes (TLSNone, TLSVnc, TLSPlain), qui n'authentifient aucune cible et n'ont pas de suite dans le profil ; les sous-types SASL ; tout type non listé.
- **VeNCrypt Plain** (sous-type 256, compte en clair sur le réseau) : refusé en production par le driver (`RFB-E009`), admis en développement pour les laboratoires.
- Les types hérités ne sont admis que **déclarés cible par cible** dans l'inventaire, et chaque session qui en utilise un émet `vnc.legacy_security` (avertissement, journal et audit).

### 4. Écart : authentification VNC et Apple Remote Desktop vers les cibles (proposé, en attente de la décision du mainteneur du projet)

- **Authentification VNC** (type 2) : DES en mode ECB sur le défi de 16 octets, clé tirée des 8 premiers octets du mot de passe (bits inversés). DES n'est pas un mécanisme conforme ([PG-083]) et la réponse se casse hors ligne à partir d'un seul échange observé.
- **Apple Remote Desktop** (type 30) : Diffie-Hellman anonyme dans le groupe choisi par la cible, MD5 du secret partagé comme clé AES-128, nom et mot de passe chiffrés en ECB. Ni MD5 ni ECB ne sont conformes, et l'échange n'est pas authentifié.

**Recommandation retenue en attendant la décision** (le code la suit) : ces deux mécanismes sont **admis, confinés et journalisés**.

- Déclarés cible par cible (option de l'inventaire, journalisée à chaque session), jamais négociés ; VeNCrypt est préféré dès que la cible l'offre, et il exclut alors tout type hérité.
- Ils ne protègent que le segment agent-cible ; le lien poste-bastion reste en TLS 1.3 (portail) ou en VeNCrypt TLS 1.3 (écoute native, section 8).
- Les primitives vivent dans **`ostena_crypto::legacy_vnc`** et nulle part ailleurs : aucun DES, MD5, AES-ECB ou exponentiation modulaire générique n'en sort. Bornes : groupe ARD de 1 024 à 4 096 bits, module impair, générateur et valeur publique de la cible dans `[2, p − 2]`, nom et mot de passe de 63 octets au plus sans NUL (`RFB-E011`).
- Bibliothèques, toutes déjà dans le graphe des dépendances : **DES** par la crate `des` (RustCrypto) plutôt que par la fonctionnalité `legacy-des` d'aws-lc-rs, qui bascule toute la construction sur d'autres liaisons et refuse les clés faibles de DES, que produisent les mots de passe courts (un mot de passe vide donne la clé nulle) ; **MD5** par `md-5` (aws-lc-rs n'en expose pas) ; **exponentiation modulaire** par `crypto-bigint` (temps constant en l'exposant ; aws-lc-rs n'expose pas de grands entiers) ; **AES-128-ECB** par aws-lc-rs. `deny.toml` admet `des`, `md-5` et `crypto-bigint` sous `ostena-crypto`.

Il est décrit comme écart dans l'amendement du 2026-12-07 de l'ADR-0009 et dans `CLAUDE.md` (« Autres écarts acceptés »), avec la même mention d'attente.

Alternatives laissées au mainteneur : refuser ces types en production (option journalisée, avec un code `CFG-P0xx`, au prix de ne pas joindre les cibles qui ne savent rien d'autre), ou les restreindre à des réseaux d'administration déclarés.

### 5. Messages du serveur et encodages

- Décodage **un événement à la fois** (début et fin de mise à jour, rectangle, redimensionnement, sonnerie, presse-papiers) ; aucun état ne change tant que le message ou le rectangle entier n'est pas reçu ; chaque longueur est bornée **avant d'être attendue** : rectangle dans l'écran, raw = surface × 4, ZRLE au plus la borne de la surface (palette de 127 couleurs par tuile et 4 octets par pixel, plus le surcoût zlib), longueurs compactes de Tight sur 22 bits et bornées par la taille décompressée, presse-papiers de la cible de 1 Mio au plus, 16 écrans au plus pour ExtendedDesktopSize. Un message inconnu ou un encodage non annoncé ferme la session (`RFB-E007`).
- Encodages annoncés, dans l'ordre : **ZRLE, Tight, CopyRect, raw**, puis les pseudo-encodages **DesktopSize, ExtendedDesktopSize, LastRect**. Aucun curseur, aucune extension du presse-papiers, aucun niveau de qualité JPEG.
- **Tight sans JPEG** : un serveur Tight n'envoie du JPEG que si le client annonce un niveau de qualité ; il n'est pas annoncé, et un rectangle JPEG est refusé. C'est le choix le plus léger : aucune dépendance (un décodeur comme `zune-jpeg` ajouterait du code et de la mémoire pour une image que l'enregistrement réencode de toute façon). JPEG pourra être réexaminé si les bancs de la PR 11 montrent un débit insuffisant sur un lien lent.
- Flux zlib persistants (un pour ZRLE, quatre pour Tight, remis à zéro sur demande de Tight), créés à leur premier usage (environ 43 Kio chacun) ; chaque morceau est décompressé entier dans un tampon borné d'avance.

### 6. Driver et API

`VncDriver` implémente le trait `Driver` d'`ostena-session` (ADR-0018) : il ne compose que les adresses d'un `PinnedTarget` (contrôle de périmètre par type), dans l'ordre, dans le délai donné. Les paramètres viennent du core (`TargetParams` : VeNCrypt et sa confiance, déclarations héritées, secret, partage) ; la politique de l'agent (`VncPolicy`) porte le mode et les bornes de l'écran. La session (`Session`) lit les événements dans une tâche et accepte en parallèle les entrées (clavier, souris, presse-papiers) et les demandes de mise à jour ; après chaque fin de mise à jour, elle demande la suivante (incrémentale). Le raccordement au gestionnaire de sessions de l'agent et au core est la PR 6.

Événements : `vnc.target_connected` (version, sécurité, taille de l'écran), `vnc.legacy_security` (avertissement, à chaque session en sécurité héritée), `vnc.target_refused` (code et raison d'un échec).

Codes : `RFB-E001` cible injoignable, `RFB-E002` version, `RFB-E003` aucun type de sécurité admis, `RFB-E004` refus de la cible avant authentification, `RFB-E005` identifiants refusés, `RFB-E006` TLS VeNCrypt (certificat ou profil), `RFB-E007` protocole, `RFB-E008` délai, `RFB-E009` paramètres (dont Plain en production), `RFB-E010` écran hors bornes, `RFB-E011` échange hérité refusé.

### 7. Tests

- Vecteurs de l'authentification VNC et d'ARD calculés indépendamment (DES-ECB, exponentiation, MD5, AES-128-ECB) ; refus des groupes et valeurs ARD hors bornes ; profil VeNCrypt en TLS 1.3 seul.
- Tests unitaires et de propriétés : chaque sous-encodage ZRLE, chaque filtre Tight, CopyRect avec recouvrement comparé à une copie par tampon, mêmes événements et même écran quel que soit le découpage des lectures, aucune écriture hors du rectangle.
- Faux serveur RFB : authentification VNC en 3.8, None en 3.3, ARD en 3.889, VeNCrypt X509Vnc et X509Plain avec certificat épinglé, refus d'un autre certificat avant tout identifiant, VeNCrypt déclaré mais absent, raison d'un refus assainie, Plain refusé en production, délai.
- **Serveur VNC de QEMU** (machine en pause) en CI, job `vnc-interop` : None, authentification VNC (et refus d'un mauvais mot de passe), VeNCrypt X509Vnc épinglé et par PKI, et **le même écran obtenu par raw, CopyRect, ZRLE et Tight**.
- Cibles de fuzz : `rfb_handshake`, `rfb_server_messages`, `rfb_zrle`, `rfb_tight`, dans `fuzz/`, `cargo xtask fuzz` et la campagne nocturne ; corpus rejoués par les tests stables.

### 8. Écoute native sur l'agent (PR 6, décrite ici)

L'agent écoute en **RFB 3.8 avec VeNCrypt seul** (X509Plain ou X509Vnc), TLS 1.3 au profil figé d'`ostena-crypto`, certificat de l'agent. Le client VNC habituel de l'administrateur s'y connecte ; le **grant tient lieu de mot de passe** (usage unique, TTL 60 s, anti-rejeu, ADR-0004), le nom d'utilisateur désignant la cible quand le client en envoie un. Aucun type hérité n'est offert côté utilisateur. L'agent rejoue ensuite vers la cible les messages du client, filtrés (types connus seulement, longueurs bornées), et relaie les mises à jour décodées.

**Précisions de la mise en œuvre (PR 6a).**

- **X509Plain seul.** Le sous-type X509Vnc n'est pas offert : la réponse DES au défi ne transporte pas le grant (8 octets du mot de passe seulement) et l'agent ne pourrait pas le vérifier ; elle l'exposerait en outre à une attaque hors ligne. Le client envoie donc nom et mot de passe dans la TLS (Plain de VeNCrypt), lus bornés (nom 255 octets, assaini ; mot de passe 4 096 octets, directement dans un `SecretString`).
- **Versions 3.7 et 3.8** : les deux négocient le type de sécurité dans une liste ; un client 3.3 reçoit un refus avec raison. Un échec de connexion répond `SecurityResult` en échec, avec la raison fixe « acces refuse » en 3.8 ; la cause (code `GRT`, `TUN`, `ACC`) ne va qu'aux journaux.
- **Profil TLS** : `ostena_crypto::tls::vnc_listener`, celui des écouteurs natifs de l'ADR-0028 (section 7, écart accepté le 2026-12-07), réduit à TLS 1.3 : `TLS13_AES_256_GCM_SHA384`, groupes `SecP256r1MLKEM768` et `X25519MLKEM768` puis P-256 et P-384, certificat ECDSA P-256, ni reprise, ni ticket, ni 0-RTT, pas de certificat client. Vérifié avec TigerVNC (GnuTLS, sans ML-KEM : P-256).
- **Messages du client** : les six de la RFC 6143 (§ 7.5) seulement, bornés avant d'être attendus (1 024 encodages, presse-papiers de 1 Mio, longueur négative du presse-papiers étendu refusée) ; un format de pixel doit être en vraies couleurs, de 8, 16 ou 32 bits, chaque composante tenant dans le pixel. Les messages étendus (mises à jour continues, `Fence`, `SetDesktopSize`, QEMU) ne sont jamais activés : l'agent n'envoie pas ce qui les permet, et ils ferment la session (`RFB-E012`).
- **Relais** (`ostena_rfb::relay`) : clavier et pointeur vers la cible dès réception (activité de la session) ; presse-papiers selon les fonctions du grant, refus journalisé `vnc.clipboard_refused` ; les rectangles décodés de la cible sont rassemblés (64, puis leur rectangle englobant) et partent, en **raw dans le format du client**, à la fin de chaque mise à jour de la cible si le client en a demandé une. Une demande qu'on peut servir avec ce qui a déjà changé fait redemander cette zone à la cible : le tampon d'écran n'est lu que par une tâche, sans copie. Redimensionnement par DesktopSize si le client l'annonce, sinon fin de session. Pas d'encodage compressé vers le client au jalon M3 (le lien poste-agent est le réseau d'administration) : ZRLE pourra être ajouté si les bancs de la PR 11 le demandent.
- **Latence** : le relais mesure ce qu'il ajoute, de la fin d'une mise à jour de la cible au dernier octet écrit au client. Banc `bench_latency_of_the_relay` (`ostena-rfb/tests/native.rs`, job `vnc-interop`, 2 000 frappes) : de l'ordre de 20 µs au p99 en boucle locale, loin de l'objectif de 8 ms ; seuil bloquant optionnel `OSTENA_BENCH_VNC_MAX_P99_US`, rendu obligatoire par la PR 11.
- **Codes** : `RFB-E012` client natif refusé (version, sécurité, message, borne), `RFB-E013` TLS de l'écoute, `RFB-E014` accès refusé (grant, cible du nom d'utilisateur), `RFB-E015` flux du navigateur refusé (PR 6c).

### 9. Client web du portail (PR 6)

Le portail affiche le VNC par `ostena-frame` (ADR-0006), comme le RDP : l'agent décode les mises à jour et envoie des rectangles dans les formats que le module WebAssembly sait déjà peindre ; les entrées du navigateur suivent le chemin prioritaire du tunnel (ADR-0008). Objectif de latence ajoutée : ≤ 8 ms p99, mesuré par les bancs de la PR 11.

### 10. Enregistrement (PR 6)

L'écran décodé par l'agent est encodé en **H.264 à basse cadence** (images seulement quand l'écran change) dans le format d'enregistrement de l'ADR-0023, scellé de la même façon ; aucune entrée clavier ou souris n'est enregistrée.

**Précisions de la mise en œuvre (PR 6d1 : format et encodeur, `ostena-recorder`).**

- **Encodeur maison** (`ostena_recorder::h264`, aucune dépendance) : aucune bibliothèque H.264 sous licence admise n'est à la fois légère, sans code natif et maintenue ; un encodeur complet (transformée, quantification, débit) serait un projet en soi. Le choix retenu est un **sous-ensemble sans perte** du profil Constrained Baseline : CAVLC, une tranche par image, une image de référence, ordre des images tiré du numéro d'image, filtre de dégroupage désactivé. Chaque macrobloc est soit **P_Skip** (inchangé : tous les vecteurs de mouvement du flux sont nuls, la copie est exacte), soit **Intra 16×16 sans résidu** (macrobloc d'une seule couleur dont le bord du voisin a exactement cette couleur : prédiction verticale ou horizontale exacte), soit **I_PCM** (les échantillons tels quels). Rien n'est quantifié : l'image décodée est, échantillon pour échantillon, l'écran converti en YCbCr 4:2:0 (BT.709, plage limitée, signalé dans la VUI), et l'encodeur garde cette reconstruction. Les côtés impairs sont arrondis au pair supérieur (recadrage 4:2:0 par deux pixels).
- **Vérifié bit à bit** : `ffmpeg` décode le flux et rend exactement la reconstruction de l'encodeur (tests de `h264`, obligatoires dans le job `vnc-interop`) ; tests de propriétés : quelles que soient les zones changées et le budget, l'écran finit dans la reconstruction.
- **Volume** : 384 octets par macrobloc changé qui n'est pas d'une seule couleur, environ 2 octets pour un macrobloc d'une couleur, rien pour un macrobloc inchangé. Un plein écran 1920 × 1080 en I_PCM fait 3,1 Mio ; un terminal qui défile en plein écran peut produire plusieurs Mio par seconde à la cadence maximale. Chaque image est bornée par un budget (au plus 4 Mio par bloc Matroska) : au-delà, les macroblocs changés restants passent dans l'image suivante (dans une image IDR, ils sont prédits de leur voisin puis repris). La limite de 4 Gio par enregistrement (ADR-0023) s'applique. Un encodeur à transformée (résidus quantifiés) réduirait ce volume ; il est laissé à une PR ultérieure si les mesures le demandent.
- **Profil VNC du format de l'ADR-0023** : piste privée `S_OSTENA/VNC` (au lieu de `S_OSTENA/RDPGFX`), blocs `kind::SCREEN` (`largeur u16 ‖ hauteur u16`) suivis chacun de leur image sur la piste vidéo ; la première image, et la première après un changement de taille, est une image clé ; un fichier n'a qu'un profil, les sortes de l'autre sont refusées (`REC-E001`). Le lecteur strict du core, du vérificateur et du portail est le même ; la cible de fuzz `recorder_graphics` reçoit une graine VNC.
- **Mémoire** : la reconstruction (1,5 octet par pixel, 3,1 Mio en 1920 × 1080) et une image en cours d'écriture, bornée par le budget.

### 11. Découpage de la PR 6

- **PR 6a (`m3/vnc-native-web`)** : socle testable seul. Profil TLS de l'écoute (`ostena_crypto::tls::vnc_listener`) ; côté serveur d'`ostena-rfb` (`server` : négociation, TLS, lecture des identifiants, messages du client, encodage raw dans le format du client ; `relay` : relais vers la session de la cible) ; codes `RFB-E012` à `RFB-E014` ; cible de fuzz `rfb_native_client` ; tests de bout en bout où le client d'`ostena-rfb` joue le poste (PKI de la racine du core, mauvais grant, autre racine), TigerVNC viewer en CI (`vnc-interop`) et banc de latence.
- **PR 6b** : l'écoute dans l'agent (`[agent.vnc_native]`, désactivée par défaut, adresse non spécifiée refusée en production comme pour l'ADR-0028), le certificat d'écoute émis et renouvelé par la CA du core par le tunnel (mécanisme de la PR 8b, partagé), les paramètres VNC des ressources dans l'inventaire (migration 0024), le PDP et le grant du protocole VNC (canal `vnc-native` côté core), le raccordement du `VncDriver` au gestionnaire de sessions de l'agent, les événements `vnc.native_session_opened` et `vnc.native_session_closed` et leur trace dans la chaîne d'audit. Tant que l'enregistrement (PR 6d) manque, l'écoute native est refusée en production. Scindée à son tour :
  - **PR 6b1 (`m3/vnc-native-wiring`)** : côté core et configuration, testable sans agent (précisions ci-dessous) ; l'agent refuse encore `[agent.vnc]` et `[agent.vnc_native]` (`AGT-E019`).
  - **PR 6b2 (`m3/vnc-native-wiring-b`)** : côté agent : certificat d'écoute partagé avec l'écoute RDP native, écoute et admission, vérification du grant par le tunnel et de son lien avec la session de connexion, `VncDriver` vers la cible avec les secrets du magasin de l'agent, relais, gestionnaire de sessions, événements `vnc.native_session_opened` et `vnc.native_session_closed`, compte rendu de fin au core ; `AGT-E019` désigne désormais une écoute VNC native inutilisable.

**Précisions de la mise en œuvre (PR 6b1).**

- **Inventaire (migration 0024)** : colonnes `vnc_port`, `vnc_security` (`vencrypt` ou `legacy`), `vnc_target_name`, `vnc_certificate_sha256`, `vnc_legacy` (types hérités déclarés : `ard`, `vnc_auth`, `none`, `plain`) et `vnc_credentials` (`none`, `password`, `account`) de `resource`, cohérentes par contrainte. Règles (`ResourceVnc::check`, API et CLI `--vnc-*`) : VeNCrypt sans type hérité, nom et empreinte réservés à VeNCrypt (sinon PKI de `agent.vnc.pki_ca_bundle`) ; en hérité, au moins un type, et chaque type doit pouvoir être joué avec le secret choisi (`none` sans secret, `vnc_auth` avec un mot de passe, `ard` et `plain` avec un compte). `resource.created` porte ces réglages (`vnc_port`, `vnc_security`, `vnc_legacy`, `vnc_auth`, `vnc_target_name`, `certificate_sha256`).
- **PDP et grant** : protocole `vnc`, servi par le seul canal `vnc-native` (et réciproquement) ; une demande avec une taille de bureau est refusée. Une ressource sans réglages VNC donne `INV-E009`. Le grant est enregistré avec son canal et son `access.native_granted` (`door = vnc-native`) ; à l'ouverture, le core envoie à l'agent les paramètres VNC (`VncTargetParams` : compte, nom de la ressource, sécurité, nom, empreinte, types hérités, secret) et la session de connexion du grant, que l'agent compare à celle de la connexion (comme pour la porte directe RDP).
- **Presse-papiers** : les droits n'ont pas encore de fonction « presse-papiers » ; le grant VNC n'en porte donc aucune et le relais refuse le presse-papiers (`vnc.clipboard_refused`). L'ajout de cette fonction au modèle de droits est laissé à une PR ultérieure.
- **Configuration de l'agent** : `[agent.vnc]` (magasin des secrets des comptes, `secret_storage`, PKI des cibles, délai de connexion ; `CFG-V025`, `CFG-P028` en clair) et `[agent.vnc_native]` (adresse, noms, bornes des connexions non authentifiées, délai de connexion ; `CFG-V026`, adresse non spécifiée `CFG-P029`, présence refusée en production `CFG-P036` jusqu'à la PR 6d). Désactivées par défaut.
- **Certificat d'écoute** (PR 6b2) : un seul certificat d'écoute par agent, partagé par les écoutes RDP et VNC natives, dont les noms sont l'union des `names` des deux sections ; il est émis par l'autorité de `[core.rdp_native]`, dont le nom n'est pas changé dans ce lot (renommage éventuel laissé au mainteneur du projet).

**Précisions de la mise en œuvre (PR 6b2).**

- **Certificat partagé** (`listener_cert` de l'agent) : une clé (`rdp_listener_key`, nom conservé), un suivi, une identité publiée aux deux écoutes ; chacune en tire sa configuration TLS (profil de l'ADR-0028 pour RDP, `vnc_listener` pour VNC). Messages du tunnel inchangés (`RdpListenerKey`, `RdpListenerCertificate`).
- **Admission et délai** : bornes des connexions non authentifiées par adresse et au total, puis `login_grace_secs` pour la négociation, la TLS, la lecture du grant et sa vérification par le core.
- **Vérification** : grant vérifié par l'agent (jti consommé dans le journal), puis par le core ; la réponse doit porter le protocole VNC, les paramètres VNC et la session de connexion, et la liaison du grant doit être celle de cette session et du compte. Le nom d'utilisateur, s'il est donné, désigne `ressource` ou `compte#ressource`. Tout refus après l'ouverture côté core lui est rapporté aussitôt (session fermée).
- **Session** : quotas du gestionnaire partagé (protocole `vnc`), coupure à la révocation de la session de connexion et aux échéances du core, VeNCrypt partagé (`shared`) vers la cible pour ne pas déconnecter un autre spectateur. L'écran annoncé au client est celui de la cible, nommé par la ressource.
- **Secrets** : lus à l'ouverture dans `accounts_dir` (DPAPI sous Windows ; identifiant systemd `rdp_<fichier>` sous Debian, préfixe partagé avec RDP). Pas encore de commande de dépôt des secrets VNC.
- **Fonctionnalité `vnc`** du binaire (`ostena-rfb`, crate du dépôt, aucune dépendance nouvelle), active par défaut, absente des références de mesure d'empreinte ; un binaire sans elle refuse les sections VNC (`AGT-E019`).
- **Tests** : unitaires (nom d'utilisateur, admission, confiance de la cible, types hérités et secrets, presse-papiers) ; bout en bout avec le vrai agent et le core de test (`tests/agent_vnc.rs`) : certificat d'écoute reçu, grant invalide refusé, nom d'une autre ressource refusé et rapporté, grant valide jusqu'à la cible (injoignable, le contrôle de périmètre refusant les adresses de l'hôte), fin rapportée au core. Le relais lui-même est couvert par les tests d'`ostena-rfb`.
- **PR 6c** : le client web du portail sur `ostena-frame` (section 9).
- **PR 6d** : l'enregistrement (section 10) et la mention « l'écran est enregistré » au lancement. Scindée : **PR 6d1** (`m3/vnc-recording`), format et encodeur (`ostena-recorder`) ; **PR 6d2**, enregistrement par l'agent, réception par le core, relecture dans le portail, levée des refus de production.

**Précisions de la mise en œuvre (PR 6c).**

- **Core** : le protocole `vnc` est désormais servi par les canaux `web` et `vnc-native` (le canal `vnc-native` ne sert que VNC) ; une demande VNC avec une taille de bureau reste refusée, la cible imposant son écran. Le catalogue (`vnc`) signale les ressources qui ont des réglages VNC ; le grant web est enregistré avec son `access.web_granted` (protocole `vnc`) et ouvert sans session de connexion liée, comme les autres sessions du portail.
- **Pont** (`ostena_rfb::browser`, sans base ni API) : après Hello/HelloAck (v2, fonctions du presse-papiers selon les droits), l'agent envoie `DisplaySize` puis l'écran entier, et à chaque fin de mise à jour de la cible les rectangles modifiés, découpés en tuiles de 64 × 64 au plus (64 tuiles par message) dans le format bitmap déjà peint par le module WebAssembly (32 bits non compressé, lignes de bas en haut) ; un redimensionnement renvoie `DisplaySize` et l'écran entier. Entrées : `Key` en keysym X11 (29 bits au plus), `Pointer` en masque de boutons RFB (molette : boutons 4 à 7, appui puis relâche), `ClipboardText` en Latin-1 (un caractère hors Latin-1 devient `?`), borné et effacé après usage. Le presse-papiers suit les droits du grant (`CLIPBOARD_TO_TARGET`, `CLIPBOARD_FROM_TARGET`) : aucun droit VNC n'en porte encore, il est donc refusé et journalisé (`vnc.clipboard_refused`). Tout message inattendu du navigateur ferme la session (`RFB-E015`).
- **Agent** (`web_vnc`) : servi dès que `[agent.vnc]` est présent, par le même gestionnaire de sessions, le même contrôle de périmètre et les mêmes paramètres de cible que l'écoute native. Événements : `agent.vnc_web_started`, `agent.vnc_web_disabled` (production, `RFB-E009`), `agent.vnc_web_unavailable`, `vnc.web_session_opened`, `vnc.web_bridge_ended` (cause, mises à jour, entrées, octets, latence), `vnc.web_session_closed`, `vnc.web_refused`, `vnc.web_target_failed`. **En production, l'agent ne sert aucun bureau VNC au portail** tant que l'écran n'est pas enregistré (refus levé par la PR 6d).
- **Portail** : bouton « Bureau VNC » du catalogue, vue `VncView` (canevas à la taille de l'écran de la cible, Ctrl+Alt+Maj+F12 rend le focus au portail), traduction des touches en keysyms (`portal/src/vnc/keysym.ts`, touches tenues relâchées à la perte du focus). Le module WebAssembly gagne `keysym` et la taille d'écran ; aucune primitive cryptographique n'y entre (vérifié par `cargo xtask portal`).
- **Pas de nouvelle cible de fuzz** : le seul analyseur exposé au navigateur est celui d'`ostena-frame`, déjà couvert (`frame_decode`, `frame_reassembly`) ; le découpage en tuiles est couvert par des tests de propriétés.
- **Tests** : unitaires et de propriétés du pont (tuiles, boutons, Latin-1), bout en bout du pont contre une cible RFB scriptée (`ostena-rfb/tests/browser.rs`), agent réel (`ostena-cli/tests/agent_vnc.rs`), core (`tests/access.rs`), et Playwright (`portal/e2e/tests/vnc.spec.ts`) contre un serveur VNC QEMU dans l'espace de noms réseau de la cible (`tests/portal/e2e.sh`, `qemu-system-x86` dans le job `portal-e2e`).

## Conséquences

- Un quatrième protocole sans nouvelle bibliothèque protocolaire ; une seule nouvelle dépendance (`miniz_oxide`), déjà dans le graphe. `des`, `md-5` et `crypto-bigint`, déjà présents, deviennent des dépendances directes d'`ostena-crypto`, liées aux deux agents et au core.
- **Empreinte** : par session, l'écran décodé (8 Mio en 1920 × 1080), un tampon de lecture et jusqu'à cinq flux zlib d'environ 43 Kio, créés à la demande. Mesurée avec les bancs de la PR 11.
- **Interopérabilité** : les consoles d'hyperviseur (QEMU/KVM) et les serveurs Linux courants offrent VeNCrypt X.509 ou l'authentification VNC ; macOS offre ARD et l'authentification VNC. Une cible qui ne propose que les sous-types TLS anonymes doit être reconfigurée en X.509.
- **Évaluation CSPN** : l'écart de la section 4 s'ajoute à ceux de SSH et RDP ; tant qu'il n'est pas tranché, il est marqué « proposé ».
- **Limites connues** : pas de JPEG, pas de curseur local, pas d'extension du presse-papiers (texte Latin-1 de 1 Mio au plus), pas de redimensionnement demandé par le client (SetDesktopSize) ; un `close` n'interrompt pas une lecture en cours, qui se termine quand la cible ferme la connexion.

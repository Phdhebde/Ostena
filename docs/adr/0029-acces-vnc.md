# ADR-0029 : Accès VNC

- **Statut** : Proposé. L'écart cryptographique des authentifications héritées (section 4) est **proposé : en attente de la décision du mainteneur du projet** ; le code suit la recommandation décrite, qu'une autre décision ferait retirer ou restreindre. Mise en œuvre : sections 1 à 7 (PR 2, crate `ostena-rfb`) ; sections 8 à 10 décrites ici, mises en œuvre par la PR 6 (`m3/vnc-native-web`).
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

### 9. Client web du portail (PR 6)

Le portail affiche le VNC par `ostena-frame` (ADR-0006), comme le RDP : l'agent décode les mises à jour et envoie des rectangles dans les formats que le module WebAssembly sait déjà peindre ; les entrées du navigateur suivent le chemin prioritaire du tunnel (ADR-0008). Objectif de latence ajoutée : ≤ 8 ms p99, mesuré par les bancs de la PR 11.

### 10. Enregistrement (PR 6)

L'écran décodé par l'agent est encodé en **H.264 à basse cadence** (images seulement quand l'écran change) dans le format d'enregistrement de l'ADR-0023, scellé de la même façon ; aucune entrée clavier ou souris n'est enregistrée.

## Conséquences

- Un quatrième protocole sans nouvelle bibliothèque protocolaire ; une seule nouvelle dépendance (`miniz_oxide`), déjà dans le graphe. `des`, `md-5` et `crypto-bigint`, déjà présents, deviennent des dépendances directes d'`ostena-crypto`, liées aux deux agents et au core.
- **Empreinte** : par session, l'écran décodé (8 Mio en 1920 × 1080), un tampon de lecture et jusqu'à cinq flux zlib d'environ 43 Kio, créés à la demande. Mesurée avec les bancs de la PR 11.
- **Interopérabilité** : les consoles d'hyperviseur (QEMU/KVM) et les serveurs Linux courants offrent VeNCrypt X.509 ou l'authentification VNC ; macOS offre ARD et l'authentification VNC. Une cible qui ne propose que les sous-types TLS anonymes doit être reconfigurée en X.509.
- **Évaluation CSPN** : l'écart de la section 4 s'ajoute à ceux de SSH et RDP ; tant qu'il n'est pas tranché, il est marqué « proposé ».
- **Limites connues** : pas de JPEG, pas de curseur local, pas d'extension du presse-papiers (texte Latin-1 de 1 Mio au plus), pas de redimensionnement demandé par le client (SetDesktopSize) ; un `close` n'interrompt pas une lecture en cours, qui se termine quand la cible ferme la connexion.

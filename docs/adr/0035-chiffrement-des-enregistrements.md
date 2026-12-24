# ADR-0035 : Chiffrement des enregistrements au repos

- **Statut** : Accepté (décision du mainteneur du projet du 2026-12-07 : chiffrement par enregistrement livré avant toute installation chez un pilote ; la consigne de volume chiffré reste dans la documentation d'exploitation)
  - PR R5a (jalon M3, lot RGPD, écart E3) : format, `ostena_crypto::recording`, tests de propriétés, cible de fuzz `recording_open`, banc et mesure de mémoire.
  - PR R5b : clé maîtresse dans la configuration (`CFG-P035`), migration 23, écriture chiffrée par le core, sceau sur le chiffré, effacement cryptographique à la purge, rejeu déchiffré dans le portail. Les enregistrements VNC passent par le même écrivain depuis la PR 6d2 de l'ADR-0029.
  - PR 7b1 (ADR-0030) : le journal des applications web (contenu 3) passe par cet écrivain, sceau sur le chiffré (migration 27).
  - Amendement du 2026-12-24 (jalon M4, PR 13b, ADR-0041) : une clé par fichier quand un enregistrement en a plusieurs ; l'état de reprise d'un asciicast, chiffré en AES-256-GCM sous une clé dérivée de la clé maîtresse et de la clé enveloppée du fichier, s'efface avec elle.
- **Date** : 2026-12-07
- **Complète** : ADR-0009 (choix cryptographiques), ADR-0011 (clés du core), ADR-0016 (transcripts), ADR-0023 (enregistrements RDP), ADR-0033 (conservation et purge)

## Contexte

Les transcripts SSH et les enregistrements graphiques (RDP, puis VNC) contiennent ce que les administrateurs ont vu et fait, secrets affichés compris ; le journal des applications web (`web-jsonl-v1`, ADR-0030) dit où ils sont allés. Le core les écrit en clair dans `core.ssh.transcripts_dir` (écart E3 du lot RGPD, plan M3). Le volume chiffré (LUKS) exigé par la documentation d'exploitation protège contre le vol du disque, pas contre une copie faite sur la machine en marche, une sauvegarde de fichiers mal protégée ou un compte du système qui lit le répertoire.

Contraintes :

- le sceau de la chaîne d'audit doit rester vérifiable **sans secret** (`ostena audit verify --transcripts`, ADR-0016) ;
- le fichier est écrit **en flux**, au fil de la session, en ajout seul puis immuable (ADR-0012) ; ce qui est accusé à l'agent doit être dans le fichier (ADR-0016, accusés) ; un core arrêté laisse un fichier coupé, scellé incomplet au démarrage suivant ;
- une troncature doit se distinguer d'un fichier complet, même coupée à une frontière ;
- la purge à échéance (ADR-0033) doit rendre illisible **toute copie** du fichier, sauvegardes comprises ;
- latence et mémoire : rien de sensible sur le chemin de la session, une mémoire bornée par enregistrement en cours.

## Décision

### 1. Format en flux : AES-256-GCM par morceaux

Format version 1 (`ostena_crypto::recording`), entiers big-endian :

```text
fichier = en-tête ‖ morceau… ‖ morceau final
en-tête = "OSTRECE1" ‖ suite u8 (1) ‖ contenu u8 ‖ 0 u16 ‖ identifiant de l'enregistrement (16)
morceau = mot u32 ‖ AES-256-GCM(clé de données, nonce, ad, clair) ‖ étiquette (16)
mot     = final (bit 31) ‖ longueur du clair (bits 0 à 16, 65 536 au plus)
nonce   = 0 u32 ‖ numéro du morceau u64 (0, 1, 2…)
ad      = en-tête (28 octets) ‖ mot
```

- **Contenu** : 1 asciicast (ADR-0016), 2 Matroska (ADR-0023, ADR-0029), 3 `web-jsonl-v1` (ADR-0030). L'identifiant est celui de la session d'accès.
- **Nonce dérivé du numéro de morceau** : un morceau déplacé, retiré ou répété ne s'ouvre pas. La clé de données sert à un seul fichier, écrit une seule fois et jamais rouvert en écriture (la reprise pendant la grâce garde l'écrivain en mémoire, ADR-0016 ; après un arrêt du core le fichier est scellé incomplet, pas continué) : un nonce ne se répète jamais sous une clé. Au plus 2^32 morceaux (256 Tio).
- **Marqueur de fin** : le bit final est authentifié avec la longueur ; un fichier se termine par exactement un morceau final, éventuellement vide, et rien après. Seul le morceau final peut être vide. Un fichier coupé, même entre deux morceaux, est **tronqué** (`OpenError::Truncated`), jamais pris pour complet.
- **En-tête dans chaque donnée associée** : un morceau est lié à son enregistrement et à son type de contenu ; un en-tête réécrit pour un autre enregistrement ne déchiffre aucun morceau.
- **Vidage = morceau court** : l'écrivain garde au plus un morceau en mémoire ; chaque vidage du core (quand sa file est vide, ADR-0016) écrit ce qui est en attente comme un morceau court. Ce qui est accusé à l'agent est donc chiffré et dans le fichier. Surcoût : 20 octets par morceau, 0,03 % pour un morceau plein, davantage pour une session interactive (une ligne d'écho par morceau) dont le volume reste petit.
- **Lecture** : un lecteur sans entrées-sorties (`Opener`) et un `Read` (`DecryptReader`), qui ne rendent du clair qu'une fois son morceau authentifié, et ne disent « fin » qu'après le morceau final. Un fichier incomplet rend le clair de ses morceaux authentiques, puis l'erreur de troncature.

C'est la construction en flux à nonce dérivé du numéro de bloc et bit de fin authentifié décrite dans la littérature publique sur le chiffrement authentifié en ligne (« STREAM ») ; AES-256-GCM est retenu par l'ADR-0009 (conforme à l'ANSSI-PG-083, § 2.1.2.1, clé de 256 bits). Aucun écart.

Alternatives écartées :

- un seul message GCM pour tout le fichier : impossible à écrire en flux et à relire sans tout garder en mémoire ;
- des nonces aléatoires par morceau : 12 octets de plus par morceau et aucun contrôle d'ordre ;
- le chiffrement par le système de fichiers seul (fscrypt, LUKS) : ne survit pas à la copie du fichier ni à la sauvegarde, et ne permet pas l'effacement d'un seul enregistrement.

### 2. Clés : une clé de données par enregistrement, enveloppée par une clé maîtresse du core

- **Clé de données** : 256 bits aléatoires, tirés à l'enregistrement de la session (`MasterKey::new_data_key`), jamais écrits en clair.
- **Enveloppe** : AES-256-GCM (nonce aléatoire, `ostena_crypto::aead`), la donnée associée nommant l'enregistrement et son type de contenu (`ostena/recording-key/v1\0 ‖ identifiant ‖ contenu`) ; une clé enveloppée déplacée vers une autre ligne ne s'ouvre pas. Clé enveloppée : 61 octets. AES-KW (RFC 3394) donnerait le même service sans lien à l'enregistrement : écarté.
- **Clé maîtresse** : 32 octets aléatoires, `[core.ssh] recording_key = { credential = "recording.key" }`, lue comme les autres clés du core (ADR-0011) : credential systemd chiffré lié au TPM en production, fichier en mode 0600 toléré jusqu'au 2027-04-30 (`CFG-P011`, `CFG-P012`). La clé d'enveloppe et l'identifiant en sont dérivés (HKDF-SHA-256, domaines séparés) : la clé maîtresse elle-même ne chiffre rien. Une clé de mauvaise taille ou faite d'un seul octet répété est refusée ; une clé égale à la clé des commandes ou à celle des secrets TOTP aussi (une clé, un usage, comme l'ADR-0009 l'exige des clés symétriques du core).
- **Identifiant** (`kid`, 16 chiffres hexadécimaux, `HKDF(clé, "ostena/recording/key-id/v1")`) : stocké avec chaque clé enveloppée. Après une rotation, il dit quelle clé maîtresse ouvre un enregistrement ; les anciennes clés restent lisibles par `recording_previous_keys` (lecture seule).
- **Où est la clé enveloppée** : dans la ligne `session_transcript` (migration 23 : `wrapped_key`, `key_kid`), **jamais dans le fichier**. Le fichier seul, ou sa sauvegarde seule, ne s'ouvre pas ; la ligne seule non plus sans la clé maîtresse, qui n'est dans aucune sauvegarde (credential lié au TPM). La ligne reçoit sa clé enveloppée avant la création du fichier : aucun fichier chiffré n'existe sans sa clé.

### 3. Sceau sur le chiffré, vérification sans clé

L'écrivain hache ce qu'il écrit : la taille et le SHA-256 scellés dans `session_transcript` et `transcript.sealed` sont ceux du **fichier chiffré**. `ostena audit verify --transcripts` et `sha256sum` vérifient l'intégrité et la présence sans aucune clé, comme avant (`AUD-E017`, `AUD-E018`). `transcript.sealed` gagne `encrypted = true` et `recording_kid` ; les compteurs (événements, octets de sortie) restent ceux du clair. Un fichier mesuré après une erreur d'écriture (ADR-0016) est scellé sur ce qui est sur le disque, chiffré lui aussi.

### 4. Effacement cryptographique

La purge à échéance (ADR-0033, § 2) efface la clé enveloppée (`wrapped_key = NULL`, `key_destroyed_at`) dans la **même transaction** que `recording.purged`, qui porte `crypto_erased = true`, avant de retirer le fichier. Dès la validation, aucune copie du fichier (sauvegarde, réplique, disque récupéré) ne se déchiffre plus, même si le retrait du fichier échoue ou tarde (`AUD-W011`). Restent lisibles seulement les sauvegardes **de la base** antérieures, avec la clé maîtresse : leur durée de conservation, fixée par l'exploitant, borne la durée réelle de l'effacement (documentation d'exploitation, `docs/conformite/`, R7).

### 5. Mode développement et production

- **Production** : `[core.ssh]` sans `recording_key` est refusé au démarrage (`CFG-P035`).
- **Développement** : accepté, journalisé et écrit dans l'audit (`config.waiver`) à chaque démarrage ; les nouveaux enregistrements sont alors en clair, la ligne sans clé enveloppée.
- Les enregistrements écrits avant la mise à jour restent en clair (ligne sans `wrapped_key`) ; ils sont lus et purgés comme avant. Le format d'un fichier se lit dans **sa ligne**, jamais dans son en-tête : un fichier en clair substitué à un chiffré est de toute façon refusé par son sceau.

### 6. Rejeu et export

- **Portail** (ADR-0023, § 7) : le core lit le fichier hors du *runtime* (`spawn_blocking`) et le déchiffre **par fenêtres** depuis le disque : à l'ouverture, SHA-256 et taille du chiffré calculés sur le fichier entier, par tampon de taille fixe, et comparés au sceau ; puis clé déballée et morceaux ouverts un à un. Un morceau non authentique, une troncature d'un enregistrement scellé complet ou un sceau différent refusent la réponse (`WEB-E012`, journal `web.recording_altered`) ; une clé maîtresse inconnue (identifiant absent de `recording_key` et `recording_previous_keys`) ou une clé enveloppée qui ne s'ouvre pas rendent l'enregistrement illisible (`web.recording_unreadable`). Un enregistrement incomplet (scellé après un arrêt du core) est servi jusqu'à son dernier morceau authentique. `recording.viewed` reste accordant : écrit une fois le sceau vérifié, avant le premier octet servi.
- **Fenêtres** (jalon M3, PR 14b) : aucune réponse ne tient plus d'une fenêtre en mémoire ; sans `from`, seul un fichier d'une fenêtre au plus est servi (taille scellée, donc chiffrée), et les lectures simultanées sont bornées (ADR-0023, § 7) : `ostena_crypto::recording::read_window` ouvre des morceaux entiers depuis une position donnée par la fenêtre précédente (déplacement dans le fichier et numéro du morceau), jusqu'à 4 Mio de clair ; un morceau à une autre position ou d'un autre numéro ne s'authentifie pas. Le sceau est vérifié sur le fichier entier à l'ouverture de la lecture.
- **Export déchiffré** pour un auditeur hors ligne : la route de rejeu du portail elle-même, ouverte au rôle `audit` (ADR-0023, § 7), rend le clair d'origine (asciicast, Matroska), lisible par les lecteurs courants, et la consultation est tracée (`recording.viewed`, `role = audit`). Pas de commande en ligne de commande : la clé maîtresse n'est déchiffrée que dans l'unité systemd du core (credential), où une commande lancée par un administrateur n'a pas accès. Le fichier emporté redevient une donnée à protéger par celui qui l'emporte.

### 7. Mesures (PR R5a, conteneur de développement, Xeon 2,3 GHz, 4 cœurs partagés)

`cargo bench -p ostena-crypto --bench recording` et `cargo test -p ostena-crypto --test recording_memory` :

| Mesure | Valeur |
|---|---|
| SHA-256 seul (le sceau d'aujourd'hui) | 1 763 Mio/s |
| Chiffrement et SHA-256 du chiffré, écritures de 64 Kio | 1 405 Mio/s, 44 µs par morceau plein |
| Ligne interactive de 40 octets puis vidage (un morceau) | p50 231 ns, p99 288 ns |
| Déchiffrement et SHA-256 (rejeu) | 1 154 Mio/s |
| Tas d'un écrivain (enregistrement en cours) | 65 556 octets, une allocation, aucune par écriture |
| Tas d'un lecteur (rejeu) | 163 860 octets |

Le chiffrement est fait par l'écrivain dédié du core (`spawn_blocking`, ADR-0016), hors du chemin de la session : il n'ajoute rien à la latence d'une frappe. Un flux graphique de 10 Mbit/s coûte environ 1 ms de calcul par seconde. L'écrivain chiffrant remplace le tampon de 64 Kio du fichier : la mémoire par enregistrement en cours est inchangée.

## Conséquences

- Un fichier d'enregistrement copié hors du core, sauvegardé ou récupéré sur un disque ne se lit plus sans la ligne de la base **et** la clé maîtresse ; la purge le rend illisible partout au moment où elle scelle.
- La vérification hors ligne n'a besoin d'aucune clé ; la lecture du contenu en a besoin : un auditeur passe par le portail, tracé.
- **Perdre la clé maîtresse, c'est perdre tous les enregistrements** qu'elle enveloppe. Un credential lié au TPM disparaît avec la carte mère : la documentation d'exploitation impose une copie de séquestre de la clé, hors du bastion, sous scellé, comme les parts de la racine. Sans elle, une panne matérielle vaut effacement.
- Le compte du service et l'administrateur du système du core, qui détiennent la clé maîtresse sur la machine en marche, peuvent toujours lire les enregistrements : le chiffrement par enregistrement protège les copies et sert l'effacement, pas contre le core lui-même. La consultation reste tracée dans le portail (`recording.viewed`).
- Les fichiers ne sont plus lisibles directement par `asciinema` ou `ffmpeg` dans le répertoire : il faut passer par le portail.
- Une session interactive grossit de 20 octets par vidage du core ; les enregistrements graphiques, de 0,03 %.
- La sauvegarde de la base devient aussi précieuse que celle des fichiers : sans la ligne `session_transcript`, un enregistrement ne se lit plus (voir § 4 pour l'effet inverse sur l'effacement).
- Nouveau code : `CFG-P035` ; migration 23 (`wrapped_key`, `key_kid`, `key_destroyed_at`) ; nouveaux champs : `encrypted`, `recording_kid` (`transcript.sealed`), `crypto_erased` (`recording.purged`) ; aucun nouvel événement.

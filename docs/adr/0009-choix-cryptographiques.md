# ADR-0009 : Choix cryptographiques et conformité aux guides ANSSI

- **Statut** : Accepté
- **Date** : 2026-11-11
- **Révision** : 2026-11-11, algorithmes du coffre-fort décidés (P-256 + ML-KEM-768, ECDSA P-256 + ML-DSA-65)
- **Révision** : 2026-11-13, écart SSH : cryptographie de russh dans `ostena-ssh`
- **Révision** : 2026-11-25, engagements de la PR 6 : chargement différé d'`oleaut32`, contrôles des imports et des modules chargés, remesure de l'empreinte ; écart d'empreinte accepté par le responsable du projet
- **Révision** : 2026-11-25, profil de release compilé en taille, chemin chaud gardé à `opt-level = 3` (PR 6bis)
- **Révision** : 2026-11-25, identités locales : mots de passe, TOTP et écart HMAC-SHA-1 (amendement accepté, décision du responsable du projet, 2026-11-25)
- **Révision** : 2026-11-25, HMAC-SHA-256 pour les empreintes à clé de l'audit (ADR-0016)
- **Révision** : 2026-11-26, écart RDP : cryptographie d'IronRDP et de `sspi` dans `ostena-rdp`, profil TLS 1.2 des cibles Windows, règle NTLM (amendement accepté, décision du responsable du projet, 2026-11-26)
- **Révision** : 2026-11-26, portail web (ADR-0020) : groupes TLS de l'écouteur `core.web` et écart `X25519MLKEM768`, SHA-1 confiné à `Sec-WebSocket-Accept`, licence OFL-1.1 des polices embarquées (amendement accepté, décision du responsable du projet, 2026-11-26)
- **Révision** : 2026-11-26, écart des annuaires LDAPS : profil TLS 1.3 à échange classique et certificats RSA, TLS 1.2 en option par source (amendement accepté, décision du responsable du projet, 2026-11-26, ADR-0021)
- **Révision** : 2026-11-26, PR 8b : module `ostena-crypto::websocket` livré, seul usage de SHA-1 dans `ostena-crypto` hors TOTP
- **Révision** : 2026-11-27, audit scellé (ADR-0012, PR 11) : jetons d'horodatage RFC 3161 en ECDSA P-256 / SHA-256, profil du tunnel sans écart vers les collecteurs syslog
- **Révision** : 2026-11-30, second facteur RADIUS (ADR-0021, PR 15b) : RADIUS/1.1 sur `RadSec`, profil TLS figé du tunnel, sans MD5 ni écart ; RADIUS classique décrit, non implémenté
- **Révision** : 2026-11-30, Kerberos du portail (ADR-0021, PR 15b) : `aes256-cts-hmac-sha384-192` (RFC 8009) dans `ostena-crypto::kerberos`, sans écart ; les types SHA-1 d'Active Directory restent hors du core (option décrite, non implémentée)
- **Révision** : 2026-11-30, Kerberos du portail : types `aes256-cts-hmac-sha1-96` et `aes128-cts-hmac-sha1-96` (RFC 3962) d'Active Directory admis, RC4 et DES toujours refusés, `require_sha2` par royaume, `CFG-P027` (amendement accepté, décision du responsable du projet, 2026-11-30)
- **Révision** : 2026-11-30, assertions des fournisseurs d'identité et des authentificateurs (ADR-0021, PR 15) : vérification RSA (RS256, PS256) admise fournisseur par fournisseur, ES256 par défaut ; EdDSA non retenu (amendement accepté, décision du responsable du projet, 2026-11-30)
- **Révision** : 2026-11-30, WebAuthn second facteur (ADR-0021, PR 15, partie 4) : assertions ES256, et RS256 sous `core.web.webauthn_rs256` (`CFG-P025`) ; décodeur CBOR strict dans `ostena-authn`, signatures vérifiées par `ostena-crypto::assertion`, sans nouvel algorithme
- **Révision** : 2026-12-02, repli tuiles du portail (ADR-0019 section 5) : `ironrdp-graphics` admis dans le module WebAssembly du portail (`ostena-web-client`), à condition qu'aucun code cryptographique d'`ironrdp-pdu` n'atteigne le module, vérifié à chaque construction (amendement accepté, décision du responsable du projet, 2026-12-02)
- **Révision** : 2026-12-07, RDP natif (ADR-0028, PR 8) : NTLM côté client pour la porte directe `compte#cible`, profil TLS des écouteurs natifs de l'agent Windows (groupes classiques en repli, TLS 1.2 en option), signature RSA des fichiers `.rdp` en repli (amendement accepté, décision du mainteneur du projet, 2026-12-07)
- **Révision** : 2026-12-07, accès VNC (ADR-0029) : authentification VNC (DES) et Apple Remote Desktop (Diffie-Hellman, MD5, AES-128-ECB) vers les cibles, déclarées cible par cible, confinées à `ostena_crypto::legacy_vnc` ; VeNCrypt en TLS 1.3 au profil des cibles (accepté le 2026-12-07)
- **Révision** : 2026-12-07, enregistrements chiffrés au repos (ADR-0035, PR R5a) : AES-256-GCM par morceaux à nonce dérivé du numéro de morceau, clé par enregistrement enveloppée en AES-256-GCM sous une clé dérivée (HKDF-SHA-256) d'une clé maîtresse du core, dans `ostena-crypto::recording`, sans écart
- **Révision** : 2026-12-23, coffre-fort (plan M4, PR 2) : ML-DSA est stable dans `aws-lc-rs` depuis la 1.18, le bloquant est levé ; construction de l'enveloppe et de la signature hybrides fixée dans `ostena-crypto::hybrid` ; les certificats hybrides restent indisponibles
- **Révision** : 2026-12-24, affichage d'un mot de passe du coffre dans le portail (ADR-0038, section 13) : enveloppe ECDH P-256 seule vers la page, faute de ML-KEM dans WebCrypto (écart accepté, décision du responsable du projet), désactivée par défaut
- **Révision** : 2026-12-25, Windows LAPS (ADR-0049) : l'agent lit l'annuaire avec le profil TLS des annuaires, sans nouvel écart ; le déchiffrement DPAPI-NG est fait par Windows
- **Révision** : 2026-12-25, RD Gateway du client (ADR-0049, section 2) : l'agent la joint avec le profil TLS des annuaires (TLS 1.2 en option, `CFG-P021`) et Kerberos seul (types de chiffrement du driver RDP) ; la liaison au canal `tls-server-end-point` prend SHA-256, SHA-384 ou SHA-512 selon la signature du certificat, jamais SHA-1
- **Révision** : 2026-12-25, postes joints à Entra ID (ADR-0049, section 3) et Ostena fournisseur d'identité (ADR-0047) : signatures RSA et écouteur TLS à échange classique en repli (amendements acceptés, décisions du responsable du projet, 2026-12-25)

## Contexte

CLAUDE.md impose des algorithmes figés selon les guides ANSSI, non négociables. Ce choix doit être vérifié dans les versions en vigueur des guides, et l'arbitrage consigné, pour un futur dossier CSPN. Il couvre :
- les grants de session (ADR-0004) ;
- le tunnel mTLS entre l'agent et le core (ADR-0008, à venir) ;
- la transition post-quantique.

Références consultées le 2026-11-11 :

- **[PG-083]** ANSSI-PG-083 v3.00 du 2026-03-20, « Règles et recommandations concernant le choix et le dimensionnement des mécanismes cryptographiques ». Elle remplace la v2.04 de 2020 et prend en compte la menace quantique. Il n'existe pas d'annexe post-quantique séparée : les règles post-quantiques (`RègPQ…`, `RecoPQ…`) sont dans le corps du guide.
- **[PA-079]** ANSSI-PA-079 v1.0 (2021), « Guide de sélection d'algorithmes cryptographiques ». La page de l'ANSSI le présente toujours comme en vigueur, à côté de la v3.00 du PG-083.

## Décision

### Position des guides par mécanisme

| Mécanisme | [PG-083] v3.00 | [PA-079] | Verdict |
|---|---|---|---|
| **ECDSA P-256** | conforme : P-256 est dans les « mécanismes conformes » du § 2.2.1.2 (`RègleCourbeElliptiqueGFp`), et ECDSA FIPS 186-5 sur P-256 dans ceux du § 2.2.3 (`RecoSignature`) | recommandé : R18 (§ 5.3, NIST P-256) et R21 (§ 6.2, EC-DSA) | ✅ retenu (certificats du tunnel, grants) |
| **ML-KEM-768** | conforme **s'il est hybridé** avec un mécanisme classique (§ 2.2.2, `RecoConfidentialitéAsym`) ; « il est toutefois préférable » d'utiliser ML-KEM-768 plutôt que ML-KEM-512 ; seul, il n'est pas conforme (`RègleSécuAsym`). Le paramétrage répond à `RèglePQRéseauEuclidien` (§ 2.2.1.3) | R19 (§ 5.4) : ne pas employer seul un schéma post-quantique, le combiner avec une primitive éprouvée | ✅ retenu en hybride |
| **Hybridation d'un KEM** | « méthode la plus souhaitable » : un KEM classique et un KEM post-quantique, combinés par une fonction de dérivation de clés (§ 2.2, « Modes d'hybridation conformes » ; `RègleSécuAsym` et `RèglePQSécuAsym`) | R19 | ✅ c'est la construction de `SecP256r1MLKEM768` dans TLS 1.3 |
| **X25519 (Curve25519)** | absente des « mécanismes conformes » du § 2.2.1.2, qui ne citent que FRP256v1, P-256/384/521 et brainpool ; elle respecte cependant `RègleCourbeElliptiqueGFp` (sous-groupe premier de 253 bits) | recommandée : R18 (§ 5.3, note 5.3.b) | ⚠️ défendable, mais plus citée par la v3.00 : **écartée** |
| **Ed25519 (EdDSA)** | absent : seuls RSA-SSA-PSS, ECDSA, ECKCDSA, SLH-DSA, et ML-DSA en hybride sont cités (§ 2.2.3) | absent de la table de R21 (§ 6.2), qui cite EC-DSA, EC-KCDSA, EC-GDSA, EC-SDSA et EC-FDSA | ❌ **écarté** |
| **AES-256-GCM** | AES-GCM conforme (§ 2.1.2.1) ; si une sécurité post-quantique est visée, clés d'au moins 192 bits recommandées (§ 2.1.1, `RecoPQTailleCléSym`) | R12 (§ 4.5, GCM) | ✅ retenu ; AES-128 écarté |
| **SHA-384 et SHA-256** | si une sécurité post-quantique est visée, empreintes d'au moins 384 bits recommandées (§ 2.1.4, `RecoPQHachage`) ; 256 bits « présumé suffisant » | R3 (§ 3.3, SHA-2 d'au moins 256 bits) | ✅ SHA-384 pour TLS ; SHA-256 pour les signatures P-256 |
| **Confidentialité persistante** | `RecoConfidentialitéPersistante` et `RecoPQConfidentialitéPersistante` (§ 2.2.4) | — | ✅ échange de clés éphémère hybride, sans clé pré-partagée |
| **Calendrier** | `RecoSécuLongTerme` (§ 2) : viser une sécurité post-quantique pour tout usage au-delà du 1er janvier 2030 ou en cas de risque d'attaque rétroactive ; pour les produits à longue durée de vie, mécanismes d'authentification post-quantiques « dès à présent » (encadré « Information ») | annexe A.3 : solutions hybrides pour protéger des informations au-delà de 2030 | ⚠️ voir le risque accepté |

### Choix figés

**Grants** (ADR-0004) :
- ECDSA P-256 / SHA-256, valeur d'algorithme 2 ; toute autre valeur est refusée, dont 1 (Ed25519, premier projet) ;
- signature brute `r ‖ s` de 64 octets, forme low-S imposée, vérification stricte (`r` et `s` dans `[1, n − 1]`, `s ≤ (n − 1)/2`, clé publique sur la courbe) ;
- kid = 8 premiers octets du SHA-256 de la clé publique SEC1 non compressée.

L'encadré « Attention » du § 2.2.3 rappelle qu'ECDSA n'est pas fortement résistant à la contrefaçon (une signature est malléable). L'anti-rejeu repose sur le jti, pas sur les octets de la signature, et la forme low-S est imposée en plus.

**Tunnel mTLS** (ADR-0008) :
- TLS 1.3 seul ;
- suite `TLS_AES_256_GCM_SHA384` seule ;
- groupe d'échange de clés `SecP256r1MLKEM768` seul : une poignée de main qui ne le négocie pas échoue, avec un code `TUN` dédié ;
- certificats ECDSA P-256 / SHA-256 pour la CA du core et pour les agents. P-256 garde ouverte une clé d'agent non exportable dans un TPM 2.0 (qui ne gère pas Ed25519) et la CA dans un HSM.

**Écouteur du portail** (`core.web`, ADR-0020 ; amendement du 2026-11-26) :
- TLS 1.3 seul, suite `TLS_AES_256_GCM_SHA384` seule, certificat ECDSA P-256 / SHA-256 du core, pas de certificat client, ALPN `http/1.1`, ni ticket de session ni données précoces ;
- groupes `SecP256r1MLKEM768` puis `X25519MLKEM768`, ce dernier admis comme écart (plus bas, « Écarts ») parce qu'aucun navigateur ne propose aujourd'hui le premier ;
- l'échange classique `secp256r1` n'est accepté qu'avec `core.web.tls_classic_fallback = true` (navigateur sans hybride) : affaiblissement journalisé à chaque démarrage, **refusé en mode production** (`CFG-P019`) ;
- l'écouteur de `ostena login` et le tunnel gardent `SecP256r1MLKEM768` seul : l'écart ne vaut que pour les navigateurs.

**Collecteurs syslog de l'export d'audit** (RFC 5425, ADR-0012 ; amendement du 2026-11-27) : le profil figé du tunnel, sans écart : TLS 1.3 seul, `TLS_AES_256_GCM_SHA384` seule, `SecP256r1MLKEM768` seul, certificats et signatures ECDSA P-256 / SHA-256, ni reprise de session ni données précoces (`ostena_crypto::tls::syslog`). Le collecteur est authentifié par le seul lot d'autorités de la destination (chaîne, nom, `serverAuth`) ; le core présente son certificat si la destination en configure un. Un collecteur qui ne propose pas ce profil est refusé (`SYS-E001`) : c'est au collecteur de s'adapter, faute d'écart décidé.

**Jetons d'horodatage RFC 3161** (ADR-0012, PR 11b) : empreintes SHA-256, signature ECDSA P-256 / SHA-256, chaîne de l'autorité contrôlée par `rustls-webpki` ; une autorité RSA est refusée.

**Aléa et dérivation** :
- aléa du système d'exploitation via `aws-lc-rs` ;
- HKDF-SHA-256 (déjà dans `ostena-crypto`) ;
- HMAC-SHA-256 sous une clé de 256 bits tirée par l'outil, pour les empreintes à clé des valeurs auditées qui ne doivent pas se retrouver par dictionnaire, comme la commande d'une session (ADR-0016). HMAC avec SHA-2 est un mécanisme d'intégrité symétrique conforme du [PG-083] ; la référence exacte du paragraphe reste à relever avec la prochaine revue du guide.

**Scellement de la clé racine hors ligne** (`ostena-crypto::sealed`, cérémonie de l'ADR-0008) :
- **AES-256-GCM** (conforme, § 2.1.2.1), sous une clé dérivée par PBKDF2-HMAC-SHA256 avec 600 000 itérations et un sel aléatoire de 128 bits ;
- l'en-tête (version, itérations, sel, nonce) est authentifié comme donnée associée.

**Le secret de scellement n'est pas choisi par une personne.** Il est tiré par l'outil : 256 bits.
- Un mot de passe choisi serait un secret de faible entropie, attaquable hors ligne une fois le fichier volé, ce qu'interdit `RègleSecretFaibleEntropie` (§ 2.2.4).
- Avec 256 bits d'entropie, il respecte `RègleTailleCléSym` et `RecoPQTailleCléSym` (§ 2.1.1 : au moins 192 bits quand une sécurité post-quantique est visée, ce qui est le cas pour une racine valide 10 ans, au-delà de 2030 selon `RecoSécuLongTerme`). Il s'aligne sur la clé AES-256. La dérivation n'ajoute qu'une marge.

**Ce secret n'est jamais affiché tel quel.** Il est partagé en trois parts selon le schéma de Shamir sur GF(256), deux quelconques le reconstituant (`vsss-rs`, ADR-0008).
- Une seule part ne donne **aucune information** sur le secret : c'est la sécurité inconditionnelle du schéma de seuil, qui ne repose sur aucun problème calculatoire et n'est donc pas affaiblie par un calcul quantique.
- Chaque part porte une CRC-16, qui ne sert qu'à détecter les fautes de recopie. Une part forgée produit seulement un secret qui n'ouvre pas le scellé (AES-GCM authentifié).

### Risque accepté : authentification classique

Les têtes de la chaîne d'audit du core sont en double signature depuis le jalon M5 ([ADR-0044](0044-signatures-durables-hybrides.md)), si leur clé est hybride. Les grants le sont aussi, avec `core.grant_hybrid_key`, sauf ceux qui passent par le champ mot de passe d'un client natif ([ADR-0004](0004-format-des-grants.md), format v3). Les certificats du tunnel et ces grants-là restent signés en ECDSA P-256, sans composante post-quantique. C'est un écart à la recommandation `RecoSécuLongTerme` et à l'encadré du § 2.2 sur l'authentification post-quantique des produits à longue durée de vie. **Ce n'est pas un écart à une règle.**

- **Portée limitée** : une authentification ne s'attaque pas rétroactivement (« store now, decrypt later »), contrairement à la confidentialité. Celle du tunnel est déjà protégée par l'échange de clés hybride ML-KEM-768. Un grant vit 60 s.
- **Piste de migration** : hybridation par concaténation, explicitement conforme au § 2.2.3 : signer avec ML-DSA (FIPS 204), puis avec ECDSA le couple (message, signature ML-DSA). La signature hybride n'est valide que si les deux le sont.
- **Bloquants actuels** :
  - ~~`aws-lc-rs` n'expose ML-DSA que derrière une fonctionnalité instable~~ : levé le 2026-12-23, ML-DSA est stable depuis la 1.18 (le dépôt utilise la 1.19.0) ;
  - rustls ne gère pas de certificats hybrides ;
  - les guides ne citent pas encore de profil de certificat hybride.
- **À réexaminer** à chaque version de `aws-lc-rs` et de rustls, et au plus tard avant toute exploitation au-delà de 2030.

### Question de conception ouverte : grants post-quantiques et RDP natif

> **2026-12-24** : tranché pour toutes les portes sauf celle-ci. Le grant v2 reste celui des clients natifs RDP et VNC ; le core, qui le compare à son registre, et le coffre, qui n'admet que la v3, bornent ce qu'un grant forgé peut obtenir (ADR-0004).

Un grant hybride ECDSA + ML-DSA-65 porterait une signature d'environ 3,3 Kio. Le champ mot de passe de `TS_INFO_PACKET` ([MS-RDPBCGR] 2.2.1.11.1.1), qui transporte aujourd'hui le grant pour l'accès RDP natif, est limité à **512 octets** terminateur compris : le grant y occupe déjà 450 octets.

La migration post-quantique des grants demandera donc **un autre canal pour l'accès RDP natif**. Quelques pistes, à étudier :
- un grant court servant de référence (jti) à un grant complet retiré par la passerelle auprès du core ;
- l'authentification par la RD Gateway (MS-TSGU) ;
- une pré-authentification hors bande.

Le choix devra préserver l'usage unique et l'absence de secret dans le jeton.

### Coffre-fort (décidé le 2026-11-11)

CLAUDE.md prévoyait pour le coffre-fort « X25519 + ML-KEM-768, Ed25519 + ML-DSA-65 ». X25519 et Ed25519 posant la même question que pour le tunnel et les grants, le coffre-fort s'aligne sur les listes explicites de [PG-083] :

- **Échange de clés et enveloppe des secrets** : P-256 + ML-KEM-768, combinés par une fonction de dérivation de clés (§ 2.2, « Modes d'hybridation conformes » ; § 2.2.2).
- **Signatures** (têtes de chaîne d'audit, mises à jour, futurs grants hybrides) : ECDSA P-256 + ML-DSA-65, hybridées par concaténation : ML-DSA signe le message, puis ECDSA signe le couple (message, signature ML-DSA). La signature n'est valide que si les deux le sont (§ 2.2.3).

Le bloquant d'outillage noté pour l'authentification hybride (ML-DSA derrière une fonctionnalité instable d'`aws-lc-rs`) est levé : `aws_lc_rs::signature` expose ML-DSA-65 sans la fonctionnalité `unstable`, qui reste désactivée. Les **certificats** hybrides restent hors de portée (rustls ne les gère pas, aucun profil n'est cité par les guides) : le TLS du coffre garde des certificats ECDSA P-256, et la signature hybride ne vaut que pour les objets signés par `ostena-crypto`.

#### Construction (2026-12-23, `ostena-crypto::hybrid`)

**Enveloppe** (suite `0x0001`). Le KEM suit le cadre UG du brouillon IRTF CFRG `draft-irtf-cfrg-hybrid-kems-12` (§ 5.3, combineur universel du § 5.1.3) : KEM post-quantique et groupe classique, avec tous les éléments publics dans la dérivation.

```text
ss_PQ, ct_PQ = ML-KEM-768.Encaps(ek_PQ)
ss_T         = abscisse de ECDH P-256(clé éphémère, ek_T) ; ct_T = point éphémère
clé ‖ nonce  = HKDF-SHA-256(sel vide,
                 ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ étiquette,
                 info constante, 32 + 12 octets)
chiffré      = AES-256-GCM(clé, nonce, donnée associée de l'appelant, secret)
```

- L'étiquette contient le domaine `ostena/hybrid-envelope/v1`, la version et l'identifiant de suite. Tous les champs ont une longueur fixe : la concaténation est sans ambiguïté.
- La clé et le nonce ne servent qu'une fois : ils dérivent d'une clé éphémère et d'une encapsulation neuves.
- Le secret est limité à 64 Kio. Sa longueur n'est pas masquée. L'enveloppe **n'authentifie pas l'expéditeur** : qui connaît la clé publique peut en fabriquer une ; l'origine se prouve par une signature ou par le canal.
- Les clés à longue durée du destinataire ne donnent pas de confidentialité persistante : qui vole la clé privée ouvre les enveloppes passées qu'il a gardées.

**Signature** (suite `0x0101`), par concaténation comme décidé ci-dessus :

```text
M'     = "ostena/hybrid-signature/v1" ‖ en-tête ‖ SHA-256(clé publique hybride)
         ‖ longueur du contexte ‖ contexte ‖ message
sig_PQ = ML-DSA-65(M')
sig_T  = ECDSA P-256 / SHA-256(M' ‖ sig_PQ), forme low-S
```

- Les deux moitiés sont toujours vérifiées, et l'erreur ne dit pas laquelle a échoué.
- Le contexte (255 octets au plus) sépare les usages. L'empreinte de la clé hybride empêche de recomposer une clé à partir des moitiés de deux autres. Une moitié seule ne passe pas pour une signature de son algorithme sur le message nu.
- `aws-lc-rs` n'expose pas la chaîne de contexte de FIPS 204 : la séparation de domaine est dans le message signé.

**Encodages.** Chaque clé, enveloppe et signature commence par `OSTH`, une version, un type et l'identifiant de suite (16 bits), suivis de champs de longueur fixe. Une version, un type, une suite ou une longueur inconnus sont refusés, comme une clé ML-KEM non réduite modulo q ou un point hors de la courbe. Rien n'est négocié. Une clé privée de signature garde la graine ML-DSA (32 octets) ; une clé privée d'enveloppe garde la forme développée d'ML-KEM (2400 octets), car `aws-lc-rs` n'en expose pas la graine.

| Objet | Octets |
|---|---|
| Clé publique, clé privée d'enveloppe | 1257, 2440 |
| Enveloppe | 1177 + le secret |
| Clé publique, clé privée de signature | 2025, 72 |
| Signature | 3381 |

**Vérifications.** Des vecteurs figés sont relus à chaque test, dont une enveloppe et une signature produites par une implémentation indépendante (bibliothèque standard de Go 1.27), qui a aussi vérifié une signature d'`ostena-crypto`.

**Limites, à reprendre à l'audit externe avant la v1.0 :**
- le cadre suivi est un **brouillon**, pas une RFC ; la version finale peut changer ;
- le brouillon demande une fonction de dérivation indifférentiable d'un oracle aléatoire et laisse son choix à l'instanciation. HKDF-SHA-256 est celle de cet ADR ; l'argument repris (domaines disjoints, entrées de longueur fixe) n'a pas été prouvé pour cette instanciation ;
- l'étiquette est propre au projet, hors du registre du brouillon : la suite n'est pas interopérable ;
- l'empreinte SHA-256 et HKDF-SHA-256 restent sous les 384 bits de `RecoPQHachage` (256 bits « présumé suffisant »).

### Identités locales : mots de passe et TOTP (amendement du 2026-11-25)

- **Statut** : Accepté (décision du responsable du projet, 2026-11-25).
- **Portée** : `ostena login` (ADR-0010, étape 1), jalon M1, PR 7. FIDO2/WebAuthn viendra après M1 ; il ne remplace pas cet amendement, il s'y ajoute.

**Mots de passe** (`ostena-crypto::password`) :
- PBKDF2-HMAC-SHA256, **600 000 itérations**, sel aléatoire de 16 octets, condensat de 32 octets, par aws-lc-rs ;
- format versionné et canonique, qui porte ses paramètres : `$ostena-pbkdf2-sha256$v=1$i=600000$<sel>$<condensat>` (base64 sans bourrage). Un condensat plus ancien se vérifie encore, et il est recalculé à la connexion réussie suivante ;
- itérations acceptées de 600 000 à 10 000 000 : la borne haute empêche une valeur forcée en base de bloquer le core ;
- vérification en temps constant ; un utilisateur inconnu coûte une dérivation complète, pour ne pas révéler les comptes existants ;
- mot de passe de 1 à 1024 octets, pris tel que saisi, sans normalisation Unicode (elle demanderait des tables Unicode, refusées par `deny.toml`).

Un mot de passe est un secret de faible entropie, attaquable hors ligne si le condensat fuit : c'est le cas que vise `RègleSecretFaibleEntropie` (§ 2.2.4). Il n'est donc **jamais le seul facteur** : la connexion exige aussi le TOTP, les échecs verrouillent le compte, les tentatives sont limitées par adresse source, et la dérivation lente rend chaque essai coûteux. Les condensats restent dans la base du core, joignable seulement par le socket local (ADR-0011).

**TOTP** (`ostena-crypto::totp`, RFC 6238) :
- 6 chiffres, pas de 30 s, tolérance d'un pas de chaque côté ;
- **HMAC-SHA-1 par défaut**, HMAC-SHA-256 en option (`core.login.totp_algorithm`) ; écart consigné plus bas (« Écarts ») ;
- secret de 160 bits en SHA-1 (RFC 4226 § 4), de 256 bits en SHA-256, tiré par l'aléa du système ;
- **anti-rejeu** : un pas inférieur ou égal au dernier pas accepté pour ce secret est refusé, et le dernier pas est enregistré dans la même transaction que la connexion ;
- **secret chiffré au repos** en AES-256-GCM (`ostena-crypto::aead`), la donnée associée liant le chiffré à son utilisateur. La clé est propre à cet usage, distincte des autres clés du core, ce que le core vérifie au démarrage ;
- pas de codes de secours au jalon M1 : un administrateur réinitialise le TOTP.

**Limite connue : pas de rotation de `totp_key`.** La clé qui chiffre les secrets TOTP ne se remplace pas au jalon M1 : une autre clé rend tous les secrets illisibles (chaque connexion est alors refusée, `login.credential_invalid`), et il faut enrôler de nouveau tous les utilisateurs. Le format chiffré commence par un octet de version (`ostena-crypto::aead`, valeur 1) : il est prévu pour porter la génération de la clé, de sorte que le core puisse ouvrir avec l'ancienne clé, sceller avec la nouvelle et rechiffrer chaque secret à la connexion réussie suivante. Cette rotation viendra après M1.

**Limite connue du jalon M1 : l'administrateur connaît les deux facteurs.** Il fixe le mot de passe initial (`ostena core user set-password`) et voit le secret TOTP à l'enrôlement (`totp-enroll`, URI et clé affichées une fois). L'utilisateur ne peut changer ni l'un ni l'autre au jalon M1 : l'administrateur peut donc se connecter à sa place ; la chaîne d'audit écrit alors `login.succeeded` au nom de l'utilisateur, et cette **usurpation n'est pas traçable** comme telle. Ce que M1 garantit : `set-password` et `totp-enroll` sont audités avec l'administrateur pour acteur (`user.password_set`, `user.totp_reset`, `user.totp_enrolled`, type d'acteur `admin`, compte PostgreSQL de la commande : `peer:<compte>`). Le moment où l'administrateur a connu les facteurs est donc daté et attribué. Avec `sudo -u ostena`, ce compte est celui du service : la personne derrière la commande est celle que nomme le journal de `sudo` sur l'hôte. L'enrôlement se fait de préférence en présence de l'utilisateur. Après M1 : **mot de passe provisoire**, à changer à la première connexion, et **enrôlement du TOTP par l'utilisateur lui-même**, pour que l'administrateur ne connaisse plus aucun facteur valide.

### Écarts

#### TOTP : HMAC-SHA-1 par défaut (décidé le 2026-11-25)

**L'écart.** SHA-1 ne figure pas parmi les fonctions de hachage conformes : [PG-083] demande au moins 256 bits (§ 2.1.4) et [PA-079] des SHA-2 d'au moins 256 bits (R3). Le TOTP utilise par défaut HMAC-SHA-1.

**Pourquoi.** Les applications d'authentification répandues ne lisent fiablement que SHA-1, 6 chiffres et 30 s. Beaucoup ignorent le paramètre `algorithm` de l'URI `otpauth://` et calculent alors en SHA-1 des codes faux, sans le signaler. Imposer SHA-256 rendrait le second facteur inutilisable pour une partie des administrateurs.

**Pourquoi le risque est faible.**
- Les attaques connues contre SHA-1 sont des **collisions**. La sécurité de HMAC repose sur la fonction de compression comme fonction pseudo-aléatoire, pas sur la résistance aux collisions ; aucune attaque pratique contre HMAC-SHA-1 n'est connue.
- Le code n'est pas une signature : il vaut 30 s, n'est utilisable qu'une fois (anti-rejeu), avec le mot de passe, et sous la limitation des tentatives et le verrouillage. Deviner un code de 6 chiffres reste la meilleure attaque, quelle que soit la fonction.
- Le secret est tiré au hasard (160 bits), jamais dérivé d'un mot de passe.

**Confinement.** HMAC-SHA-1 n'est exposé par `ostena-crypto` que dans le module `totp`, par la constante `HMAC_SHA1_FOR_LEGACY_USE_ONLY` d'aws-lc-rs. Aucun autre usage de SHA-1 n'est permis, hormis la valeur `Sec-WebSocket-Accept` (amendement du 2026-11-26, plus bas). Le choix de SHA-256 vaut pour les nouveaux enrôlements ; un administrateur peut l'imposer (`totp_algorithm = "sha256"`). Tant que SHA-1 reste la valeur, chaque démarrage du core le signale comme affaiblissement accepté (`CFG-P015`, avertissement `config.waiver` et enregistrement d'audit), sans le refuser en production.

**Conditions de sortie.** Passage à SHA-256 par défaut quand les applications d'authentification utilisées par les clients le prennent en charge, ou remplacement du TOTP par FIDO2/WebAuthn (après M1).

#### Portail : `X25519MLKEM768` pour les navigateurs (décidé le 2026-11-26)

**L'écart.** Le seul groupe de ce document est `SecP256r1MLKEM768`. Les navigateurs répandus ne proposent que `X25519MLKEM768` comme hybride post-quantique, et X25519 n'est plus cité parmi les mécanismes conformes de [PG-083] v3.00 (tableau plus haut). Sur l'écouteur `core.web` seulement, `X25519MLKEM768` est admis après `SecP256r1MLKEM768`.

**Pourquoi le risque est faible.**
- L'échange reste hybride : la clé de session dérive des deux secrets, et elle reste au moins aussi forte que ML-KEM-768 seul, que [PG-083] juge conforme en hybride (§ 2.2.2).
- X25519 respecte `RègleCourbeElliptiqueGFp` (sous-groupe premier de 253 bits) et reste recommandé par [PA-079] (R18).
- L'alternative réaliste n'est pas `SecP256r1MLKEM768`, mais un échange classique sans protection contre l'attaque rétroactive, que `RecoSécuLongTerme` demande d'éviter.

**Ordre des groupes.** rustls retient le premier groupe de la liste du client que le serveur accepte : le serveur ne peut pas imposer sa préférence. L'ordre `SecP256r1MLKEM768` puis `X25519MLKEM768` ne sert donc que d'intention ; la garantie est que, sans l'option de repli, **tout échange accepté est hybride**. Le core journalise les groupes actifs au démarrage (`web.tls_groups`).

**Repli classique.** `secp256r1` seul n'est accepté qu'avec `core.web.tls_classic_fallback = true`, journalisé, refusé en production (`CFG-P019`).

**Conditions de sortie.** Retrait de `X25519MLKEM768` quand les navigateurs utilisés par les clients proposent `SecP256r1MLKEM768`.

#### WebSocket : SHA-1 de `Sec-WebSocket-Accept` (décidé le 2026-11-26)

**L'écart.** RFC 6455 (§ 4.2.2) impose `Sec-WebSocket-Accept = base64(SHA-1(clé ‖ GUID))` dans la réponse à la poignée de main. SHA-1 n'est pas une fonction de hachage conforme ([PG-083] § 2.1.4, [PA-079] R3).

**Pourquoi ce n'est pas un usage de sécurité.** La clé du client et le GUID sont publics, et la valeur aussi : elle prouve seulement que le serveur a compris une demande WebSocket, contre les caches et les intermédiaires mal configurés. Ni l'authentification (cookie, grant) ni l'intégrité (TLS) n'en dépendent.

**Confinement.**
- SHA-1 est exposé par `ostena-crypto` dans le seul module `websocket`, par la constante `SHA1_FOR_LEGACY_USE_ONLY` d'aws-lc-rs, sur le modèle du TOTP. Le module ne rend que la valeur de `Sec-WebSocket-Accept` ; il n'offre pas de hachage SHA-1 générique.
- Le crate `sha1` reste refusé par `deny.toml`.
- Le module est livré par la PR 8b : `ostena_crypto::websocket::accept_key` rend la valeur pour la clé reçue, et rien d'autre ; son test vérifie l'exemple de la RFC 6455 (§ 1.3). Le crate `ostena-ws` ne fait que vérifier la forme de la clé (16 octets en base64) et ne dépend de rien. Le RD Gateway (`ostena-tsgu`, transport WebSocket) réutilisera ce module.

#### SSH : la cryptographie de russh dans `ostena-ssh` (décidé le 2026-11-13)

**L'écart.** L'accès SSH natif (ADR-0010) s'appuie sur la bibliothèque russh, qui apporte sa propre cryptographie au lieu de passer par `ostena-crypto`. Pour la liste figée :

| Mécanisme | Implémentation | Conforme au choix d'`ostena-crypto` ? |
|---|---|---|
| Échange de clés ECDH P-256 | `p256` / `elliptic-curve` (RustCrypto) | non : même algorithme, autre implémentation |
| Signatures ECDSA P-256 (clés hôte et utilisateur, certificats) | `ecdsa` / `p256` (RustCrypto), via `ssh-key` | non : même algorithme, autre implémentation |
| Chiffrement AES-256-GCM | `aws-lc-rs` | oui |
| Aléa (clés éphémères, signatures) | `rand` (générateur par thread, réensemencé par le système) | non : `ostena-crypto::rand` lit directement le système |

Les algorithmes restent ceux de la liste figée ; seule l'implémentation diffère.

**Pourquoi.** Interopérer avec OpenSSH côté client et côté cible, avec une bibliothèque maintenue, dans le calendrier du jalon M1. L'alternative, une implémentation SSH propre limitée à la liste figée et entièrement sur `ostena-crypto`, est estimée à 4 à 5 semaines ; elle est notée comme chantier après M1 ([note](../notes/ssh-implementation-propre.md)).

**Confinement.**
- russh n'est dépendance que d'`ostena-ssh`. Les crates cryptographiques qu'il tire (`p256`, `p384`, `p521`, `ecdsa`, `elliptic-curve`, `ed25519-dalek`, `curve25519-dalek`, `aes`, `aes-gcm`, `sha1`, `sha2`, `sha3`, `hmac`, `ml-kem`, `pbkdf2`, `scrypt`, `argon2`, `rand`…) sont interdites partout ailleurs par `deny.toml`, qui n'admet que leurs parents directs dans la chaîne de russh. Une autre crate ne peut ni les déclarer ni les importer ; `cargo deny`, lancé par `cargo xtask ci`, le vérifie.
- **Liste figée, non négociable** : échange `ecdh-sha2-nistp256` seul, chiffrement `aes256-gcm@openssh.com` seul (donc pas de MAC séparé), clés et certificats `ecdsa-sha2-nistp256` seuls. X25519 (`curve25519-sha256`, `mlkem768x25519-sha256`) est désactivé : hors des mécanismes conformes de [PG-083].
- **Strict KEX obligatoire** (CVE-2023-48795). russh ne sait pas l'exiger : il ne l'active que si les deux côtés l'annoncent, sans exposer le résultat. Un **pré-contrôle** propre à `ostena-ssh`, sans dépendance à russh, lit en clair l'identification et le premier `KEXINIT` du pair, refuse sans marqueur strict KEX ou sans algorithme commun avec la liste figée, puis rejoue les octets à russh. La configuration de russh est figée elle aussi, en défense en profondeur.
- **Versions épinglées exactement** : `russh = "=0.65.1"` et `ssh-key = "=0.7.0-rc.11"`, une version préliminaire imposée par russh.
- **Certificats SSH hors de russh** : la signature des certificats OpenSSH par les CA du core et la seconde vérification d'un certificat d'utilisateur par l'agent (autorité, signature stricte low-S, politique) passent par `ostena-crypto` (aws-lc), dans un codec propre à `ostena-ssh` (`ostena_ssh::cert`, ADR-0010) ; russh ne fait que la première vérification, de dates et de signature.

**Impact CSPN.** L'évaluateur doit examiner deux implémentations de P-256 : aws-lc pour le tunnel et les grants, RustCrypto pour SSH. Il doit aussi examiner une dépendance en version préliminaire, et un aléa qui ne passe pas par la façade. Le périmètre de la cible de sécurité doit le dire. Le risque résiduel tient à la qualité d'implémentation de RustCrypto pour ECDH et ECDSA (temps constant, gestion des points), non à l'algorithme.

**Conditions de sortie.** Retour à la règle « toute la cryptographie passe par `ostena-crypto` » :
- par l'implémentation SSH propre (option B, après M1) ;
- ou si russh fait passer ECDH et ECDSA par `aws-lc-rs`, ce qui serait à proposer en amont.

**Construction.** russh est une fonctionnalité par défaut d'`ostena-ssh` (`russh`). Elle est coupée pour la crate de fuzz, car **russh ne compile pas avec le nightly épinglé pour le fuzz** (`nightly-2026-11-01`) :

```text
error[E0391]: cycle detected when computing when `ssh_key::public::key_data::KeyData` needs async drop
  --> ssh-key-0.7.0-rc.11/src/public/key_data.rs:20:1
```

L'erreur vient du compilateur nightly (expérimentation *async drop*), pas du code. **À retester à chaque montée du nightly** : si elle disparaît, la crate de fuzz peut reprendre la fonctionnalité. Le pré-contrôle, seul analyseur de données réseau d'`ostena-ssh` pour l'instant, ne dépend pas de russh et reste fuzzé. `cargo xtask ci` (`check-release`) échoue si le binaire de release lie `ostena-ssh` sans la fonctionnalité `russh`.

**Empreinte sous Windows (diagnostic du 2026-11-14).** Lier le serveur SSH au binaire ajoute 0,84 Mio au working set de l'agent au repos (+12 %), alors que ce code ne s'exécute pas. La répartition page par page (`QueryWorkingSet`) donne : tas privé +16 Kio, pages d'image privées +92 Kio, pages d'image partagées +752 Kio. Trois DLL nouvelles sont chargées au démarrage :

| DLL | Pages | Rôle |
|---|---|---|
| `combase.dll` | 340 Kio | runtime COM |
| `msvcp_win.dll` | 188 Kio | bibliothèque C++ système |
| `oleaut32.dll` | 132 Kio | automation OLE |

Elles viennent de l'import statique d'`oleaut32` pour deux fonctions (`SysStringLen`, `SysFreeString` : chaînes BSTR de la crate `windows-strings`, tirée par `pageant`, l'agent SSH de PuTTY que russh lie sous Windows). Ni `user32`, ni `gdi32`, ni `win32u` ne sont chargées. Le runtime COM entre toutefois dans un service à SID restreint qui n'en a pas l'usage : c'est de la surface d'attaque autant que de la mémoire.

**Décision** :
- **Chargement différé** d'`oleaut32` (`/DELAYLOAD:oleaut32.dll`, `delayimp.lib`) à la liaison du serveur SSH dans l'agent (PR 6) : ces fonctions ne servent qu'à parler à Pageant, ce que l'agent ne fait jamais. Mesuré : les trois DLL ne sont plus chargées, et l'écart tombe à +0,05 Mio (6,87 → 6,92 Mio).
- **Contrôle dans `cargo xtask ci`** à la PR 6 : aucune DLL d'interface graphique ou COM (`user32`, `gdi32`, `win32u`, `combase`, `ole32`, `oleaut32`) ni dans les imports statiques du binaire, ni dans les DLL chargées par l'agent au repos.
- **Correctif amont à proposer après M1** : rendre `pageant` optionnel dans russh ([note](../notes/russh-correctifs-amont.md)).
- **Remesure obligatoire en PR 6**, avec le serveur SSH réel dans l'agent.

**Engagements bloquants pour la PR 6** (décision du responsable du projet, 2026-11-14) :
1. `/DELAYLOAD` d'`oleaut32` en place, et remesure : **aucune DLL chargée en plus au repos** par rapport à l'agent sans SSH (ni `oleaut32`, ni `combase`, ni `msvcp_win`) ;
2. le contrôle de `cargo xtask ci` ci-dessus est actif et passe (imports statiques **et** DLL chargées au repos) ;
3. si l'un des deux échoue, **la PR 6 ne fusionne pas** sans décision explicite du responsable du projet.
- **Seuil d'empreinte double** : une régression d'empreinte n'est bloquante que si elle dépasse **+10 % et plus de 1 Mio** en valeur absolue, pour ne pas déclencher sur une base de quelques Mio (ADR-0007).

**Mise en œuvre à la PR 6 (2026-11-25)** :
- **Chargement différé** : `crates/ostena-cli/build.rs` passe `/DELAYLOAD:oleaut32.dll` et `delayimp.lib` à l'éditeur de liens pour le binaire `ostena`, sous Windows avec MSVC et seulement avec la fonctionnalité `ssh`.
- **Imports statiques** : `cargo xtask check-release` lit le répertoire d'imports et celui des imports différés du binaire PE (analyseur borné, sans dépendance, `xtask/src/pe.rs`) et échoue si l'une des six DLL interdites est importée statiquement, ou un API set qui se résout vers l'une d'elles (par préfixe : `api-ms-win-core-com-`, `api-ms-win-core-marshal-`, `api-ms-win-core-winrt-`, `ext-ms-win-com-`, `ext-ms-win-ole32-`, `ext-ms-win-ntuser-`, `ext-ms-win-rtcore-ntuser-`, `api-ms-win-rtcore-ntuser-`, `ext-ms-win-gdi-`, `ext-ms-win-rtcore-gdi-`, `api-ms-win-gdi-`). Aucun API set propre à `oleaut32` n'est identifié. Une DLL interdite en import différé est admise : elle n'est chargée qu'à l'appel. Le même contrôle refuse un binaire de release construit sans la fonctionnalité `ssh`.
- **Modules chargés au repos** : `cargo xtask footprint` relève, pour chaque état, les bibliothèques chargées par l'agent sans SSH et avec SSH (`/proc/<pid>/maps` sous Linux, modules du processus sous Windows). Il échoue si l'agent avec SSH charge un module que la référence ne charge dans aucun état, ou l'une des six DLL interdites. Une liste qui ne peut pas être celle de l'agent le fait échouer aussi : lecture impossible, sous Windows une liste sans `ntdll.dll` et `kernel32.dll`, sous Linux une table sans l'exécutable (le binaire musl statique ne charge aucune bibliothèque partagée : une liste vide y est normale). La comparaison porte sur tous les états de la référence parce que, sans lien au core, l'écoute SSH est le seul socket de l'agent : Winsock charge alors son fournisseur `mswsock.dll`, que la référence charge dès qu'elle se connecte (relevé par la CI Windows le 2026-11-25).
- **Seuil d'empreinte** : le même outil échoue si l'agent avec SSH dépasse la référence de plus que le plafond accepté (décision du 2026-11-25 ci-dessous).

**Remesure sous Linux** (conteneur de développement, mémoire résidente au repos, `cargo xtask footprint` ; la référence est l'agent construit sans la fonctionnalité `ssh`, l'autre mesure l'agent avec `[agent.ssh]` à l'écoute). Binaire statique musl, l'artefact Linux de release, que la CI mesure désormais (`--target x86_64-unknown-linux-musl`) :

| État | Sans SSH | Avec SSH | Écart | Lié seulement |
|---|---|---|---|---|
| sans liaison | 4,67 Mio | 6,58 Mio | +1,91 Mio (+40,9 %) | +0,70 Mio |
| non connecté | 7,09 Mio | 8,93 Mio | +1,83 Mio (+25,8 %) | +1,44 Mio |
| connecté | 7,80 Mio | 9,44 Mio | +1,63 Mio (+20,9 %) | +1,13 Mio |

« Lié seulement » : le binaire avec SSH, lancé sans `[agent.ssh]` (mesure de diagnostic). Deux exécutions donnent les mêmes valeurs à 0,02 Mio près. Le binaire glibc donne des écarts du même ordre (+1,58 à +1,85 Mio, sur 7,27 à 10,73 Mio), plus bruités (±0,3 Mio).

**Analyse** :
- **PSS et mémoire privée égalent la mémoire résidente** pour le binaire statique : un seul processus projette ses pages, rien n'est partagé. Changer de métrique ne change pas le verdict.
- **L'écart est fait de pages de code** : `.text` résident +1,4 Mio, `.rodata` et `.eh_frame` +0,16 à +0,29 Mio, en-têtes et `.rela.dyn` +44 Kio, segment inscriptible (relro, GOT, `.data`) +64 Kio dont +48 Kio modifiés, tas et piles +0 à +170 Kio. Le binaire passe de 9,7 à 12,2 Mo (`.text` +1,9 Mo, `.data` +194 Kio, `.data.rel.ro` +32 Kio) et de 11 911 à 13 728 relocations `R_X86_64_RELATIVE`.
- **L'essentiel tient à la liaison**, pas au serveur : sans `[agent.ssh]`, le binaire avec SSH coûte déjà +0,7 à +1,44 Mio. Le code du chemin commun est le même (les fonctionnalités unifiées n'ajoutent rien de lourd), mais avec la LTO complète et une seule unité de compilation, il s'éparpille sur davantage de pages, que le noyau projette par blocs. Le serveur en marche ajoute +0,4 à +0,5 Mio une fois les clés créées ; la mesure « sans liaison » comprend leur création au premier démarrage (+1,2 Mio).

**Pistes essayées** (sans changer le comportement) :
- **Non-PIE** (`relocation-model=static`) : refusé. Il retire l'ASLR du binaire en production, pour un gain borné au segment relogé (+48 Kio modifiés d'écart).
- **Profil de release** : déjà `lto = "fat"`, `codegen-units = 1`, `strip = true`. `panic = "abort"` réduirait `.eh_frame` et `.gcc_except_table`, mais change le comportement (une panique d'une tâche arrête l'agent) : non essayé.
- **`opt-level = "s"`** (mesure seulement) : 3,61 / 5,09 / 5,32 Mio sans SSH, 5,43 / 6,27 / 6,65 Mio avec, soit un agent avec SSH plus petit que l'agent actuel sans SSH. Mais l'écart reste au-dessus du seuil (+1,18 à +1,83 Mio, +23 à +51 %), et l'effet sur la latence n'est pas mesuré.
- **Initialisation paresseuse** : elle ne pourrait retirer que la part du serveur en marche (≤ 0,5 Mio clés créées) ; la part de la liaison seule dépasse déjà 1 Mio dans deux états.

**Mesures sous Windows** (CI GitHub, windows-2022, working set au repos) : 6,02 → 6,94 Mio sans liaison (+0,93 Mio, +15,4 %), 8,18 → 8,56 Mio non connecté (+0,38 Mio), 8,86 → 9,25 Mio connecté (+0,39 Mio). Le seuil double n'y est pas dépassé. Imports statiques : `kernel32`, `api-ms-win-core-synch-l1-2-0`, `bcryptprimitives`, `ntdll`, `advapi32`, `ws2_32`, `psapi`, `iphlpapi` ; `oleaut32.dll` en import différé seulement ; aucune DLL d'interface graphique ou COM chargée au repos. Les engagements 1 et 2 sont tenus.

**Sous Linux, le seuil double est dépassé dans les trois états** (+10 % et +1 Mio à la fois), sans réduction suffisante possible sans changer le comportement ou le profil.

**Décision du 2026-11-25 (responsable du projet)** : l'écart d'empreinte dû à la liaison du serveur SSH est **accepté**, pour les motifs suivants : il est fait de pages de code, sans bibliothèque ni DLL chargée en plus ; la mémoire anonyme ne prend que 0 à +170 Kio ; l'agent avec SSH reste à 9,44 Mio connecté sous Linux et 9,25 Mio sous Windows, loin de l'objectif indicatif de 20 Mio. L'engagement 3 est levé par cette décision explicite. En conséquence :
- `cargo xtask footprint` borne désormais le coût du serveur SSH par un **plafond daté**, au lieu du seuil double : **2,25 Mio sous Linux** (mesure maximale +1,91 Mio, plus environ 0,3 Mio de bruit) et **1,25 Mio sous Windows** (mesure maximale +0,93 Mio, plus le bruit). Au-delà, la CI échoue. Le contrôle des modules et des DLL interdites est inchangé.
- Le seuil double (+10 % et +1 Mio) reste la règle pour toute autre régression d'empreinte (CLAUDE.md, ADR-0007) ; il n'est pas automatisé par rapport à `dev`.
- Une PR séparée mesure la compilation de l'agent en taille (`opt-level = "s"`), qui ramènerait l'agent avec SSH sous l'agent actuel sans SSH ; elle n'est retenue que si le banc de latence SSH ne régresse pas de plus de 10 % au p99 et reste sous l'objectif de 3 ms.

**Révision du 2026-11-25 (responsable du projet), plafond Linux relevé à 2,75 Mio.** Avec l'autorisation SSH du core (PR 5b, ADR-0014), la CI mesure +2,31 Mio sans liaison, +2,04 Mio non connecté et +2,17 Mio connecté, contre +1,95, +1,62 et +1,49 Mio auparavant. Le code de l'agent n'a pas changé. La mémoire anonyme ne prend que +20 Kio. La hausse est faite de pages adossées au binaire : le binaire étant unique, le core y grossit (environ 4 000 lignes, dont l'autorité SSH qui appelle `ostena-ssh`), ce qui change la disposition du code et les pages lues autour de chaque défaut de page. Ces pages sont partagées et récupérables par le noyau. Le plafond devient 2,75 Mio sous Linux (mesure maximale +2,31 Mio, plus environ 0,4 Mio de bruit) ; il reste 1,25 Mio sous Windows. La PR qui mesure la compilation en taille reste ouverte pour réduire ce coût.

**Révision du 2026-12-08 (mainteneur, règle du responsable du projet du 2026-11-30), plafond Linux relevé à 3 Mio.** Avec l'export des données d'une personne (lot RGPD, R6), la CI mesure +2,84 Mio sans liaison (2 973 696 octets, au-dessus des 2,75 Mio), +2,38 Mio non connecté et +2,32 Mio connecté. L'agent n'exécute pas ce code : la mémoire anonyme reste sous +250 Kio, la hausse est faite de pages adossées au binaire unique, dont le core grossit à chaque lot (même cause que la révision du 2026-11-25). Le responsable du projet admet quelques Mio de RAM en plus quand la cause ne se corrige pas dans la PR, avec un plafond relevé au plus juste : 3 Mio (mesure maximale plus environ 0,15 Mio de bruit). La séparation du core et de l'agent en deux binaires, ou des fonctionnalités de compilation propres au core, supprimerait cette dérive ; à étudier avec les bancs de la vague 3.

**Constat du 2026-12-23, plafond Linux inchangé.** Sur `dev` (`a02ff5c`), la CI mesure +3,06 puis +3,05 Mio sans liaison, au-dessus du plafond ; sur le commit suivant (`da71901`), qui contient tout ce code et une fonction de plus, +2,43 Mio, et +2,35 Mio sur `4a942ef`. La mémoire anonyme est la même dans les quatre cas (environ +250 Kio). La mesure est stable pour un binaire donné et change de ±0,4 Mio d'un binaire à l'autre avec la disposition du code : le noyau charge aussi les pages voisines de chaque page lue, et elles comptent dans la mémoire résidente. Un dépassement de quelques dizaines de Kio, à mémoire anonyme égale, n'est donc pas une régression de l'agent. Le plafond n'est pas relevé pour autant ; mesurer à part la mémoire anonyme, ou séparer les binaires du core et de l'agent, reste à étudier.

**Révision du 2026-12-23 (mainteneur, règle du responsable du projet du 2026-11-30), mémoire anonyme bornée à part, plafond Linux total à 3,5 Mio.** Sur `dev` (`cb5ea78`), la CI mesure +3,12 Mio sans liaison, contre +2,29 Mio sur la fusion précédente. Entre les deux, seules les approbations multiples du core sont entrées, sans une ligne du code de l'agent. La part anonyme du coût est la même : +256 Kio contre +252. C'est le dernier point du constat ci-dessus, traité ici :

- la **mémoire anonyme** (tas et piles, ce que l'agent alloue lui-même) a son propre plafond, **512 Kio**. Elle ne dépend pas de la disposition du code, et une vraie régression de l'agent s'y voit : le plafond précédent, noyé dans ±0,4 Mio de bruit, l'aurait laissée passer ;
- le plafond de la mémoire **résidente** devient 3,5 Mio (mesure maximale +3,12 Mio, plus 0,4 Mio de bruit). Il ne borne plus que les pages du binaire, partagées et récupérables par le noyau.

L'agent avec SSH reste à 12,8 Mio connecté, pour un objectif indicatif de 20 Mio. Séparer les binaires du core et de l'agent reste la seule façon de supprimer cette dérive ; à étudier avec les bancs de la PR 25 du plan M4.

**Révision du 2026-12-27 (mainteneur, règle du responsable du projet du 2026-11-30), plafond Linux résident relevé à 4 Mio.** Sur `dev` (`84ace598`), la CI mesure +3,60 Mio connecté, contre +3,26 Mio sur la fusion précédente. Entre les deux, seul le core a changé (message d'erreur du proxy web). Le coût en mémoire anonyme est de 164 Kio connecté, contre 204 : le plafond de 512 Kio, qui surveille l'agent lui-même, ne change pas. Sur les vingt dernières mesures, le coût résident connecté va de +2,11 à +3,60 Mio pour un agent resté entre 15,0 et 16,3 Mio, sous l'objectif indicatif de 20 Mio. Le plafond résident devient la mesure la plus haute plus 0,4 Mio de bruit. Séparer les binaires du core et de l'agent reste à étudier.

**Révision du 2026-11-30 (responsable du projet), plafond Windows relevé à 1 509 Kio.** Avec le raccordement de RDP à l'agent Windows (PR 13c, ADR-0019 §12), la CI mesure pour l'agent SSH seul, sans lien, de +1 253 376 à +1 404 928 octets (+1,20 à +1,34 Mio) sous Windows Server 2022 et 2025, contre +0,83 à +0,96 Mio auparavant ; non connecté et connecté, le coût reste de +0,28 à +0,48 Mio. Sans lien, l'agent avec SSH charge `mswsock.dll`, que la référence ne charge pas dans cet état. Ni la compilation de `rdp-secret` et des secrets de comptes dans le seul agent avec RDP (vérifiée par une sonde de la CI), ni la première exécution d'un binaire (`apphelp.dll`, neutralisée par `xtask footprint`) n'expliquent l'écart. Le responsable du projet accepte quelques Mio de mémoire en plus si la cause n'est pas trouvée, et ne retient pas la taille du binaire comme critère. Le plafond Windows devient la mesure la plus haute plus 10 % : **1 509 Kio** (1 545 216 octets). Le plafond Linux ne change pas. **Point ouvert** : le chargement de `mswsock.dll` sans lien par l'agent avec SSH, et l'écart de mémoire qui l'accompagne.

**Profil optimisé pour la taille (mesuré le 2026-11-25, PR 6bis).** Le binaire `ostena` est unique : un `opt-level` global touche aussi le core. Trois variantes ont été comparées au profil actuel (`opt-level = 3`, LTO complète, une unité de compilation). Critères de refus fixés d'avance : p99 de latence qui régresse de plus de 10 % ou dépasse 3 ms, ou débit du relais qui régresse de plus de 10 %.

Méthode : conteneur de développement partagé (4 CPU, bruit d'autres compilations). `cargo bench -p ostena-ssh --bench relay` donne l'aller-retour de 64 octets et l'établissement de session à travers l'agent. Le débit est mesuré par une sonde locale ajoutée au même banc, non versionnée (32 Mio renvoyés par la cible en écho, 128 Kio en vol, 3 mesures par exécution). Les variantes sont exécutées en alternance, 6 fois chacune ; on donne la médiane et l'étendue. Empreinte : `cargo xtask footprint --target x86_64-unknown-linux-musl`.

| Mesure (via l'agent, `dev` 7b7d7d2) | `opt-level = 3` (actuel) | `"s"` + chemin chaud à 3 (retenu) | Écart |
|---|---|---|---|
| Aller-retour 64 octets, p50 | 70 µs [31–100] | 32 µs [27–98] | dans le bruit |
| Aller-retour 64 octets, p99 | 168 µs [125–215] | 128 µs [78–215] | −24 % (bruit) |
| Établissement de session, p50 | 3,84 ms [3,48–4,45] | 3,97 ms [3,57–4,07] | +3,6 % |
| Établissement de session, p99 | 5,19 ms [4,14–8,75] | 5,03 ms [4,16–7,11] | −3 % |
| Débit du relais (18 mesures) | 260 Mio/s [148–316] | 249 Mio/s [216–297] | −4 % |
| Latence ajoutée du tunnel, p99 (3 exécutions) | 0,12 ms [0–0,29] | 0,15 ms [0,12–0,20] | dans le bruit |
| Agent avec SSH, sans liaison | 6,78 Mio | 6,26 Mio | −0,52 Mio |
| Agent avec SSH, non connecté | 9,29 Mio | 8,55 Mio | −0,74 Mio |
| Agent avec SSH, connecté | 10,07 Mio | 8,70 à 8,76 Mio | −1,31 à −1,37 Mio |
| Coût du SSH (avec − sans) | +2,02 / +1,61 / +1,86 Mio | +1,88 / +1,68 / +1,24 à +1,30 Mio | inchangé, sous le plafond |
| Binaire musl | 13 246 608 octets | 11 223 184 octets | −15 % |

Variantes refusées :
- **`opt-level = "s"` global** (mesuré sur `dev` a1b0e62, 3 exécutions) : l'agent avec SSH tombe à 5,50 / 6,40 / 6,67 Mio et le binaire à 8,0 Mo, mais le débit du relais perd 18 % (224 contre 273 Mio/s), l'établissement de session prend +49 % au p50 (2,75 contre 1,85 ms ajoutées) et l'aller-retour p99 +28 % (204 contre 160 µs). Le chiffrement, les échanges de clés et les signatures compilés en taille coûtent trop. Refusé.
- **`"s"` + chemin chaud étendu** (22 crates de plus à 3 : `ssh-key`, `der`, `ostena-scope`, `tracing`, etc.) : l'établissement de session revient au niveau actuel, mais l'aller-retour p99 médian dépasse le critère (190 µs, +13 %) et le gain d'empreinte diminue (9,07 Mio connecté). Refusé.
- **`opt-level = "z"`** : non essayé. Le « s » global échoue déjà sur le débit ; « z » ne réduirait que le code froid, déjà en « s » dans la variante retenue.

**Décision** : le profil de release compile en taille (`opt-level = "s"`), sauf les crates du chemin de données et de l'établissement de session, gardées à `opt-level = 3` par des surcharges par paquet dans `Cargo.toml` : runtime (`tokio`, `mio`, `bytes`, `futures-util`), relais SSH (`russh`, `russh-cryptovec`, `ssh-cipher`, `ssh-encoding`, `ostena-ssh`, `ostena-tunnel`, `ostena-crypto`, et `ostena-recorder`, qui encode le transcript de chaque sortie avant son relais, ADR-0016), chiffrement symétrique, MAC et hachage, échange de clés et signatures (courbes NIST, X25519, Ed25519, ML-KEM, SHA-3), TLS et QUIC du tunnel (`aws-lc-rs`, `aws-lc-sys` dont le code C, `rustls`, `quinn*`). Le profil `bench` en hérite : les bancs mesurent le binaire livré. Aucun critère n'est franchi ; l'agent avec SSH gagne 0,5 à 1,4 Mio de mémoire résidente au repos et le binaire 2 Mo. Le coût propre du SSH (avec − sans) ne baisse pas : les deux binaires rétrécissent ensemble. Les plafonds d'`xtask` restent inchangés. Une crate ajoutée au chemin chaud (pilote RDP, nouveau chiffrement) rejoint cette liste, avec une mesure des bancs.

**Réexamen** de l'écart et des épinglages au premier des trois événements : sortie de `ssh-key` 0.7 stable, avis RustSec sur russh ou ses dépendances, **fin du jalon M1 au plus tard** (fin février 2027).

#### PostgreSQL : la cryptographie de `sqlx-postgres` dans `ostena-core` (décidé le 2026-11-14)

**Constat.** Le pilote PostgreSQL de sqlx implémente lui-même l'authentification SCRAM-SHA-256 et MD5, avec `sha2`, `hmac`, `hkdf`, `md-5` et `rand` (RustCrypto). Ces dépendances sont inconditionnelles, et aucun pilote en Rust pur n'y échappe (`tokio-postgres` fait pareil).

**Décision : exception acceptée, confinée et neutralisée.**
- **Confinement** : `deny.toml` n'admet ces crates que sous `sqlx-postgres` (et `sqlx-core` pour le `sha2` des sommes de contrôle des migrations). sqlx n'est admis que sous `ostena-core`.
- **Neutralisation** : en production, le core ne joint PostgreSQL que par le socket Unix avec l'authentification `peer`. Aucun mot de passe n'est configurable : si le serveur demande SCRAM ou MD5, la connexion échoue. Le core vérifie aussi `system_user` au démarrage et refuse toute autre méthode (`CORE-E003`, ADR-0011). Ce code n'est donc jamais exécuté en production.
- **Pas de TLS vers la base** : celle de sqlx ajoute les racines publiques à la CA configurée (ADR-0011).

**Réexamen** : avec la base distante en TLS épinglée (après M1), qui ramènera SCRAM en production.

#### RDP : la cryptographie d'IronRDP et de `sspi` dans `ostena-rdp`, et le profil TLS des cibles (décidé le 2026-11-26)

- **Statut** : Accepté (décision du responsable du projet, 2026-11-26), sur la proposition de l'ADR-0019.
- **Portée** : le driver RDP de l'agent (`ostena-rdp`, jalon M2, PR 7 et suivantes), et seulement lui.

**L'écart.** Comme russh pour SSH, IronRDP et `sspi` apportent leur propre cryptographie, et Windows en impose une partie hors de la liste figée :

| Usage | Mécanismes | Implémentation |
|---|---|---|
| Kerberos | AES256-CTS-HMAC-SHA1-96 puis AES128, PBKDF2-HMAC-SHA1 | `picky-krb` (RustCrypto) |
| NTLM, seulement quand il est admis (ci-dessous) | MD4, MD5, HMAC-MD5, RC4 | `sspi` (RustCrypto, RC4 propre) |
| CredSSP version 6 | SHA-256 (hachage du nonce), chiffrement GSS de Kerberos ou NTLM | `sspi` |
| Licences RDS ([MS-RDPELE]) | RSA brut (sans bourrage, pas en temps constant), RC4, MD5, SHA-1 | `ironrdp-pdu` |
| Présents mais jamais appelés par Ostena | DES et 3DES (Kerberos), RC2, AES-KW, Ed25519, X25519, P-384, P-521, RSA de `picky` | `picky`, `picky-krb` |
| TLS vers la cible | profil ci-dessous | `ostena-crypto` (aws-lc-rs) |

**Profil TLS vers les cibles Windows** (`ostena_crypto::tls::target`). Le profil du tunnel (TLS 1.3, `SecP256r1MLKEM768` seul) est inapplicable : Windows ne propose pas ML-KEM et, pour Windows Server 2016 et 2019, pas TLS 1.3 pour RDP. Profil figé, non négociable par une cible ni par un grant :

- TLS 1.3 quand la cible le propose, sinon **TLS 1.2 avec *extended master secret* exigé** ; ni reprise de session, ni 0-RTT ;
- suites : `TLS13_AES_256_GCM_SHA384`, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` ;
- groupes : P-256 et P-384 (échange classique, sans ML-KEM : la cible ne sait pas mieux) ;
- clés de certificat et signatures de la poignée de main : **RSA de 2 048 à 8 192 bits** (PKCS#1 v1.5 avec SHA-256, 384 ou 512 en TLS 1.2, PSS) ou ECDSA P-256 / SHA-256 ;
- validation : empreinte SHA-256 épinglée (`pinned`, défaut) ou chaîne vers l'autorité du client (`pki`), avant tout envoi d'identifiant (ADR-0019, section 3).

La fonctionnalité `tls12` de rustls est activée **dans `ostena-crypto` seulement**, pour ce profil et pour l'option TLS 1.2 des annuaires LDAPS (amendement plus bas). Toutes les autres configurations (tunnel, API du core) fixent explicitement TLS 1.3 ; un test vérifie qu'un client du tunnel refuse un serveur TLS 1.2.

**Règle NTLM.** NTLM n'authentifie pas la cible par son nom : un relais qui obtient une réponse valide recevrait un mot de passe délégué. NTLM n'est donc admis **qu'en Restricted Admin** (aucun secret transmis à la cible), et seulement si `rdp.ntlm_fallback = true`, journalisé à chaque session (`rdp.ntlm_used`). Avec la délégation du mot de passe (`rdp.password_delegation = true`), le repli NTLM est **refusé en production** (`CFG-P003`) ; l'agent le refuse aussi à l'exécution, en contrôlant chaque jeton sortant (ADR-0019).

**Confinement.**
- IronRDP (`ironrdp-*`), `sspi`, `picky*` et les crates cryptographiques qu'ils tirent ne sont dépendances que d'`ostena-rdp`. `deny.toml` les enveloppe comme celles de russh : chaque crate n'est admise que sous ses parents directs dans cette chaîne, si bien qu'aucune autre crate d'Ostena ne peut les déclarer ni les importer.
- **`des`**, interdite partout ailleurs, n'est admise que sous `picky-krb` (types de chiffrement Kerberos que `sspi` ne demande jamais : la liste offerte est AES256 puis AES128, et un KDC qui n'offre rien d'autre est refusé, `RDP-E006`). Les nouvelles crates `md4`, `rc2`, `rsa`, `aes-kw`, `x25519-dalek`, `crypto-mac` sont enveloppées de la même façon.
- **Portée** : ces mécanismes ne protègent que le segment agent-cible, à l'intérieur de la TLS validée, et seulement parce que Windows les impose. Le secret des licences ne protège qu'une licence.
- **Versions épinglées exactement** (`=`), voir l'ADR-0019 section 1 ; `picky` en version préliminaire, imposée exactement par `ironrdp-connector` et `sspi`.

**Impact CSPN.** L'évaluateur doit examiner un deuxième écart, plus large que celui de SSH, et imposé par le protocole : RSA et RC4 des licences, Kerberos avec SHA-1, et une TLS 1.2 vers les cibles. Le périmètre de la cible de sécurité doit le dire. Aucune de ces primitives n'est atteignable hors du driver RDP.

**Conditions de sortie.** Aucune pour Kerberos et les licences, imposés par Windows. Pour TLS : passer au profil du tunnel quand les cibles proposeront TLS 1.3 et un groupe hybride avec ML-KEM.

**Réexamen** à chaque montée d'IronRDP ou de `sspi`, à la sortie de `picky` 7 stable, et à tout avis RustSec sur ces crates.

**Amendement du 2026-12-02 : `ironrdp-graphics` dans le module WebAssembly du portail.** Le repli tuiles (ADR-0019 section 5) décode ClearCodec, Planar et l'alpha dans le navigateur avec `ironrdp-graphics`, qui dépend d'`ironrdp-pdu`, donc, dans le graphe des dépendances, de `hmac`, `md-5`, `sha1`, `pkcs1` et `x509-cert`. Le responsable du projet l'admet (décision du 2026-12-02) à une condition : **aucun code cryptographique (MD5, SHA-1, HMAC, RSA et PKCS #1, X.509) ne figure dans le `.wasm` livré**. Le module n'appelle aucune de ces fonctions ; l'éditeur de liens les retire. `cargo xtask portal` le vérifie à chaque construction, en CI comme hors ligne : il échoue si le module contient une constante de SHA-1, MD5, SHA-256 ou HMAC (immédiat `i32.const` ou mot de données) ou un identifiant d'objet PKCS, X9.62 ou d'extension X.509. Le contrôle est validé par un témoin positif : un module de 7 Kio qui appelle `sha1`, `md-5` et un OID `const-oid` y donne 9 constantes et l'OID. Dans `deny.toml`, `ostena-web-client` devient un parent admis d'`ironrdp-graphics`, et de lui seul : aucune autre crate d'IronRDP n'est admise dans le module. Hors de ce module, l'écart reste confiné à `ostena-rdp`.

#### RDP natif : porte directe, écouteurs de l'agent et fichiers `.rdp` (amendement du 2026-12-07)

- **Statut** : Accepté (décision du mainteneur du projet, 2026-12-07), sur la proposition de l'ADR-0028 (« Écarts acceptés »).
- **Portée** : le serveur RDP natif et la RD Gateway de l'**agent Windows** (`ostena-rdp`, `ostena-tsgu`, `ostena-crypto::tls::native`), et la signature des fichiers `.rdp` par le core. L'agent Debian et le portail ne changent pas.

Les postes d'administration parlent avec leurs clients habituels (`mstsc`, Windows App, Remmina, `xfreerdp`) : c'est à eux que s'adaptent ces trois écarts, comme l'écart RDP du 2026-11-26 s'adapte aux cibles Windows.

**1. NTLM côté client, porte directe.** Le client se connecte en `compte#cible`, avec pour mot de passe le grant à usage unique copié depuis le portail. CredSSP joue SPNEGO restreint à NTLM ([MS-NLMP]) contre le grant que le core a poussé à l'agent à son émission ; MD4, HMAC-MD5 et RC4 entrent donc dans le chemin **côté client**, en plus du segment agent-cible.

| Usage | Mécanismes | Implémentation |
|---|---|---|
| NTLMv2 côté serveur, porte directe | MD4 (empreinte NT du grant), HMAC-MD5, RC4 (scellement de `pubKeyAuth` et de `TSCredentials`) | `sspi` (`CredSspServer`), dans `ostena-rdp::server::nla` |

- **Ce que NTLM prouve** : la connaissance du grant, rien de plus. L'autorisation vient ensuite de la vérification complète du grant reçu dans `TSCredentials` (signature ECDSA P-256 / SHA-256, audience, durée, jti, liaison au compte et à la session du portail), avant le résultat d'autorisation de `HYBRID_EX`.
- **Pourquoi le risque de la règle NTLM ne s'applique pas** : le secret prouvé est un grant de 60 s, à usage unique, lié à un compte et à une session ; `pubKeyAuth` lie la clé publique TLS de l'écouteur (certificat émis par la CA du core, vérifié par le poste) à l'échange. Un relais n'obtient au mieux qu'un grant déjà brûlé : le grant en attente est retiré dès que `TSCredentials` le présente, quoi que dise la vérification.
- **Confinement** : `ostena-rdp`, lié au seul agent Windows ; aucun mot de passe du bastion n'est vérifié par NTLM (le core ne garde aucune empreinte NT). Les grants en attente vivent en mémoire de l'agent seulement, bornés en nombre et en durée.
- **Réglage** : la présence de `[agent.rdp_native]` ouvre la porte directe ; admise en production, journalisée à chaque démarrage (`CFG-P031`) et à chaque authentification (`rdp.native_ntlm`). Un exploitant qui refuse l'écart n'active que la RD Gateway (PR 9), qui l'évite.

**2. Profil TLS des écouteurs natifs** (`ostena_crypto::tls::native`), figé, non négociable par un client ni par un grant :

- TLS 1.3, `TLS13_AES_256_GCM_SHA384` ;
- groupes `SecP256r1MLKEM768` et `X25519MLKEM768` quand le poste les propose, **sinon P-256 et P-384** (écart : échange classique en repli) ; rustls suit l'ordre de préférence du client, qui place son groupe hybride en tête quand il en a un ;
- **TLS 1.2 seulement avec `tls12_clients = true`** (écart, `CFG-P030`, admis en production et journalisé à chaque démarrage) : *extended master secret* exigé, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` seule ;
- ni reprise de session, ni ticket, ni 0-RTT, ni certificat client ;
- certificat ECDSA P-256 émis par la CA du core pour les noms déclarés de l'agent.

C'est le profil des cibles RDP vu du côté serveur, plus les groupes hybrides, moins RSA.

**3. Signature des fichiers `.rdp`.** ECDSA P-256 / SHA-256 par défaut, dans la liste figée. Si le laboratoire montre qu'un client pris en charge refuse une signature ECDSA, le core signe en **RSA-3072, PKCS#1 v1.5 avec SHA-256**, clé privée sur le core, par aws-lc-rs (temps constant ; pas la crate `rsa`), sous `[core.rdp_files] signature = "rsa"` (`CFG-P033`, admis en production et journalisé à chaque démarrage). Un fichier non signé reste refusé en production (`CFG-P032`). Le module de signature arrive avec les fichiers `.rdp`.

**Impact CSPN.** La cible de sécurité doit décrire la porte directe comme un écart côté client : NTLM n'y est qu'une preuve de connaissance d'un jeton court, l'autorisation reste celle du grant. Le repli classique et TLS 1.2 n'exposent que le segment poste-agent, dans la zone d'administration.

**Conditions de sortie.** Retirer la porte directe quand les clients pris en charge présenteront le grant par la RD Gateway (cookie PAA) ou par Kerberos (ADR à venir) ; retirer le repli classique et TLS 1.2 quand les postes proposeront TLS 1.3 avec un groupe hybride ; retirer RSA dès que les clients acceptent ECDSA.
#### VNC : authentifications héritées vers les cibles (amendement du 2026-12-07, proposé)

- **Statut** : Accepté par le mainteneur du projet le 2026-12-07 (recommandation ci-dessous retenue).
- **Portée** : le driver VNC de l'agent (`ostena-rfb`, ADR-0029), segment agent-cible seulement.

**L'écart.** Beaucoup de cibles VNC ne proposent que des authentifications hors de la liste figée :

| Usage | Mécanismes | Implémentation |
|---|---|---|
| Authentification VNC (RFC 6143, § 7.2.2) | DES-ECB sur un défi de 16 octets, clé tirée du mot de passe | `des` (RustCrypto) |
| Apple Remote Desktop (type 30) | Diffie-Hellman anonyme dans le groupe de la cible (1 024 à 4 096 bits), MD5 du secret partagé, AES-128-ECB | `crypto-bigint`, `md-5` (RustCrypto), AES par aws-lc-rs |
| VeNCrypt X.509 | TLS 1.3, profil des cibles RDP sans TLS 1.2 (AES-256-GCM, P-256 et P-384, RSA 2 048 à 8 192 ou ECDSA P-256), épinglage ou PKI | `ostena-crypto` (aws-lc-rs) |

**Recommandation retenue en attendant la décision.** Les deux authentifications héritées sont admises, confinées et journalisées :

- déclarées **cible par cible** dans l'inventaire (option journalisée à chaque session, `vnc.legacy_security`), jamais négociées par la cible ni par un grant ;
- **VeNCrypt préféré** : une cible déclarée en VeNCrypt n'accepte que VeNCrypt X.509, sans repli ; les sous-types TLS anonymes sont toujours refusés ;
- elles ne protègent que le segment agent-cible ; le lien poste-bastion reste en TLS 1.3 ;
- **confinement** : les primitives ne vivent que dans `ostena_crypto::legacy_vnc`, qui n'expose que la réponse au défi VNC et la réponse ARD (aucun DES, MD5, AES-ECB ni exponentiation modulaire générique). Dans `deny.toml`, `des` et `md-5` gagnent `ostena-crypto` pour seul nouveau parent admis, et `crypto-bigint` est enveloppée de la même façon ;
- **choix des bibliothèques** : la fonctionnalité `legacy-des` d'aws-lc-rs n'est pas retenue (elle change les liaisons de toute la construction et refuse les clés faibles de DES, que donnent les mots de passe courts) ; aws-lc-rs n'expose ni MD5 ni grands entiers. Les trois crates RustCrypto étaient déjà dans le graphe des dépendances.

**Alternatives** laissées au mainteneur : refuser ces types en production (code `CFG-P0xx` à prendre), ou les limiter à des réseaux d'administration déclarés.

**Impact CSPN.** Un troisième écart imposé par les cibles, après SSH et RDP. DES et MD5 n'apportent aucune sécurité face à un attaquant sur le segment agent-cible : la cible de sécurité doit le dire, et recommander VeNCrypt X.509.

#### Annuaires LDAPS : profil TLS des sources d'identités (amendement du 2026-11-26)

- **Statut** : Accepté, décision du responsable du projet le 2026-11-26, sur la proposition de l'ADR-0021.
- **Portée** : les connexions du core vers les annuaires LDAPS de `[core.identity]` (`ostena_crypto::tls::directory`), et seulement elles.

**L'écart.** Le profil du tunnel (`SecP256r1MLKEM768` seul) est inapplicable : les annuaires du client (Active Directory, OpenLDAP, FreeIPA) ne proposent pas ML-KEM, et leurs certificats sont émis par la PKI du client, le plus souvent en RSA. Profil figé, non négociable par l'annuaire :

- **TLS 1.3 seulement**, `TLS13_AES_256_GCM_SHA384` seulement, ni reprise de session ni 0-RTT ;
- groupes : `SecP256r1MLKEM768` proposé en premier, **puis P-256 et P-384** (échange classique) ;
- certificat et signatures : **RSA de 2 048 à 8 192 bits** (PKCS#1 v1.5, PSS) ou ECDSA P-256 / SHA-256, la même liste que pour les cibles RDP ;
- validation : chaîne vers le seul fichier d'autorités de la source, nom du serveur exigé, aucune autorité système.

**TLS 1.2 en option, par source.** Active Directory sur Windows Server 2016 et 2019 ne propose que TLS 1.2 pour LDAPS. Par défaut, un tel annuaire est refusé (`IDN-E002`). Une source peut l'admettre avec `tls_min_version = "1.2"` (désactivé par défaut) :

- le client propose alors TLS 1.3 puis TLS 1.2 ; un annuaire qui parle TLS 1.3 l'obtient toujours ;
- en TLS 1.2, seulement `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` et `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`, *extended master secret* exigé, mêmes groupes et mêmes signatures : ce sont les suites du profil TLS 1.2 des cibles RDP ; ni AES-128, ni ChaCha20, ni échange RSA, ni CBC ;
- l'option est **admise en production** (écart accepté), mais journalisée : `CFG-P021` au démarrage (`config.waiver`, écrit aussi dans l'audit), et un avertissement `identity.tls12` à chaque connexion qui négocie TLS 1.2.

La fonctionnalité `tls12` de rustls, déjà activée pour les cibles RDP, sert donc aussi à ce profil, et à lui seul en dehors du driver RDP.

**Portée du risque.** Le canal porte le mot de passe du compte de service et ceux des utilisateurs à la connexion (liaison simple). Un échange classique enregistré aujourd'hui pourrait être déchiffré par un ordinateur quantique futur : ces mots de passe seraient alors exposés, s'ils n'ont pas changé entre-temps.

**Conditions de sortie.** Passer au profil du tunnel quand les annuaires proposeront un groupe hybride avec ML-KEM ; le client le propose déjà en premier. Retirer l'option TLS 1.2 quand les contrôleurs de domaine antérieurs à Windows Server 2022 auront disparu des parcs suivis.

#### Alertes hors du portail : TLS classique, destination par destination (amendement du 2026-12-30, accepté)

- **Statut** : écart **accepté**, décision du responsable du projet du 2026-12-31 ([ADR-0066](0066-alertes-hors-du-portail.md), section 6). Coupé par défaut.
- **Portée** : les connexions du core vers les destinations d'alerte (`ostena_crypto::tls::alerts`), et seulement elles.

**L'écart.** Une destination suit par défaut le profil du tunnel. Microsoft 365, Teams et la plupart des messageries n'offrent ni `SecP256r1MLKEM768` ni un certificat ECDSA P-256. L'option `classic_tls`, choisie pour une destination, admet le profil des annuaires sans TLS 1.2 : TLS 1.3 seulement, `TLS13_AES_256_GCM_SHA384`, groupes P-256 et P-384 après l'hybride, signatures RSA de 2048 à 8192 bits. Elle y ajoute ECDSA P-384 avec SHA-384, celle des autorités intermédiaires publiques.

**Garde-fous.** Chaîne, nom et dates toujours vérifiés ; un message ne porte aucun secret, et aucun nom par défaut ; conseil `ADV-E006` dit avant et gardé dans l'audit.

**Conditions de sortie.** Retrait quand les messageries offriront un groupe hybride avec ML-KEM ; le client le propose déjà en premier.

#### Kerberos du portail : RFC 8009, et types AES-SHA1 d'Active Directory (2026-11-30)

- **Statut** : écart **accepté** pour les types AES-SHA1, décision du responsable du projet du 2026-11-30 (13 h 29 UTC) : admettre `aes256-cts-hmac-sha1-96` et `aes128-cts-hmac-sha1-96`, refuser RC4.

**Contexte.** Le core accepte les tickets Kerberos des navigateurs (SPNEGO, ADR-0021). Il déchiffre le ticket avec la clé longue du principal de service (keytab), puis l'authentifiant avec la clé de session, et chiffre la réponse `AP-REP`. Les contrôleurs de domaine Windows ne délivrent pas de types RFC 8009 : sans les types SHA-1, l'authentification unique du portail est impossible avec Active Directory, le cas le plus courant chez les clients visés.

**Décision.** Trois types de chiffrement, dans le module `ostena-crypto::kerberos`, préférés dans cet ordre, le même que celui de l'agent RDP (ADR-0019 et « Écart RDP » plus haut) précédé de RFC 8009 :

1. `aes256-cts-hmac-sha384-192` (RFC 8009, numéro 20), sans écart :
   - AES-256 en CBC avec vol de texte chiffré (CS3, celui de RFC 3962), construit sur les modes CBC et ECB sans bourrage d'aws-lc-rs, qui n'offre pas ce mode ;
   - intégrité par HMAC-SHA-384 tronqué à 192 bits sur l'IV nul et le chiffré (chiffrer puis authentifier), vérifié en temps constant avant tout déchiffrement ;
   - clés dérivées par la KDF en mode compteur de SP 800-108 sur HMAC-SHA-384 ;
   - vecteurs de l'annexe A de RFC 8009 rejoués en test, et interopérabilité vérifiée contre MIT Kerberos 1.20 (ticket accepté, `AP-REP` accepté par la bibliothèque GSS-API du client, `AP-REP` altéré refusé).
2. `aes256-cts-hmac-sha1-96` puis `aes128-cts-hmac-sha1-96` (RFC 3962, numéros 18 et 17), **en écart** :
   - même chiffrement AES-CTS (AES-128 pour le type 17) ;
   - intégrité par HMAC-SHA-1 tronqué à 96 bits sur le texte clair (déchiffrer puis vérifier, en temps constant) ;
   - clés dérivées par la fonction `DK` de RFC 3961 (n-fold de la constante, puis chiffrements AES successifs sous la clé de base) ;
   - vecteurs rejoués en test : n-fold (RFC 3961, annexe A.1), dérivation (RFC 3962, annexe B : clés tirées des sorties PBKDF2 par `DK(·, "kerberos")`), vol de texte chiffré (RFC 3962, annexe B) ; interopérabilité vérifiée contre MIT Kerberos 1.20.1 (tickets de types 18 et 17, clé de session 18, `AP-REP` accepté par le client GSS-API).

**Types refusés.** RC4 (23, 24), DES et 3DES (1, 3, 16) ne sont jamais admis : `KerberosKey::new` les refuse, un ticket ou une clé de session de ces types est refusé (`KRB-E004`), leurs clés de keytab sont ignorées. Aucune option ne les ouvre.

**L'écart.** HMAC-SHA-1 n'est pas une fonction d'intégrité conforme ([PG-083] § 2.1.4, [PA-079] R3) ; la dérivation de RFC 3961 n'est pas une KDF de la liste figée.

**Pourquoi c'est acceptable.**

- Comme pour le TOTP, la sécurité de HMAC-SHA-1 repose sur la fonction de compression comme fonction pseudo-aléatoire, pas sur la résistance aux collisions ; aucune attaque pratique contre HMAC-SHA-1 n'est connue. Le chiffrement reste AES-256 (ou AES-128) avec une clé de 256 (128) bits.
- Le ticket n'ouvre qu'un premier facteur : le second facteur reste exigé (ADR-0021).
- C'est le profil que l'agent RDP joue déjà vers les mêmes contrôleurs de domaine (écart RDP du 2026-11-26) ; ici sans `sspi` ni `picky-krb` : la cryptographie reste dans `ostena-crypto`, sur aws-lc-rs.

**Confinement et traçabilité.**

- HMAC-SHA-1 est atteint par la constante `HMAC_SHA1_FOR_LEGACY_USE_ONLY` d'aws-lc-rs dans le seul module `kerberos`, pour les seuls types 17 et 18, comme dans le module `totp` ; aucun SHA-1 générique n'est exposé.
- Par royaume, `require_sha2 = true` (`[[core.identity.kerberos]]`) refuse les types SHA-1 : RFC 8009 seul pour le ticket et la clé de session. Sans cette option, le core écrit `CFG-P027` (`config.waiver`, journal et audit) à chaque démarrage, sans le refuser en production.
- Chaque connexion par ticket porte son type dans l'audit : champ `enctype` de `login.succeeded` (`ticket/session` quand la clé de session est d'un autre type).

**Impact CSPN.** L'évaluateur examine un troisième usage de SHA-1 dans `ostena-crypto`, borné à l'intégrité des messages Kerberos ; le périmètre de la cible doit dire si les royaumes évalués exigent SHA-2 (`require_sha2`).

**Conditions de sortie.** Activer `require_sha2` quand les contrôleurs de domaine délivreront des types RFC 8009 ; retirer les types SHA-1 quand plus aucun parc suivi n'en dépendra.

#### Assertions des fournisseurs d'identité et des authentificateurs (amendement accepté du 2026-11-30)

- **Statut** : Accepté (décision du responsable du projet, 2026-11-30, sur la proposition de l'ADR-0021, PR 15) : l'écart RSA est accepté tel que décrit ci-dessous, RS256 et PS256 pour OIDC, RS256 pour SAML et RS256 pour WebAuthn ; ES256 reste préféré et seul admis par défaut ; EdDSA est refusé. Il étend l'écart des annuaires LDAPS (RSA admis côté annuaire) aux signatures que le core **vérifie** sans jamais les produire.
- **Portée** : `ostena_crypto::assertion`, et seulement la vérification des jetons OIDC (jeton d'identité, jeton de déconnexion), des messages SAML 2.0 signés et des assertions WebAuthn. Les connexions du core vers les points d'accès d'un fournisseur (jeton, JWKS) reprennent le profil TLS des annuaires (`ostena_crypto::tls::directory`) : TLS 1.3, échange classique admis, certificats RSA, autorités de la seule source ; TLS 1.2 en option par fournisseur, aux mêmes conditions que pour un annuaire (`CFG-P021`).

**L'écart.** Les fournisseurs d'identité du client signent le plus souvent en RSA (Entra ID n'émet ses jetons qu'en RS256 ; AD FS et la plupart des IdP SAML signent en RSA-SHA256), et des authentificateurs FIDO2 (Windows Hello sur TPM) n'offrent que RS256. Ni l'IdP ni l'authentificateur ne sont à nous ; refuser RSA rendrait le SSO inutilisable chez ces clients. Profil figé :

| Algorithme | Usage | Admission |
|---|---|---|
| **ES256** (ECDSA P-256 / SHA-256) | JWS (`r ‖ s`), signature XML 1.1 (`ecdsa-sha256`), WebAuthn (DER) | par défaut, seul admis sans option |
| **RS256** (RSASSA-PKCS1-v1_5 / SHA-256) | JWS, signature XML (`rsa-sha256`), WebAuthn (COSE −257) | par fournisseur (`algorithms = ["ES256", "RS256"]`) ou par l'option WebAuthn `core.web.webauthn_rs256` ; module de 2 048 à 8 192 bits, exposant impair de 3 à 2³³ |
| **PS256** (RSASSA-PSS / SHA-256, MGF1 SHA-256, sel de 32 octets) | JWS | comme RS256 |

- **Jamais** : SHA-1 (ni `rsa-sha1`, ni empreinte `sha1` dans une signature XML), RSA de moins de 2 048 bits, `none`, HMAC (`HS256` : un secret partagé avec l'IdP ne sert pas à signer), P-384, P-521.
- **L'algorithme vient de la configuration** du fournisseur, jamais du seul jeton : un en-tête `RS256` sur un fournisseur qui n'admet qu'ES256 est refusé avant toute vérification, et une clé n'est essayée que pour un algorithme de sa famille (pas de confusion RSA/ECDSA).
- **Journalisation** : `CFG-P025` à chaque démarrage pour chaque fournisseur qui admet RSA et pour `core.web.webauthn_rs256` (`config.waiver`, écrit aussi dans l'audit) ; le champ `signature_algorithm` de l'événement de connexion dit quel algorithme a signé chaque jeton, celui de `webauthn.credential_registered` l'algorithme de chaque authentificateur.
- **Malléabilité** : contrairement aux grants (ADR-0004), une signature ECDSA à `s` haut est acceptée, car les IdP ne normalisent pas `s` ; aucune décision ne repose sur l'unicité d'une signature (les assertions portent leurs identifiants, contrôlés contre le rejeu).
- **Admis en production** : c'est un écart imposé par l'existant, comme TLS 1.2 vers les annuaires ; l'option ne baisse que la vérification des assertions du fournisseur qui l'admet.

**EdDSA refusé.** Des authentificateurs FIDO2 récents proposent Ed25519 (COSE −8). Ed25519 a été retiré d'`ostena-crypto` (absent de [PG-083] et de [PA-079], voir le tableau plus haut) : l'admettre ouvrirait une nouvelle catégorie d'écart, que le responsable du projet a refusée le 2026-11-30. Le core demande ES256 puis, si l'option l'admet, RS256 à l'enregistrement d'un authentificateur ; un authentificateur qui n'offre qu'Ed25519 est refusé (`WAN-E003`). Les clés de sécurité du marché offrent toutes ES256.

**Portée du risque.** RSA-2048 n'a pas de sécurité post-quantique, pas plus qu'ECDSA P-256 : un attaquant doté d'un ordinateur quantique pourrait forger une assertion de l'IdP et ouvrir une session au nom d'un utilisateur. Le second facteur du core (TOTP ou WebAuthn, exigé sauf attestation d'authentification forte par la source) et la durée de vie courte des jetons (dix minutes au plus) bornent ce risque aujourd'hui.

**Conditions de sortie.** Retirer RS256 et PS256 d'un fournisseur dès qu'il signe en ES256 (Keycloak, Okta et AD FS 2019+ le permettent déjà) ; revoir l'ensemble quand les IdP proposeront ML-DSA en hybride.

#### Signatures RSA produites par Ostena : Entra ID et fédération (amendement accepté du 2026-12-25)

- **Statut** : Accepté, décisions du responsable du projet du 2026-12-25. Jusqu'ici Ostena vérifiait des signatures RSA sans jamais en produire, sauf celle des fichiers `.rdp` en repli.

| Usage | Mécanisme | Bornes |
|---|---|---|
| Ouvrir un poste Windows joint à Entra ID ([MS-RDPBCGR], section 5.4.5.4) | RSA-2048, PKCS#1 v1.5, SHA-256 (`RS256`) | imposé par Microsoft. Une clé créée par l'agent à chaque connexion, jamais écrite, effacée après ; elle prouve la possession d'un jeton court et ne protège rien d'autre. Désactivé par défaut, activé cible par cible ; l'agent doit alors joindre Microsoft en ligne |
| Assertion d'Ostena à une application (OIDC, SAML) | RSA-3072, PKCS#1 v1.5, SHA-256 | ECDSA P-256 par défaut. RSA admis application par application, clé créée seulement au premier usage, journalisé à chaque démarrage et écrit dans l'audit. Jamais SHA-1 |
| Serveurs des applications qui viennent chercher un jeton | écouteur séparé, TLS 1.3 seulement : `SecP256r1MLKEM768` d'abord, P-256 et P-384 en repli | désactivé par défaut ; ne sert que la découverte, les clés, les jetons et `/userinfo`. L'écouteur du portail ne change pas |

**Pourquoi c'est acceptable.** RS256 est l'algorithme par défaut d'OpenID Connect et le seul que connaissent beaucoup d'applications ; Entra ID n'en admet pas d'autre. Une assertion vit de deux à cinq minutes, un jeton d'Entra ID guère plus : les forger plus tard ne sert à rien. En revanche, un échange classique enregistré aujourd'hui pourrait être déchiffré un jour : il contiendrait des jetons expirés et l'identité des personnes connectées.

**Conditions de sortie.** Retirer RSA d'une application dès qu'elle vérifie `ES256` ; retirer le repli classique quand les bibliothèques de serveur proposeront un groupe hybride.

#### Second facteur RADIUS : RADIUS/1.1 sur `RadSec` (2026-11-30, sans écart)

**Contexte.** Le core confie le second facteur des utilisateurs de certains annuaires à des serveurs RADIUS (ADR-0021). RADIUS classique (RFC 2865) repose sur MD5 : authentificateur de réponse, obscurcissement de `User-Password`, `Message-Authenticator` en HMAC-MD5 ; l'attaque BlastRADIUS (2024) contrefait l'authentificateur MD5 des réponses.

**Décision.** RADIUS/1.1 (RFC 9765) sur TLS (`RadSec`, RFC 6614), et lui seul : la configuration TLS est `ostena-crypto::tls::radius`, le **profil figé du tunnel** (TLS 1.3, `TLS_AES_256_GCM_SHA384`, `SecP256r1MLKEM768`, ECDSA P-256 / SHA-256, sans reprise ni 0-RTT), TLS mutuel obligatoire, confiance limitée au bundle de la source, ALPN `radius/1.1` seul. RADIUS/1.1 retire tout usage de MD5 : aucun secret partagé, aucun attribut obscurci ni signé. **Ce n'est pas un écart.**

**Option non implémentée : RADIUS classique ou `RadSec` sans RADIUS/1.1.** Beaucoup de serveurs en place ne parlent que RADIUS sur UDP (MD5) ou `RadSec` avec MD5 dans le tunnel. Les admettre ferait entrer MD5 dans `ostena-crypto` : un nouvel écart, à décider par le responsable du projet. L'option serait : par source, `transport = "udp"` refusé en production (comme les écarts `CFG-P…`), `Message-Authenticator` exigé dans chaque réponse (contre BlastRADIUS), secret partagé d'au moins 32 octets en *credential*. De même, un serveur sans groupe hybride (`SecP256r1MLKEM768`) ou à certificat RSA n'est pas joignable : lui appliquer le profil des annuaires (ADR-0021, accepté pour les seules sources LDAPS) étendrait un écart existant à un nouvel usage, également à décider.

#### Question ouverte : échange de clés SSH hybride post-quantique

russh 0.65.1 ne propose qu'un hybride X25519 + ML-KEM-768 (`mlkem768x25519-sha256`), hors liste. Une variante P-256 + ML-KEM-768 est décrite par un brouillon de l'IETF (`mlkem768nistp256-sha256`). Sa prise en charge par russh et par OpenSSH reste à vérifier. En attendant, l'échange SSH reste classique (ECDH P-256), comme l'authentification du tunnel (voir le risque accepté plus haut).

### Licence des polices embarquées (amendement du 2026-11-26)

Inter et JetBrains Mono, choisies par la charte du portail (ADR-0020), sont sous SIL OFL-1.1, absente de la liste de licences de CLAUDE.md, qui vise les dépendances de code. **OFL-1.1 est admise pour les seules polices embarquées dans le portail.** Leur licence est livrée dans le paquet et déclarée dans la SBOM. Aucune crate ni aucun paquet npm sous OFL-1.1 n'est admis par cette exception.

Le 2026-12-28, le mainteneur étend cette admission aux mêmes polices sur le site public ([ADR-0065](0065-site-vitrine-et-documentation.md), section 5).

## Conséquences

- **`ostena-crypto`** n'expose plus Ed25519. Les algorithmes ne sont ni négociables ni configurables : `grant.signature_algorithm` n'accepte que `ecdsa-p256-sha256` en production (`CFG-P004`).
- **Assertions des fournisseurs d'identité** : `ostena-crypto::assertion` vérifie ES256, et RS256 ou PS256 pour les seuls fournisseurs et authentificateurs qui les admettent (amendement accepté du 2026-11-30) ; rien n'y signe.
- **Identités locales** : `ostena-crypto` expose PBKDF2-HMAC-SHA256 pour les mots de passe, le TOTP (HMAC-SHA-1 par défaut, écart ci-dessus) et AES-256-GCM pour les secrets au repos.
- **Portail et écouteurs natifs** : `X25519MLKEM768` n'est admis que sur l'écouteur `core.web` et sur les écouteurs natifs de l'agent Windows (amendement du 2026-12-07), et SHA-1 n'existe dans `ostena-crypto` que pour le TOTP et `Sec-WebSocket-Accept`.
- **Interopérabilité** : les deux extrémités du tunnel sont à nous. N'accepter qu'un groupe et qu'une suite ne coûte rien en interopérabilité, et supprime toute rétrogradation.
- **Veille des guides** : toute nouvelle version de [PG-083] ou de [PA-079] impose de revoir ce tableau. Les identifiants de règles cités permettent de vérifier rapidement ce qui a changé.

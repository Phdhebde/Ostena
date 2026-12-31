# ADR-0038 : Coffre-fort séparé

- **Statut** : Proposé
  - PR 1 du [plan M4](../plan-m4.md) : ce document, sans code. Les PR 7 à 11, 19 et 20 le mettent en œuvre (section 17).
  - PR 7a : descellement, clés maîtresses, format au repos, base, fiches et `ostena vault …`. Précisions apportées par la mise en œuvre : sections 7, 8, 15 et 17.
  - PR 7b : journal scellé du coffre (section 9), qui lève le refus du mode production (`VLT-E024`, retiré).
  - PR 8 : autorité et écouteur du coffre, appairage du core et des agents, renouvellement, révocation. Précisions : sections 3, 4, 9, 15 et 17.
  - PR 9a : libération pour RDP et VNC, relais par le core, source du secret par compte, rapprochement des deux journaux. Précisions et écarts : sections 4, 5, 6, 9, 10, 14, 15 et 17. Restent les applications web (PR 9b) et les certificats SSH (PR 10).
  - PR 10 : autorité SSH du coffre et certificats de 5 minutes, pour les sessions SSH natives et du portail. Précisions et écarts : sections 9, 10, 11, 14 et 15.
  - PR 9b : applications web. Précisions : sections 5, 10, 14, 15 et 17.
  - PR 11 : rotation des mots de passe, Active Directory et Linux. Précisions et écarts : sections 4, 9, 12, 14, 15 et 16.
  - PR 19 : consultation d'un mot de passe et écrans du portail. Section 13 réécrite : le mot de passe ne passe plus en clair dans le core. Précisions : sections 9 et 15.
  - Remplacement de l'autorité SSH (reste de la PR 10). Précisions : sections 9, 11, 15 et 16.
  - 2026-12-27 : depuis le portail, un core appairé peut **demander** au coffre de changer un mot de passe dès qu'aucune session ne l'emploie ([ADR-0059](0059-coffre-dans-le-portail.md)). Il ne peut toujours ni déposer un secret, ni changer une destination, ni enrôler un agent.
- **Date** : 2026-12-23
- **Complète** : ADR-0004 (grants), ADR-0008 (tunnel, enrôlement), ADR-0009 (coffre-fort, cryptographie hybride), ADR-0010 (clés de l'agent sur les cibles), ADR-0019 (secrets des comptes RDP), ADR-0029 et ADR-0030 (secrets VNC et web)

## Contexte

Aujourd'hui, les secrets des cibles vivent sur les agents :

- un fichier par compte pour RDP, VNC et les applications web (`accounts_dir`), chiffré par DPAPI sous Windows ou par un credential systemd lié au TPM sous Debian ; un administrateur de l'agent peut les déchiffrer (ADR-0019, conséquences) ;
- une clé SSH permanente par agent, déposée dans `authorized_keys` sur les cibles (ADR-0010).

Trois défauts en découlent. Un agent compromis livre **tous** les secrets de son groupe, pas seulement ceux des sessions ouvertes. Un mot de passe ne change que si quelqu'un le change à la main, sur la cible et sur chaque agent. Et rien n'atteste, hors du bastion, quel secret a servi à quelle session.

Contraintes :

- le coffre s'ajoute à une plateforme **en service**, sans réinstallation ni session coupée ; sans coffre, tout marche comme aujourd'hui ;
- il ne vit jamais sur le bastion, et **n'ouvre aucune connexion vers lui** ;
- il refuse un grant déjà consommé, un grant d'une autre zone, un compte différent de celui du grant et une passerelle non enrôlée ;
- le grant porte l'autorisation, jamais le secret (ADR-0004), et son format ne peut presque plus grandir (7 octets) ;
- la cryptographie est celle de l'ADR-0009 : enveloppe P-256 + ML-KEM-768, signatures ECDSA P-256 + ML-DSA-65, tout dans `ostena-crypto` ;
- fonctionnement hors ligne.

## Décision

### 1. Modèle de menace

| Attaquant | Ce qu'il obtient | Ce qui le borne |
|---|---|---|
| Disque, base ou sauvegarde du coffre volés | des secrets chiffrés, les noms des comptes et des cibles | clé maîtresse absente du disque (section 7) |
| Agent compromis (root) | les secrets des sessions **actives** qu'il porte, ceux des grants qu'il reçoit tant qu'il est compromis, les tickets Kerberos en cache | un secret par grant, usage unique, groupe de l'agent, rotation après session (section 11), révocation |
| Core compromis | **il peut signer des grants** pour tout utilisateur et tout compte, et ouvrir des sessions par un agent honnête | il ne reçoit aucun secret : enveloppe pour l'agent (section 6), destination fixée par le coffre (section 5), plafonds et alertes, journal du coffre |
| Core **et** agent compromis ensemble | tous les secrets libérables au groupe de cet agent, au rythme des plafonds | groupes autorisés par secret, plafonds, journal indépendant ; c'est un incident majeur, que rien ici n'empêche |
| Administrateur du bastion | rien sur le coffre | autre machine, autres comptes, autre administrateur |
| Administrateur système (root) du coffre descellé | tout | hors de portée du logiciel : durcissement, deux personnes, journal exporté |
| Réseau entre bastion et coffre | rien, même plus tard avec un calcul quantique | TLS 1.3 hybride, et enveloppe hybride par-dessus |

Le coffre **ne remplace pas la décision d'accès** : le core décide, le coffre vérifie que ce qu'on lui demande correspond à une décision signée, une seule fois. Il réduit ce que rapporte la compromission du core ; il ne la rend pas inoffensive.

### 2. Séparation : machine, base, administrateur, paquet

- **Machine dédiée**, physique ou virtuelle, dans une zone que l'agent et le core joignent, et qui ne joint pas le bastion. Le cumul avec un core ou un agent sur la même machine est refusé en production (`CFG-P037`, section 15).
- **Base propre** : PostgreSQL 16 local au coffre, par socket Unix et `peer`, avec la même séparation propriétaire / service que l'ADR-0011 (`ostena_vault_owner`, `ostena_vault_app`) et sa propre suite de migrations.
- **Administrateur propre** : l'administration se fait sur le coffre, par `ostena vault …`, sous un compte système distinct de celui du service. Aucun rôle du core n'administre le coffre ; le core ne peut ni y déposer un secret, ni changer une destination, ni enrôler un agent.
- **Crate `ostena-vault`, rôle du binaire unique**, sans dépendance vers `ostena-core` ni l'inverse. Les formats communs restent dans leurs crates (`ostena-grant`, `ostena-audit`, `ostena-crypto`). Le code n'est chargé que si le rôle `vault` est lancé ; son empreinte sur un agent est mesurée par `xtask footprint`.
- **Paquet propre** `ostena-vault` (Debian 12), avec son compte de service, son unité systemd durcie et son bundle hors ligne.

### 3. Identités et appairage

**Le coffre a sa propre autorité**, créée à l'initialisation : ECDSA P-256, dont l'empreinte est affichée une fois et notée par l'administrateur du coffre. Elle signe le certificat serveur du coffre et les certificats clients du core et des agents **pour le coffre**. Elle est distincte de la racine et de la CA émettrice du core (ADR-0008) : un core compromis émet des certificats d'agent, il ne doit pas en émettre que le coffre accepte.

**Le coffre ne fait qu'écouter.** Le schéma d'appairage envisagé d'abord faisait appeler le core par le coffre ; il contredit la règle de flux et il est abandonné.

*Core.* (1) `ostena vault peer token --role core` sur le coffre : jeton de 256 bits, usage unique, 15 min. (2) `ostena core vault pair` sur le core, adresse et empreinte lues dans `[core.vault]`, jeton saisi sans écho ou lu sur l'entrée standard : le core se connecte, n'accepte que l'autorité dont l'empreinte est donnée, prouve la possession de sa nouvelle clé, présente le jeton et les clés publiques de grant. (3) Le coffre affiche l'empreinte des clés de grant ; l'administrateur du coffre la compare à celle affichée par le core, puis valide (`ostena vault peer confirm <id> --fingerprint …`). Rien n'est libérable avant.

*Agent.* `ostena vault peer token --role agent --group <uuid> --agent <uuid>` puis `ostena agent vault-enroll`. L'agent crée deux clés : une clé mTLS P-256 et une **clé d'enveloppe hybride** (P-256 + ML-KEM-768). Le coffre enregistre les deux avec l'identifiant de l'agent et son groupe. Le jeton lui-même n'est **jamais envoyé** : la demande porte un HMAC sous le jeton, sur le chemin direct comme demain par le relais de la section 6 (PR 9), où le core verra passer le message.

Règles communes, reprises de l'enrôlement de l'ADR-0008 : jeton consommé avant l'émission, brûlé au troisième échec, preuve de possession liée au canal, événement de sécurité sur un échec suspect, pas de PKCS#10. L'écouteur ne sert l'appairage que tant qu'un jeton est valide.

- **Durée** : certificats clients de 90 jours, renouvelés avant terme par le canal existant, avec une nouvelle clé.
- **Rotation des clés de grant** : le core annonce la nouvelle clé par son canal authentifié. Le coffre l'accepte et l'écrit dans son journal comme événement de sécurité. Exiger une validation humaine à chaque rotation n'apporterait rien contre un core compromis, qui détient déjà la clé active.
- **Révocation** : `ostena vault peer revoke`, effet immédiat, connexions fermées. Révoquer un agent au core ne le révoque pas au coffre automatiquement si le core est injoignable ou compromis : la procédure d'incident demande **les deux** gestes ; le core transmet aussi ses révocations, que le coffre applique (une révocation ne fait que restreindre).

**Mise en œuvre (PR 8).**

- *Autorité* : P-256, 20 ans, tirée au premier descellement qui n'en trouve pas. Sa clé est chiffrée sous la clé maîtresse (liaison de type `0xfe`) : un coffre scellé n'émet rien. Pas de rotation de l'autorité : en changer demande de tout ré-appairer.
- *Preuve* : le client signe avec sa nouvelle clé, et scelle par HMAC-SHA-256 sous le jeton, un même relevé : aléa du coffre pour cette connexion, empreinte du certificat serveur, identifiant du jeton, empreinte de ce qu'il déclare (clés de grant, ou identifiant, groupe et clé d'enveloppe), nouvelle clé publique. Une demande captée ne se rejoue pas, ni sur une autre connexion, ni devant un autre serveur, ni avec d'autres clés.
- *Jetons* : en mémoire du coffre seulement (64 au plus), perdus quand il est refermé ou arrêté. Dépensé avant l'émission, donc perdu aussi si l'émission échoue. Un nouveau jeton pour le même agent annule le précédent. Le jeton nomme l'agent et son groupe : il ne sert à aucun autre.
- *Registre* : une ligne par pair, étiquetée sous la clé maîtresse. Une ligne modifiée, clé d'enveloppe comprise, n'est plus acceptée. La révocation efface l'étiquette ; elle marche coffre scellé.
- *Clé d'enveloppe* : reçue dans la demande de l'agent, sous le jeton que l'administrateur du coffre a fait pour lui. Aucun message du core n'en porte.
- *Empreinte des clés de grant* : SHA-256 d'un domaine, de la version du jeu et des clés triées avec leur date de retrait ; un jeu qui porte des clés hybrides a son propre domaine et les ajoute, un jeu sans clé hybride garde son empreinte. Après la validation, un jeu de version supérieure est admis seul et journalisé ; une version égale ou inférieure est refusée (`VLT-E021`).
- *Renouvellement* : aux deux tiers de la durée, avec une nouvelle clé qui signe la demande. L'ancien certificat reste valable jusqu'au premier emploi du nouveau, puis il est refusé : une réponse perdue n'enferme personne dehors, et une clé volée ne survit pas au renouvellement.
- *Fichiers* : l'identité du core est dans `core.vault.state_dir/identity.pem`, celle de l'agent dans `vault-identity.pem` à côté du journal des grants, en 0600. Ce ne sont pas des credentials systemd : le service les réécrit à chaque renouvellement. La base du core n'en garde rien.
- *Révocations du core* : le core annonce ses agents révoqués, une fois par démarrage puis à chaque nouvelle révocation, dans la minute. Le coffre ne les applique que d'un core validé, et qu'à des agents.

### 4. Protocole

TCP, TLS 1.3 au profil figé du tunnel (`SecP256r1MLKEM768`, AES-256-GCM, certificats P-256, ni reprise ni 0-RTT), certificat client exigé hors appairage. Messages JSON stricts préfixés de leur longueur, 16 Kio au plus, une requête et une réponse à la fois par connexion, comme le protocole d'enrôlement. Pas d'HTTP : aucun navigateur ni outil tiers ne parle au coffre. L'agent garde une connexion ouverte pour ne pas payer la poignée de main à chaque session. Le décodeur a sa cible de fuzz (`vault_protocol`).

**Mise en œuvre (PR 8).** Crate `ostena-vault-proto`, liée par le coffre, le core et l'agent : ni le core ni l'agent ne lient `ostena-vault`.

- Deux protocoles ALPN. `ostena-vault/1` : certificat client exigé et présent au registre. `ostena-vault-pair/1` : sans certificat, une seule demande, servi seulement tant qu'un jeton est ouvert.
- Le coffre parle en premier : version et aléa, ou `VLT-E001` s'il est scellé. Demandes : `pair`, puis `status`, `renew`, `grant-keys` et `revoke-agents` ; les deux dernières ne sont admises que d'un core. Les noms `release` et `released` sont réservés à la PR 9 et refusés jusque-là.
- Bornes, fixes : poignée de main et demande en 5 s chacune, silence de 15 min entre deux demandes, 256 connexions, 16 par adresse, 32 non authentifiées. Derrière un NAT, 16 connexions sont partagées par tous les agents de l'adresse.
- Une révocation ferme les connexions ouvertes du pair aussitôt, sans attendre la demande suivante.
- Une erreur interne du coffre n'est jamais décrite à un client : il reçoit un code, le détail reste au journal du service.

**Mise en œuvre (PR 9a).** `release` et `released` sont servis ; `relay`, admis du seul core, porte une demande d'agent. Un message fait 32 Kio au plus, au lieu de 16 : l'enveloppe d'un secret de 4096 octets et ses destinations n'y tenaient pas. L'agent garde une connexion ouverte et la réemploie dans les 5 min, sans message d'entretien ; au-delà, il en ouvre une autre. Une connexion réemployée qui se révèle morte vaut un second essai, un seul, sur une connexion neuve. Chaque essai est borné à 2 s.

**Mise en œuvre (PR 11).** `sessions-ended`, admis d'un core validé seulement, porte les jti (256 au plus par message) des sessions closes qui employaient un mot de passe du coffre. Le core l'envoie avec ses autres annonces, chaque minute, pour les sessions closes depuis 24 h au plus. Un jti inconnu du coffre est ignoré. Un core compromis peut mentir : il avance ou retarde une rotation, rien de plus.

**Depuis l'[ADR-0059](0059-coffre-dans-le-portail.md).** `change`, admis d'un core validé seulement, demande de changer le mot de passe de comptes désignés par ressource et par nom. La réponse dit, compte par compte, ce qui a été fait ; jamais une valeur.

### 5. Libération liée au grant

**Fiche d'un secret**, écrite par l'administrateur du coffre : ressources (UUID du core) et compte, type, groupes de passerelles autorisés, et **destinations** : adresse ou nom, port, et preuve d'identité de la cible (clé hôte SSH, empreinte de certificat, ou nom sous PKI).

**Demande de l'agent** : le grant signé (184 octets, ou 3 501 en double signature : seule admise dès que le core a une clé hybride, [ADR-0004](0004-format-des-grants.md)), l'identifiant de la session de connexion, le compte, un nonce, le tout signé par sa clé. L'agent la présente après avoir vérifié et consommé le grant chez lui et reçu les paramètres de session, comme aujourd'hui.

Le coffre contrôle, dans cet ordre :

1. certificat de l'agent connu et non révoqué (`VLT-E002`) ;
2. signature et validité du grant, par `ostena-grant` et le jeu de clés appairé (`GRT-E…`) ;
3. audience du grant égale au groupe **sous lequel le coffre a enrôlé** cet agent (`VLT-E003`) ;
4. compte : `Binding::of(session de connexion, compte)` égal à la liaison du grant (`VLT-E004`). Le grant ne nomme pas le compte, mais il permet de vérifier celui qu'on présente (ADR-0004) ;
5. secret existant pour (ressource, compte), et groupe parmi ses groupes autorisés (`VLT-E005`) ;
6. plafonds (`VLT-E006`) : libérations par minute et par heure, par agent et au total ; un dépassement refuse et alerte ;
7. **consommation du jti dans la base du coffre** (`VLT-E007`), dans la même transaction que `secret.released`, validée avant l'envoi.

L'usage unique du coffre est indépendant de ceux de l'agent et du core : un core compromis ne peut pas « oublier » un jti pour le coffre. Un jti est gardé une heure après l'expiration du grant, comme sur l'agent. Une réponse perdue après l'étape 7 brûle le grant : l'utilisateur en redemande un.

**La réponse porte le secret et ses destinations.** L'agent compare la destination épinglée de la session (ADR-0005) et l'identité de la cible à celles du coffre, et refuse s'il y a un écart (`VLT-E008`), avant d'employer le secret. Sans ce contrôle, un core compromis enverrait un agent honnête présenter le mot de passe à une machine de l'attaquant : en délégation RDP, elle le recevrait en clair.

**Effacement.** Le secret est tenu dans un `Secret<…>`, jamais écrit sur le disque de l'agent ni mis en cache entre deux sessions. RDP et VNC l'effacent après l'authentification. **Une application web en `Basic` ou en en-tête le garde jusqu'à la fin de la session**, parce qu'il part avec chaque requête (ADR-0030) ; un formulaire l'efface après son envoi. Le cache de TGT de l'agent est indexé par la version du secret et vidé quand elle change.

**Mise en œuvre (PR 9a).**

- *Ordre* : les sept contrôles sont faits dans l'ordre ci-dessus. Le grant n'est dépensé, et le secret déchiffré, qu'une fois les six premiers passés. Un core qui n'est pas validé (section 3) ne fait rien libérer : ses clés de grant ne comptent pas, et il ne relaie pas.
- *Plafonds* (`[vault.limits]`) : par agent, 60 par minute et 600 par heure ; pour tous, 300 et 3000. Ils se comptent dans la base : un redémarrage ne les remet pas à zéro.
- *Barrière* : un grant émis avant le dernier descellement, plus 5 s pour les horloges, est refusé (`VLT-E007`). Elle vaut à **chaque** descellement et non seulement après une restauration, que le coffre ne sait pas reconnaître. Coût : les sessions demandées dans les 5 s qui suivent l'ouverture sont refusées, l'utilisateur recommence.
- *Deux cores validés* (paire de nœuds) : le jeu de clés de version la plus haute l'emporte ; à version égale, les deux comptent. Un core remplacé se révoque.
- *Quand* : l'agent demande le secret dès l'ouverture de la session, avant de joindre la cible, parce que le grant ne vit que 60 s.
- *Destinations* : toutes les adresses de la session doivent être couvertes par la fiche, avec la preuve d'identité que l'agent exigera vraiment de la cible. Dans une ferme RDS (ADR-0042), **chaque membre** doit être une destination de la fiche : le broker peut envoyer la session chez n'importe lequel. Une cible sans preuve d'identité (sécurité VNC ancienne, ADR-0029) ne peut pas avoir son secret au coffre : `VLT-E008`, sans dépenser le grant.
- *Écart, effacement en RDP* : le mot de passe reste dans son `Secret<…>` **jusqu'à la fin de la session**, pas seulement jusqu'à l'authentification. La redirection vers un membre de ferme et la fermeture de session (ADR-0026) s'authentifient de nouveau, quand le grant est déjà dépensé. En VNC, il est effacé après la poignée de main.
- *Refus consignés* : `secret.release_refused`, au plus 60 par agent et par minute, pour qu'un agent compromis ne remplisse pas la chaîne. Le journal du service les a tous.

**Mise en œuvre (PR 9b), applications web.**

- *Même demande, mêmes sept contrôles* que RDP et VNC, en direct ou par le core. L'agent demande le secret à l'ouverture de la session de l'application, avant la première requête vers la cible.
- *Preuve d'identité* : celle de l'ADR-0030. Une destination web porte `spki-sha256=` (l'empreinte de clé publique épinglée) ou `pki-name=` (le nom, sous la PKI du client).
- *Chaque origine* de l'application doit être une destination de la fiche : le secret part vers celle qui le demande, et une page peut mener de l'une à l'autre. Une origine désignée par un **nom** n'est couverte que par une destination du même nom, jamais par une adresse : le proxy résout de nouveau ce nom à chaque connexion. Une origine sans épinglage et désignée par une adresse n'a pas d'identité vérifiable : `VLT-E008`.
- *Effacement* : le mot de passe d'un formulaire est retiré de la session au moment de l'envoi, et effacé dès que le corps de la requête est écrit. En `Basic` ou en en-tête, il vit autant que la session.
- *Application sans authentification jouée* (`none` : l'utilisateur se connecte à la main) : rien n'est demandé au coffre, même si le compte y est.
- *Version du tunnel* : le message `session_params` d'une application au coffre est de version 3. Un agent plus ancien l'aurait lu sans comprendre d'où vient le secret, et aurait cherché son fichier : le core lui refuse la session.

### 6. Enveloppe et relais des zones isolées

Le secret voyage toujours dans une **enveloppe hybride** pour la clé de l'agent demandeur (`ostena-crypto`, PR 2), même sur le chemin direct ; les données associées lient l'agent, le jti, le secret, sa version et le nonce de la demande. Un seul format, un seul chemin de code à éprouver.

- **Chemin direct**, par défaut : agent → coffre.
- **Chemin relayé**, `[agent.vault] via = "core"` : un agent de zone isolée n'a de flux sortant que vers le core. Il lui remet la demande signée par le tunnel ; le core la porte au coffre sur sa propre connexion et rend l'enveloppe. Le core lit les métadonnées, qu'il connaît déjà, pas le secret. Il peut refuser de relayer ou retarder, pas lire, rejouer (jti, nonce) ni se substituer à l'agent (signature, clé d'enveloppe enregistrée par l'administrateur du coffre).

La clé d'enveloppe n'est donc **jamais** acceptée depuis le core : c'est ce qui rend le relais aveugle.

**Mise en œuvre (PR 9a).**

- La demande et la réponse sont les mêmes octets sur les deux chemins. Les données associées de l'enveloppe lient aussi un condensé des destinations : le core ne peut pas en ajouter une.
- Le tunnel gagne `vault_request` et `vault_answer` (version 2 des messages). Un agent plus ancien ne les connaît pas, ni la source `vault` : le core ne lui répond pas « local » à la place, la session échoue.
- Le core ne relaie que des messages bien formés, dans une limite par agent. Il n'atteste pas qui demande : le coffre reconnaît l'agent à sa seule signature, et ne croit le core sur rien.
- **Appairage d'un agent isolé** : `ostena agent vault-enroll` passe par le service de l'agent, déjà en marche, donc par son tunnel. Le core voit passer la demande, pas le jeton (section 3). Le renouvellement suit le même chemin.
- **Limite** : l'enveloppe chiffre, elle ne signe pas. Un core compromis peut fabriquer une réponse avec un mot de passe **de son choix** et ses propres destinations. Il n'apprend rien ainsi : il ferait présenter sa propre valeur. Il ne peut pas faire présenter la vraie ailleurs.

### 7. Clé maîtresse et descellement

Trois niveaux : le **secret de descellement** (256 bits) ouvre les **clés maîtresses** versionnées ; une clé maîtresse enveloppe une **clé de données par version de secret**.

- **Shamir 3 sur 5 par défaut.** `ostena vault init` tire le secret, l'emploie, affiche les cinq parts une fois, et l'oublie. Le partage est celui d'`ostena-crypto::sealed` (`vsss-rs`), aujourd'hui figé à 2 sur 3 pour la racine : il est rendu paramétrable sans changer le format de la racine.
- **Démarrage scellé.** Après un redémarrage, le coffre écoute mais répond « scellé » (`VLT-E001`) à toute demande, jusqu'à ce que trois dépositaires saisissent leur part par `ostena vault unseal`, sur place ou chacun par sa session d'administration. Les parts ne passent jamais par la ligne de commande ni par le réseau du bastion. Les parts en attente sont effacées après 15 min.
- **TPM 2.0 en option** (`[vault.unseal] tpm = true`) : le secret est aussi scellé par `systemd-creds --with-key=tpm2`, et le coffre redémarre seul. **Compromis** : qui démarre la machine d'origine obtient un coffre ouvert ; les cinq dépositaires ne gardent plus que la récupération. Et l'enveloppe du TPM n'est pas post-quantique. L'option est donc un affaiblissement : refusée en production sans dérogation justifiée et datée d'un an au plus (`CFG-P038`), journalisée à chaque démarrage. Shamir est toujours créé, même avec le TPM : une carte mère morte ne doit pas emporter les secrets.
  **Pas encore là (PR 7a)** : `[vault.unseal]` est refusée comme champ inconnu. L'option demande `CFG-P038`, un secret rescellé à chaque changement de dépositaires, et une machine à TPM pour l'éprouver.
- **Module matériel PKCS#11** : reporté (plan M4).
- **Mémoire** : clés dans `Secret<…>`, vidages mémoire et `ptrace` interdits par l'unité systemd, pas de swap (vérifié au démarrage). `ostena vault seal` referme aussitôt.

**Initialisation.** `ostena vault init` laisse le coffre **scellé** : le premier descellement prouve que les parts ont été bien recopiées. Tant qu'il n'a pas eu lieu, `init --restart` recommence avec de nouvelles parts ; après, jamais.

**Saisie des parts.** Une part par commande, à l'invite masquée ou par l'entrée standard. Une seule saisie à la fois, liée à un usage : une part donnée pour desceller ne sert pas à changer les dépositaires. Une part mal recopiée est refusée seule (somme de contrôle) ; des parts bien formées qui n'ouvrent rien sont toutes effacées. Le délai de 15 min court depuis la première part. Une part du coffre et une part de la racine (ADR-0008) n'ont pas le même domaine de somme de contrôle : l'une n'est jamais prise pour l'autre.

**Rotation de la clé maîtresse** (`ostena vault rotate-key`, trois parts). Le coffre ouvert ne garde pas le secret de descellement ; or la nouvelle clé doit être scellée sous lui : il faut donc le quorum. La nouvelle clé sert aux écritures suivantes ; une tâche de fond ré-enveloppe les clés de données et refait les étiquettes, une fiche par transaction. Un arrêt brutal ne perd rien : elle reprend au descellement suivant. L'ancienne clé est détruite quand plus rien n'en dépend, ce que vérifient aussi les clés étrangères de la base. Une fiche altérée garde son ancienne clé, est signalée, et n'arrête pas les autres.

**Changement de dépositaires, en deux temps.** Remplacer les parts d'un coup laisserait un coffre que personne n'ouvre si la machine s'arrête entre l'écriture et l'affichage, ou si une part est mal recopiée.

1. `ostena vault rekey start`, avec trois parts actuelles : un nouveau secret de descellement est tiré, chaque clé maîtresse est **aussi** scellée sous lui, les nouvelles parts sont affichées. Les anciennes restent valables.
2. `ostena vault rekey confirm`, avec un quorum des **nouvelles** parts : en une transaction, elles remplacent les anciennes, qui n'ouvrent plus rien.

`ostena vault rekey cancel` abandonne entre les deux. Les données ne sont jamais touchées. La rotation de la clé maîtresse est refusée tant qu'un changement attend.

### 8. Format au repos

```text
secret  = version u8 ‖ suite u16 ‖ kid de la clé maîtresse (8) ‖ clé de données enveloppée ‖ AES-256-GCM(clair)
clair   = longueur u16 ‖ secret ‖ zéros jusqu'à un multiple de 64 octets
ad      = "ostena/vault/secret/v1\0" ‖ identifiant du coffre ‖ identifiant du secret ‖ numéro de version ‖ type
```

Précisions de la mise en œuvre (`ostena-crypto::vault`, suite `0x0201`) :

- le `kid` est authentifié avec la **clé de données enveloppée**, pas avec le secret : une rotation refait l'enveloppe de 32 octets sans déchiffrer le mot de passe ;
- le `kid` (8 octets) est dérivé de la clé maîtresse par HKDF : une clé n'est pas acceptée sous un autre nom ;
- le bourrage cache la longueur du mot de passe à qui vole la base ; un secret fait 4096 octets au plus ;
- une clé maîtresse scellée (72 octets) est liée au coffre ; elle est chiffrée sous une clé dérivée du secret de descellement ;
- la fiche est gardée comme les **octets JSON exacts** qui ont été étiquetés, et n'est décodée qu'une fois l'étiquette vérifiée. Elle porte le numéro de la version en service : supprimer la dernière version, ou remettre une ancienne, se voit ;
- la table qui dit quelle fiche couvre un compte n'est qu'un index, déduit de la fiche ; `ostena vault secret check` compare les deux et ouvre chaque version.

**Limite** : remettre **toute** la base dans un état antérieur donne un état authentique. Aucun chiffrement ne le voit ; c'est le rôle du journal (section 9) et de la barrière de restauration (section 14).

La donnée associée interdit de déplacer un chiffré vers une autre fiche ou de restaurer une ancienne version sous un nouveau numéro. L'identifiant de suite est propre au chiffrement au repos : ceux de la PR 2 (`0x0001` pour l'enveloppe, `0x0101` pour la signature) ne sont pas réemployés, la PR 7 en réserve un nouveau dans la même liste. Une suite inconnue est refusée, une suite ancienne reste lisible jusqu'au rechiffrement. Le chiffrement au repos est symétrique (AES-256) : l'hybride ne sert que pour les échanges. **Destinations, groupes et comptes sont authentifiés avec le secret** (une étiquette sous une clé dérivée) : modifier une destination dans la base, sans la clé, rend la fiche inutilisable (`VLT-E009`).

### 9. Journal du coffre

- **Chaîne propre**, au format de l'ADR-0012 (`ostena-audit`), avec sa clé de signature et son identifiant. Depuis le jalon M5, têtes en double signature (ECDSA P-256 et ML-DSA-65, [ADR-0044](0044-signatures-durables-hybrides.md)) ; un coffre créé avant garde sa clé P-256 jusqu'à `ostena vault audit upgrade-key`.
- La mécanique d'écriture en base est aujourd'hui dans `ostena-core` ; la PR 7 extrait ce qui est commun plutôt que de le recopier.
- `secret.released` est **accordant** : pas d'écriture, pas de libération. Il porte jti, agent, groupe, secret, version, session et chemin (direct ou relayé), jamais le secret ni son empreinte.
- **Rapprochement** : `ostena audit reconcile <export du core> <export du coffre>`, hors ligne, exige que chaque libération corresponde à un grant et à une session du core, et signale les libérations sans session, les sessions sans libération et les destinations différentes. C'est ce que voit un auditeur quand un des deux côtés ment.
- L'export vers un SIEM par le coffre est reporté : en M4, export par fichier et têtes relevées par la procédure de l'audit.

**Mise en œuvre (PR 7b).** Tables `audit_record`, `audit_head` et `audit_signing_key` de la base du coffre, en ajout seul pour le service (droits et déclencheurs, comme au core). `ostena-audit::store` porte ce que le core et le coffre partagent : relecture du bout de la chaîne et contrôle d'un segment avant signature. Les requêtes SQL restent dans chaque crate.

**Mise en œuvre (PR 9a).** `ostena audit reconcile <core> <coffre> --core-key … --vault-key …` vérifie d'abord les deux chaînes avec leurs clés : comparer des journaux falsifiables ne prouverait rien. Il rapproche ensuite `secret.released` et `access.session_opened` (champ `custody` = `vault`) par le jti.

| Code | Constat |
|---|---|
| 1 | chaîne non intacte ; libération sans session (`release_without_session`) ; deux libérations pour un grant (`released_twice`) ; agent, session de connexion, ressource ou compte différents (`other_binding`) ; destination hors de la fiche (`other_destination`) ; secret libéré pour un compte déclaré local (`undeclared`) |
| 2 | session sans libération (`session_without_release` : coffre injoignable, scellé, refus, ou session abandonnée) ; libération hors de la période de l'export du core (`release_out_of_range`) |
| 0 | les deux journaux concordent |

Une adresse d'un côté et un nom de l'autre ne se comparent pas hors ligne : ces lignes sont comptées à part (« non comparables »), sans changer le code. Limite : `access.session_opened` dit où le **core** a envoyé la session. Si le core écrit la bonne destination et en donne une autre à l'agent, c'est le refus de l'agent (`VLT-E008`) qui protège, pas le rapprochement.

*Clé de signature.* Une clé P-256, tirée au **premier descellement**, jamais remplacée. Sa moitié publique est en clair dans la base ; sa moitié privée est chiffrée sous la clé maîtresse, avec une liaison (type `0xff`) qu'aucune fiche ne peut porter, et ré-enveloppée dans la transaction de chaque rotation. Un fichier ou un credential à côté du service l'aurait rendue disponible coffre scellé, donc aussi à qui vole le disque : écarté.

*Coffre ouvert* : chaque enregistrement est couvert par une tête signée **dans la même transaction** ; une tête de battement est signée au moins chaque heure. *Coffre scellé* : la clé n'est pas en mémoire. Démarrage, parts données ou refusées, export et arrêt sont **enchaînés mais pas signés** ; la première tête après l'ouverture les couvre, après contrôle du segment. `vault.sealed` et `vault.stopped` d'un coffre ouvert partent sous une dernière tête : les clés maîtresses sont effacées d'abord, et une base muette ne retarde pas la fermeture de plus de 5 s.

*Classes.* Un acte **accordant** est écrit dans la transaction de son enregistrement : pas d'écriture, pas d'acte (`VLT-E028`). Un acte **protecteur** est fait quand même ; l'échec va au journal du service (`vault.journal_failed`, niveau erreur).

| Classe | Événements |
|---|---|
| Accordant | `vault.started` (sans lui, le service ne démarre pas), `vault.initialised`, `vault.unsealed` avec `audit.signing_started`, `vault.rekey_started`, `vault.rekey_confirmed`, `vault.master_rotated`, `vault.master_destroyed`, `vault.sheet_created`, `vault.version_added`, `vault.checked` (le résultat n'est pas rendu sans enregistrement), `vault.authority_created`, `vault.server_certified`, `vault.peer_invited`, `vault.peer_enrolled`, `vault.peer_confirmed`, `vault.grant_keys_changed`, `vault.peer_renewed`, `secret.released`, `audit.exported`, `audit.break_acknowledged` |
| Protecteur | `vault.share_given`, `vault.share_refused`, `vault.entry_erased`, `vault.rekey_cancelled`, `vault.sheet_disabled`, `vault.peer_refused`, `vault.peer_certificate_retired`, `vault.peer_revoked`, `secret.release_refused`, `vault.sealed`, `vault.stopped` |

**PR 10**, deux événements accordants : `vault.ssh_authority_created` (`fingerprint`, `p256_public`) et `vault.peer_addresses_set` (`addresses` ; vide : plus aucune). Pour SSH, `secret.released` porte aussi `serial`, `valid_until` et `fingerprint` (la clé certifiée).

**Remplacement de l'autorité SSH**, quatre événements accordants : `vault.ssh_authority_prepared`, `vault.ssh_access_checked`, `vault.ssh_authority_switched` (bascule et retour) et `vault.ssh_authority_destroyed` (retrait et abandon), avec l'empreinte de l'autorité.

**PR 11.** Accordants : `vault.rotation_set` (`method` ; `none` : retirée), `vault.rotation_ordered` (`reason` : `rotate`, `force`, `check`), `secret.rotation_prepared` (`next_version`, `reason`), `secret.rotation_started` (avant tout envoi), `secret.rotated`, `secret.rotation_checked`, `secret.versions_destroyed` (`versions`). Protecteurs : `secret.rotation_failed` (`code`, étape dans `reason`), `secret.rotation_incident`. Jamais le mot de passe ni son empreinte.

**PR 19.** Au coffre, accordants : `vault.checkout_set` et `secret.shown` (`checkout`, la demande ; la personne et `approvers`). Protecteur : `secret.show_refused`. Au core, accordants : `checkout.created`, `checkout.approval_added`, `checkout.approved`, `checkout.ordered` (avant que l'ordre parte) et `checkout.shown` (avant que l'enveloppe aille à la page) ; protecteurs : `checkout.denied`, `checkout.cancelled` ; au mieux : `checkout.refused`. Le champ `checkout` relie les deux chaînes ; `ostena audit reconcile` **ne le rapproche pas encore**. Une demande qui expire n'est pas journalisée.

L'acteur est `uid:<n>`, donné par le noyau, `vault` pour ce que le service fait seul, ou, par le réseau, le core ou l'agent authentifié, sinon l'adresse. Un jeton inconnu ne va qu'au journal du service : un inconnu ne remplit pas la chaîne. Une fiche est désignée par son identifiant, son compte, sa version et le SHA-256 de la fiche enregistrée (ressources, groupes, destinations) ; **jamais un secret, une part, ni l'empreinte de l'un d'eux**. Restent au seul journal du service : les demandes refusées pour leur forme ou l'état du coffre, les appelants refusés, et `ostena vault migrate` (la version du schéma est dans `vault.started`).

*Un seul écrivain.* Le service, seul sur sa base, se souvient du bout qu'il a écrit. Une base qui finit ailleurs, ou un segment incohérent, donne `VLT-E029` : plus aucun acte accordant, descellement compris, jusqu'à `ostena vault audit acknowledge-break --seq N`. La rupture reste visible pour tout vérificateur. Des tables vidées ne passent pas pour une installation neuve : le service refuse de démarrer si des têtes ou la clé de signature existent sans enregistrement.

*Lecture.* `ostena vault audit export`, `head` et `public-key` passent par le socket local. L'export consigne `audit.exported` **avant** de lire, et le contient. `ostena audit verify` le vérifie comme un export du core : code 0 si le coffre est ouvert, 2 (`AUD-W001`) s'il est scellé, parce que la fin n'est pas encore signée. Le silence d'un coffre fermé n'est pas `AUD-W003` ; `AUD-W004` reste signalé, car une chaîne tronquée jusqu'à une fermeture aurait la même forme.

*Limites.*

- Ce qui est écrit coffre scellé peut être retiré par l'administrateur de la base pendant un arrêt du service, sans trace, tant qu'aucune tête ne le couvre.
- Une chaîne tronquée **avec** ses têtes, ou une base entière restaurée, ne se voit qu'avec une tête gardée ailleurs (`AUD-E013`).
- Qui obtient la clé maîtresse et la base a la clé de signature : seules les têtes déjà relevées le contredisent. Le seul changement prévu est le passage à la double signature, une fois (ADR-0044) ; la remplacer après une compromission demanderait un nouveau coffre.
- Ni horodatage RFC 3161, ni époques ou purge : la chaîne du coffre ne fait que grandir.

### 10. Types de secrets et coexistence

| Type | Usage | Forme libérée |
|---|---|---|
| `password` | RDP, VNC, application web | le mot de passe |
| `ssh-certificate` | SSH vers une cible qui fait confiance à la CA SSH du coffre | un certificat de 5 min |
| `ssh-key` | SSH vers une cible qui ne connaît pas les certificats | **non retenu en M4** : la clé de l'agent (ADR-0010) reste pour ces cibles |

**Bascule compte par compte.** Les paramètres de session disent d'où vient le secret (`local`, le défaut, ou `vault`). Déplacer un compte : le déposer au coffre, basculer sa source au core, vérifier une session, puis supprimer le fichier sur les agents. **Aucun repli** du coffre vers le fichier local : un repli automatique rendrait le coffre contournable en le rendant injoignable. Le core pouvant mentir sur la source, la protection vient de la **suppression** du fichier local ; `ostena agent status` liste ceux qui restent.

**Mise en œuvre (PR 9a).** `ostena core account source <compte> vault --resource <ressource>` (colonne `target_account.secret_source`, migration 40, réversible tant qu'aucun compte n'est au coffre). L'événement `target_account.custody_set` est accordant. Le réglage vaut dès la session suivante ; les sessions ouvertes ne sont pas touchées. Depuis M5, une troisième source existe, `laps` ([ADR-0049](0049-acces-aux-parcs-windows-existants.md)) : le coffre n'y a aucun rôle.

- RDP et VNC : natif et navigateur. L'agent dont `[agent.vault]` manque refuse la session (`VLT-E012`) ; il ne cherche pas de fichier.
- **Application web** : `Basic`, en-tête et formulaire (PR 9b). `INV-E010`, qui les refusait en attendant, est retiré et ne sera pas réemployé.
- **SSH** : un certificat de la section 11, natif et navigateur (PR 10). La session ne revient jamais à la clé de l'agent.

### 11. Certificats SSH de 5 minutes

L'agent crée une clé P-256 par session, en mémoire, et envoie la clé publique avec le grant. Le coffre rend un certificat d'utilisateur signé par **sa** CA SSH : principal = compte cible, validité de 5 min (moins 60 s au début pour les horloges), option critique `source-address` = adresses de l'agent inscrites au coffre, extensions limitées aux fonctions du grant, identifiant de clé = jti. Un certificat ne sert qu'à ouvrir la connexion : la session continue après son expiration.

La cible n'a besoin que de `TrustedUserCAKeys` et, conseillé, d'`AuthorizedPrincipalsFile` : de la configuration, aucun agent. Cette CA est distincte de celle qui certifie les utilisateurs vers le bastion (ADR-0010). Le codec est celui d'`ostena_ssh::cert`, dont les bornes (extension unique admise) seront élargies pour ce seul type. Une clé volée sur un agent vaut 5 min, depuis ses adresses, pour un compte.

**Mise en œuvre (PR 10).** `ostena_ssh::target_cert` émet (coffre) et contrôle (agent) ; `ostena-vault` lie `ostena-ssh` sans `russh`. Migration 5 du coffre.

- *Autorité* : une clé P-256 créée au premier descellement de cette version, chiffrée sous la clé maîtresse et réemballée à chaque rotation, comme l'autorité des pairs dont elle est distincte. `ostena vault ssh-ca` donne la ligne pour `TrustedUserCAKeys`, **coffre ouvert seulement** : scellé, il ne saurait pas distinguer sa clé d'une autre mise dans sa base. Son remplacement est décrit plus bas.
- *Fiche* : type `ssh-certificate`, sans valeur ni version. Ses destinations portent toutes une clé hôte (`ssh-host-key=`), et les autres types n'en portent jamais. Un compte peut avoir une fiche de chaque type sur une même ressource.
- *Demande* : `release` gagne `session_key`, la clé publique et une signature par cette clé de toute la demande. Sans cette preuve, un agent pourrait faire certifier la clé d'un autre. La signature de l'agent couvre aussi la clé, sous un domaine distinct de celui des mots de passe : un relais ne peut ni l'ôter ni la changer.
- *Ordre* : les sept contrôles et l'usage unique de la section 5, sans changement. Un grant SSH sans clé, ou un autre grant avec une clé, est refusé.
- *Réponse* : le certificat voyage dans l'enveloppe de la section 6. Il n'est pas secret, mais l'enveloppe le lie aux destinations et à la demande. L'agent vérifie ensuite qu'il est pour sa clé, ce compte, ce grant, et rien de plus large.
- *Adresses de l'agent* : `ostena vault peer addresses <agent> <adresse…>`, 8 au plus, déclarées par l'administrateur du coffre. L'agent ne les choisit pas : compromis, il les élargirait. Sans adresse, refus `VLT-E033`, grant non dépensé. Elles survivent à un nouvel appairage, pas à une révocation.
- *Extensions* : `permit-port-forwarding`, `permit-agent-forwarding` et `permit-X11-forwarding` selon le grant ; `permit-pty` toujours, parce que le grant n'a pas de droit « terminal » ; jamais `permit-user-rc`. **Limite** : le transfert de fichiers n'a pas d'extension chez OpenSSH, l'agent seul le refuse.
- *Numéro de série* : 53 bits aléatoires, exacts dans un nombre JSON. `sshd` écrit `ID <jti> (serial <n>) CA …` ; `ostena audit reconcile --json` donne la même liste (`certificates`).
- *Moment* : le certificat est demandé avant de joindre la cible. Refusé, la cible n'est pas appelée.
- *Aucun repli* : une session d'un compte au coffre n'essaie jamais la clé permanente, même si la cible l'accepte encore. L'utilisateur voit `SSH-E025` et le code du coffre.
- *Retour en arrière* : la migration inverse détruit l'autorité. Une version antérieure voit les fiches SSH, et les agents dont les adresses sont déclarées, comme altérés.

**Remplacement de l'autorité.** Migration 9 du coffre ; commandes `ostena vault ssh-ca prepare`, `check`, `confirm`, `switch`, `revert`, `withdraw`, `cancel` et `status`.

- *Deux autorités, un état* : de la préparation au retrait, la base contient deux autorités, et une ligne d'état authentifiée sous la clé maîtresse dit laquelle signe. Une simple colonne aurait laissé qui écrit dans la base rappeler l'ancienne. `TrustedUserCAKeys` admet plusieurs lignes : les cibles font confiance aux deux entre-temps.
- *Accès* : une machine, par sa clé hôte, et un compte, tirés des fiches `ssh-certificate` et des fiches à rotation Linux. Chacun est confirmé pour chaque autorité, par une **connexion** du coffre (certificat à commande forcée, sans extension) ou, s'il ne joint pas la cible, par le **contenu du fichier** donné par l'administrateur. L'état dit lequel des deux.
- *Refus* (`VLT-E036`) : la bascule demande la confiance de chaque accès aux deux autorités, donc le retour est toujours possible ; le retour, à l'ancienne ; le retrait, à la nouvelle, l'empreinte de l'ancienne tapée, et plus aucun certificat de l'ancienne en cours de validité.
- *Une fiche altérée ne retient rien* : elle n'ouvre rien, et sinon une ligne abîmée dans la base suffirait à empêcher un remplacement d'urgence. `status` les compte.
- *Interruption* : chaque étape est une transaction avec son enregistrement au journal. L'autorité n'est plus gardée en mémoire mais relue à chaque emploi : une réponse perdue de la base ne peut pas laisser le service et la base en désaccord.
- *Retour en arrière de la version* : la migration inverse est refusée pendant un remplacement.
- *Limites* : la vérification ne rejoue pas la restriction `source-address` des agents. Une ligne entière d'une ancienne base reste authentique jusqu'à la rotation de la clé maîtresse, à lancer après une compromission. Retirer l'ancienne ligne des cibles reste à la charge de l'exploitant : le coffre ne le vérifie pas.

### 12. Rotation des mots de passe

**Le coffre joint lui-même les cibles** : contrôleurs de domaine en LDAPS, machines Linux en SSH. Passer par l'agent lui ferait connaître des mots de passe hors de toute session, ce que le critère 2 interdit. Le coffre applique `ostena-scope` (adresses déclarées, IP épinglée, plancher), et refuse les adresses du bastion par la règle d'infrastructure (`SCP-E016`). Conséquence : **une cible que le coffre ne peut pas joindre n'a pas de rotation automatique en M4** (zone isolée) ; sa fiche le dit.

- **Active Directory** : *réinitialisation* de `unicodePwd` en LDAPS par un compte dédié, à qui l'on délègue ce seul droit sur les unités d'organisation concernées. Le changement par le compte lui-même est écarté : l'âge minimal du mot de passe peut l'interdire après chaque session. Profil TLS des annuaires (ADR-0009, option `CFG-P021` comprise). `ostena-ldap` ne sait aujourd'hui que lire : la PR 11 y ajoute la seule opération `modify`, sans l'exposer au core.
- **Linux** : SSH avec un certificat de la section 11 pour un compte de rotation, et une commande unique et fixe autorisée par `sudo` ; le mot de passe passe par l'entrée standard. Les cibles SSH par certificat n'ont en général pas besoin de rotation.
- **Génération** : 24 caractères au moins par défaut, alphabet et longueur réglables par politique, aléa d'`ostena-crypto`.

**Quand.** Planifiée, à la demande, et **après la session** : quand la dernière session employant cette version est close. Le coffre n'appelant personne, c'est le core (ou l'agent) qui l'annonce. Cette annonce n'est pas une garantie : à défaut, la rotation a lieu à l'échéance maximale de la session libérée. On ne tourne pas sous une session active, sauf ordre explicite, donné au coffre lui-même : l'ordre d'un core attend toujours la fin des sessions ([ADR-0059](0059-coffre-dans-le-portail.md)).

**Machine à états**, chaque passage écrit et validé en base **avant** l'action suivante :

```text
stable(vN) ─ préparer ─> préparé(vN, vN+1 chiffré) ─ appliquer ─> appliqué ? ─ vérifier ─> stable(vN+1), vN archivé
                               └── arrêt, erreur ou réponse perdue ──> réconcilier
```

- Le nouveau mot de passe est chiffré et validé en base avant de partir vers la cible : aucune panne ne peut le perdre.
- **Réconcilier** : une tentative avec vN+1, puis une avec vN, sur le même serveur. L'un des deux marche : on conclut. Aucun : état `incident`, alerte, les deux versions gardées, plus aucune libération ni tentative automatique, pour ne pas verrouiller le compte.
- Un seul travail par compte (verrou de ligne). Pendant la rotation, une libération attend 5 s au plus, puis échoue (`VLT-E010`).
- **La dernière version valide n'est jamais supprimée** ; les anciennes sont détruites après une durée réglable (30 jours par défaut), utile après la restauration d'une cible.

**Mise en œuvre (PR 11).** Le moteur est dans `ostena-vault::rotation`, sans connexion ; les cibles sont jointes par le binaire (`vault_targets`), à travers `ostena-scope`.

| Étape écrite dans la fiche | Mot de passe valide | Libération | Au redémarrage |
|---|---|---|---|
| aucune | vN | vN | rien |
| `prepared` | vN | vN | vN+1, **le même**, est envoyé |
| `applying` | vN ou vN+1 | `VLT-E010` | essai de vN+1, puis de vN |
| `incident` | inconnu | `VLT-E010` | rien, jusqu'à un administrateur |

- L'étape est dans la **fiche authentifiée**. La table `rotation` n'en porte qu'une copie et les échéances : modifiée à la main, elle avance ou retarde un travail, elle ne change pas quel mot de passe est en service.
- **Une demande crue perdue peut encore arriver.** C'est pourquoi la cible qui garde vN ramène à `prepared` et non à « rien » : le même vN+1 est renvoyé jusqu'à la preuve. Entre-temps vN est libéré ; si la demande arrive à ce moment, une session peut échouer, aucun mot de passe n'est perdu.
- **La preuve décide, pas la réponse** : après chaque envoi, même annoncé réussi ou refusé, le coffre s'authentifie sur le même serveur avec vN+1, puis au besoin vN. Deux essais au plus par passage. Une réponse qui ne juge pas le mot de passe (compte verrouillé, expiré, serveur muet) ne conclut rien. En LDAP, seul le code 49 avec `data 52e`, ou sans précision, vaut « mot de passe faux ».
- **Attentes après échec** : 1, 5, 15, 60 puis 360 fois `retry_secs` (60 s) ; 1 puis 5 fois tant que le mot de passe valide n'est pas connu, car rien n'est libéré. Une rotation interrompue reprend après `retry_secs`.
- **Incident** : un ordre `run` refait un passage de deux essais ; `secret new-version` enregistre le mot de passe connu de l'administrateur et clôt l'incident. Rien d'autre n'en sort.
- **Écart** : une libération attend **1,5 s**, et non 5 s : l'agent n'attend que 2 s chaque essai (section 4).
- **Sessions actives** : chaque libération d'un mot de passe est notée avec sa fin la plus tardive (fin du grant, durée maximale de session, 60 s). La ligne disparaît quand le core annonce la fin, ou à cette échéance. L'ordre `--force` passe outre.
- **Active Directory** : la fiche `rotation-account` porte le compte qui réinitialise ; elle n'a ni ressource ni groupe, n'est jamais libérable, et sa seule destination est **le** contrôleur de domaine, par son nom et non celui du domaine : la preuve se fait sur le serveur qui a reçu le changement. Son propre mot de passe n'est pas tourné automatiquement.
- **Linux** : `sudo -n /usr/sbin/chpasswd`, imposé par le certificat lui-même (`force-command`, ni terminal ni redirection, 5 minutes). Le compte de rotation reste l'équivalent de root sur la machine : `chpasswd` change aussi le mot de passe de root. Le certificat n'a pas de `source-address`. La cible doit accepter les mots de passe en SSH **depuis le coffre**, sinon la rotation est refusée avant tout envoi : elle ne pourrait pas être prouvée.
- **Mots de passe** : 32 caractères par défaut, 24 à 127, tirage uniforme, toutes les classes présentes. Ponctuation sans `:`, guillemets ni barre oblique inverse.
- **Destruction** : une version est détruite `keep_days` après son remplacement, jamais celle en service, ni pendant une rotation non conclue. Elle vaut aussi pour les fiches sans rotation dès que `[vault.rotation]` est présent. Le service reçoit pour cela le droit `DELETE` sur `secret_version`.
- Les travaux se font **un par un**, sans verrou sur les clés ni sur la base pendant les échanges : le coffre se scelle et libère les autres comptes pendant ce temps.
- `ostena-ldap` ne compile l'écriture qu'avec son option `modify`, demandée par le binaire pour le coffre. Le binaire étant unique, le code est aussi présent sur un core, qui ne l'appelle pas.
- **Limites** : jamais essayé contre un vrai Active Directory, seulement contre l'annuaire de test du dépôt en LDAPS. Les copies internes de `russh` et de `rustls` ne sont pas effacées.

Un compte partagé par plusieurs ressources a **une** fiche. Un compte de service, employé par des tâches ou des services Windows, n'est pas tourné : le coffre ne connaît pas ces dépendances.

### 13. Consultation d'un mot de passe (PR 19)

Montrer un mot de passe à une personne, pour un usage hors du bastion : console d'un boîtier, machine coupée du réseau. Pendant ce temps, rien n'est enregistré et rien n'est limité : c'est l'exception, pas une autre façon d'ouvrir une session.

**Deux verrous, fermés par défaut**, tenus par deux administrateurs : `ostena vault checkout allow <fiche> --minutes N` au coffre (5 à 60 minutes, 15 par défaut), refusé pour une fiche sans rotation (une fiche non admise répond `VLT-E035`), et `[core.vault] checkout = true` au core.

**Le chemin.**

1. La personne demande, avec une raison et au besoin un ticket. Il lui faut **déjà** un droit sur ce compte en ce moment ; une interdiction, sur n'importe quel protocole, l'emporte. La demande ne donne aucun droit nouveau.
2. Une autre personne du rôle `policy` accepte, ou deux si l'exigence de l'ADR-0039 le dit pour cette ressource. Authentification de moins de 5 minutes pour demander et pour accepter, comme pour l'ADR-0039.
3. Dans l'heure, la personne affiche, une fois. Pour un compte local, l'authentification doit avoir moins de 2 minutes. Le core revérifie tout : droit, approbateurs toujours actifs et toujours du rôle.
4. La page tire une paire de clés P-256 à usage unique (WebCrypto, moitié privée non extractible). Le core signe un **ordre** qui nomme la demande, la personne, les approbateurs, la ressource, le compte et la clé de la page. Domaine de signature `ostena-checkout-v1`, distinct de celui des grants : l'un ne sert jamais pour l'autre. Il vaut 30 s ; le coffre en refuse un de plus de 60 s.
5. Le coffre vérifie l'ordre, le consomme (`VLT-E007` ensuite), écrit `secret.shown`, puis scelle le mot de passe **pour cette clé**. Le core relaie l'enveloppe sans pouvoir l'ouvrir.
6. La page l'affiche 60 s, puis l'efface. Rien dans l'adresse, l'historique ni le stockage ; le presse-papiers seulement par le bouton **Copier**, avec l'avertissement que le bastion ne le vide pas.
7. À l'échéance de la fiche, la rotation part, **même sous une session active**. Jusque-là, personne d'autre ne peut voir ce mot de passe (`VLT-E010`), et la rotation ne peut être ni retirée ni la fiche désactivée. Si la cible ne répond pas, les nouvelles tentatives suivent les attentes de la section 12.

**L'enveloppe du navigateur** (`ostena_crypto::browser_envelope`, suite `0x0002`) : ECDH P-256, HKDF-SHA-256, AES-256-GCM. Les données authentifiées portent la demande, la fiche, sa version et l'échéance. Le clair a une taille fixe de 512 octets : la longueur du mot de passe ne se voit pas.

**Écart à l'ADR-0009, accepté le 2026-12-24 par le responsable du projet, l'affichage restant désactivé par défaut : cette enveloppe est classique, pas hybride.** WebCrypto n'offre pas ML-KEM. L'ajouter en WebAssembly ferait entrer une implémentation non auditée, hors d'`ostena-crypto`, pour ce seul usage. L'écart est borné : les deux sauts (coffre vers core, core vers navigateur) sont déjà en TLS hybride, donc seul le core voit l'enveloppe ; le mot de passe est changé dans l'heure, si bien que la déchiffrer des années plus tard ne donne rien. **Sortie** : passer à P-256 + ML-KEM-768 quand les navigateurs l'offrent dans WebCrypto ; l'identifiant de suite est prévu pour cela.

**Ce que cela protège, et ce que cela ne protège pas.**

- Protégé : un core honnête mais observé. Ni sa mémoire, ni ses journaux, ni sa base, ni ses sauvegardes ne contiennent le mot de passe.
- **Pas protégé : un core compromis.** Il sert le code de la page et signe les ordres : il peut donc se faire montrer un mot de passe. Ce qui le borne est au coffre : les seules fiches admises, `shown_per_hour` (20 par défaut), un affichage à la fois par compte, la rotation, et `secret.shown` dans un journal qu'il ne contrôle pas. N'admettez la consultation que pour les comptes qui en ont besoin.
- L'enveloppe ne prouve pas à la page qu'elle vient du coffre : un core compromis peut montrer une fausse valeur. Il n'y apprend rien.
- Une chaîne JavaScript ne s'efface pas à la demande : le mot de passe reste dans la mémoire du navigateur jusqu'au ramasse-miettes.

**Écarté.** Le mot de passe en clair dans le core le temps de l'affichage, prévu à l'origine pour le portail : le core n'a pas à le connaître. La commande `ostena vault-checkout` sur le poste, prévue par défaut : elle est **reportée**. Elle seule ôterait au core le contrôle du code qui ouvre l'enveloppe.

**Une réponse perdue** après l'acte du coffre laisse la demande acceptée au core et consommée au coffre : l'essai suivant donne `VLT-E007`, et le mot de passe change quand même. Refaire une demande.

**Codes du core.**

| Code | Signification |
|---|---|
| `CKO-E001` | affichage non activé sur ce bastion |
| `CKO-E002` | compte ou ressource inconnu |
| `CKO-E003`, `CKO-E004` | interdiction ; aucun droit en ce moment |
| `CKO-E005` | secret hors du coffre |
| `CKO-E006`, `CKO-E007` | demande déjà ouverte pour ce compte ; trop de demandes ouvertes (10) |
| `CKO-E008` à `CKO-E011` | ticket mal formé, exigé, refusé par l'outil, outil muet |
| `CKO-E012` | demande inconnue |
| `CKO-E013`, `CKO-E014` | sa propre demande ; pas du rôle `policy` |
| `CKO-E015` à `CKO-E017` | déjà décidée ou expirée ; refus sans motif ; déjà acceptée par cette personne |
| `CKO-E018`, `CKO-E019` | pas utilisable (non acceptée, expirée, déjà servie) ; accords qui ne valent plus |
| `CKO-E020` | clé de la page refusée |
| `CKO-E021`, `CKO-E022` | coffre injoignable ou réponse invalide ; décision d'accès indisponible |
| `CKO-E023` | un superviseur doit suivre les sessions de ce compte (ADR-0045, section 7) : son mot de passe ne s'affiche pas |
| `CKO-E024` | accès fermé depuis ce réseau (ADR-0064) |

### 14. Indisponibilité, latence, sauvegarde

- **Échec fermé.** Coffre injoignable, scellé ou en refus : la session qui en dépend ne s'ouvre pas, avec un code lisible. Les **sessions ouvertes continuent** et les comptes restés locaux ne sont pas touchés. Aucun cache de secours.
- **Un seul coffre actif en M4**, avec une restauration documentée. Un second nœud est reporté : l'usage unique des jti exige une base commune. C'est une dépendance nouvelle pour l'ouverture des sessions, à dire à l'exploitant.
- **Latence** : rien sur le chemin d'une session établie. Objectif à l'ouverture, à mesurer dans la PR 9 : 20 ms au p99 en réseau local sur une connexion déjà ouverte, 5 ms de plus par le relais, délai de 2 s avant échec. À comparer au budget de 5 s.
  **Mesuré (PR 9a)**, demande de l'agent jusqu'au secret déchiffré, binaires réels en version **de débogage**, sur une seule machine partagée, 100 sessions VNC par chemin :

  | Chemin | p50 | p99 | max |
  |---|---|---|---|
  | direct, série 1 | 4,95 ms | 7,00 ms | 7,05 ms |
  | par le core, série 1 | 7,33 ms | 13,18 ms | 14,73 ms |
  | direct, série 2 | 6,03 ms | 8,85 ms | 10,75 ms |
  | par le core, série 2 | 8,85 ms | 11,94 ms | 12,10 ms |

  L'objectif de 20 ms est tenu sur les deux chemins. Le relais ajoute 2,4 à 2,8 ms à la médiane, et 3,1 à 6,2 ms au p99 : les 5 ms visés ont été dépassés une fois sur deux. À mesurer de nouveau en version optimisée, sur un vrai réseau, au laboratoire.
  **Mesuré (PR 10)**, de la création de la clé de session au certificat contrôlé, dans les mêmes conditions, 100 sessions par ligne, vers un vrai `sshd` :

  | Chemin | p50 | p99 | max |
  |---|---|---|---|
  | direct, natif | 6,75 ms | 9,60 ms | 9,93 ms |
  | direct, portail | 6,64 ms | 8,24 ms | 9,19 ms |
  | par le core, natif | 9,22 ms | 11,01 ms | 11,28 ms |
  | par le core, portail | 8,98 ms | 13,53 ms | 14,22 ms |

  L'objectif de 20 ms est tenu. Le relais ajoute 2,3 à 2,5 ms à la médiane, 1,4 à 5,3 ms au p99. Une autre série, sur une machine plus chargée, a atteint 18,4 ms au p99 par le core.
  **Mesuré (PR 9b)**, demande de l'agent jusqu'au secret déchiffré, mêmes conditions, 50 sessions web par chemin (le p99 est donc le maximum) :

  | Chemin | p50 | p99 | max |
  |---|---|---|---|
  | direct | 6,57 ms | 11,75 ms | 11,75 ms |
  | par le core | 8,65 ms | 30,00 ms | 30,00 ms |

  **L'objectif de 20 ms n'est pas tenu au p99 par le core dans cette série**, sur une machine chargée par d'autres compilations. À reprendre au laboratoire.
- **Sauvegarde** (ADR-0043) : la base est chiffrée par construction, et inutile sans trois parts. **Restaurer une base ancienne** ramène d'anciens mots de passe et oublie des jti consommés : au premier descellement après une restauration, le coffre pose une barrière (tout grant émis avant est refusé, comme la réparation de l'anti-rejeu, ADR-0004) et réconcilie chaque compte avant de le libérer.
  **Écart (PR 11)** : le coffre ne reconnaît pas une base restaurée, il ne réconcilie donc pas de lui-même. L'exploitant lance `ostena vault rotation check --all` : chaque mot de passe est essayé une fois, un refus devient un incident. À étudier avec la PR 20.

### 15. Configuration et codes réservés

- Coffre : `[vault]` (écoute explicite, base, `state_dir`), `[vault.unseal]`, `[vault.limits]`, `[vault.rotation]`, `[vault.scope]`. Agent : `[agent.vault]` (adresse, empreinte de l'autorité, `via`). Core : `[core.vault]`. Le coffre se déclare aussi dans `[[agent.infrastructure]]`.
- Une section n'est admise que dans la version qui la lit : après la PR 9a, `[vault]` connaît `control_socket`, `listen`, `state_dir`, `[vault.database]` et `[vault.limits]` ; `[core.vault]` et `[agent.vault]`, `address` et `authority_fingerprint` (et `state_dir` pour le core, `via` pour l'agent : `direct`, le défaut, ou `core`, qui se passe d'`address`). Le reste est refusé comme champ inconnu. Sans `listen`, le coffre n'a aucune face réseau ; toutes les interfaces (`0.0.0.0`, `::`) sont refusées.
- PR 11 : `[vault.rotation]` (`directory_ca`, `directory_tls_min_version`, `keep_days`, `retry_secs`, `timeout_secs`) allume la rotation ; `[vault.scope]`, au format des politiques de groupe, dit ce que le coffre peut joindre, et doit déclarer les adresses du core (`[[vault.scope.infrastructure]]`). Sans `[vault.rotation]`, le coffre ne joint personne.
- PR 19 : `[vault.limits] shown_per_hour` (20) et `[core.vault] checkout` (`false`).
- `CFG-V028` : cohérence de ces sections. `CFG-P037` : coffre et autre rôle sur la même machine (PR 7a : dans le même fichier de configuration ; la détection sur la machine vient avec les paquets, PR 20). `CFG-P038` : descellement par TPM sans dérogation valide.

| Code | Signification |
|---|---|
| `VLT-E001` | coffre scellé |
| `VLT-E002` | pair inconnu ou révoqué |
| `VLT-E003` | groupe du grant différent de celui de l'agent |
| `VLT-E004` | compte ou session différents de ceux du grant |
| `VLT-E005` | aucun secret libérable pour ce compte et ce groupe |
| `VLT-E006` | plafond de libérations atteint |
| `VLT-E007` | grant déjà consommé au coffre |
| `VLT-E008` | destination de la session différente de celle du secret |
| `VLT-E009` | fiche ou chiffré altéré |
| `VLT-E010` | compte en rotation ou en incident |
| `VLT-E011` | jeton d'appairage refusé |
| `VLT-E012` | coffre injoignable ou réponse invalide |
| `VLT-E013` | base PostgreSQL du coffre injoignable ou requête en échec |
| `VLT-E014` | serveur PostgreSQL refusé (version, authentification autre que `peer`) |
| `VLT-E015` | schéma de la base absent, en retard ou modifié |
| `VLT-E016` | rôles de la base absents ou trop puissants |
| `VLT-E017` | coffre non initialisé |
| `VLT-E018` | coffre déjà initialisé |
| `VLT-E019` | part mal recopiée, d'un autre usage ou déjà donnée |
| `VLT-E020` | parts bien formées qui n'ouvrent pas ce coffre |
| `VLT-E021` | demande hors bornes ou impossible dans cet état |
| `VLT-E022` | fiche inconnue |
| `VLT-E023` | compte déjà couvert par une autre fiche |
| `VLT-E024` | retiré (mode production refusé sans journal scellé, PR 7a seulement) ; jamais réemployé |
| `VLT-E025` | canal de commande local |
| `VLT-E026` | machine ou environnement inadapté (espace d'échange actif, second service sur la même base) |
| `VLT-E027` | échec cryptographique |
| `VLT-E028` | acte refusé : son enregistrement au journal du coffre a échoué |
| `VLT-E029` | journal du coffre rompu : la base ne contient plus ce que le coffre y a écrit |
| `VLT-E030` | identité du core ou de l'agent au coffre absente, déjà là, illisible ou impossible à écrire |
| `VLT-E031` | aucun pair de cet identifiant |
| `VLT-E032` | certificat de l'écouteur impossible à émettre ou à écrire |
| `VLT-E033` | aucune adresse déclarée pour cet agent : pas de certificat SSH |
| `VLT-E034` | cible d'une rotation injoignable, muette, ou qui garde l'ancien mot de passe |
| `VLT-E035` | consultation de ce mot de passe non admise au coffre |
| `VLT-E036` | étape du remplacement de l'autorité SSH refusée : elle fermerait un accès |

L'utilisateur ne voit que « accès au secret impossible » et le code ; le détail va dans les deux journaux.

**Limite (PR 9b)** : pour une application web, l'utilisateur ne voit **pas** le code. Le core a déjà donné l'URL de lancement quand l'agent interroge le coffre ; la session se ferme et la page dit que la passerelle n'a pas pu ouvrir l'application (`APP-E007`, depuis le 2026-12-27 ; auparavant `APP-E002`, qui accusait à tort le code de lancement). Le code `VLT` est dans le journal de l'agent.

### 16. Tests des critères de sortie

| Critère du plan M4 | Preuve attendue |
|---|---|
| Ajout sans interruption | laboratoire : une session SSH et une session RDP restent ouvertes pendant l'installation, l'appairage et la bascule d'un compte |
| Quatre refus | un test par refus (`VLT-E002`, `E003`, `E004`, `E007`), direct et relayé, avec vérification qu'aucun secret ne sort |
| Aucune connexion vers le bastion | pare-feu du laboratoire en journalisation et blocage : zéro paquet initié |
| Passerelle compromise | root sur l'agent, trois sessions ouvertes parmi dix comptes : recherche des secrets en mémoire et sur disque, demandes forgées ; seuls les trois sont exposables |
| Core compromis | grant signé vers une machine d'attaque : `VLT-E008`, mot de passe jamais envoyé ; relais espionné : enveloppe illisible |
| Rotation | arrêt brutal injecté à chaque transition, réponse perdue, cible injoignable : jamais de mot de passe perdu, jamais plus de deux essais |

S'y ajoutent les tests de propriétés de la machine à états, la fuzz du protocole et des formats au repos, et la restauration.

**Fait (PR 11)**, critère « Rotation » : `ostena-cli/tests/vault_rotation.rs` tue le vrai binaire (SIGKILL) à sept moments d'une rotation Active Directory (avant et après chaque écriture, demande reçue, faite sans réponse, preuve en cours) et à deux moments d'une rotation Linux (vrais `sshd`, `sudo` et `chpasswd`) ; il reprend seul et le mot de passe en service est essayé. `ostena-vault/tests/rotation.rs` coupe et fait échouer 250 passages au hasard contre une cible en mémoire.

**Fait (remplacement de l'autorité SSH)** : `ostena-cli/tests/vault_ssh_ca.rs` remplace l'autorité sous une session ouverte du début à la fin, avec deux vrais `sshd`, et tue le coffre (SIGKILL) pendant la préparation, la bascule et le retrait, puis après chacun ; à chaque étape une session s'ouvre et `sshd` dit quelle autorité a signé.

### 17. Découpage

| PR | Reprend |
|---|---|
| 2 | enveloppe, signature hybride, identifiants de suite |
| 7 | sections 2, 7, 8, 9 : crate, base, descellement, fiches, journal, CLI |
| 8 | sections 3, 4 : appairage, protocole, révocation |
| 9 | sections 5, 6, 10, 14 : libération, relais, destinations, bascule, mesures |
| 10 | section 11 |
| 11 | section 12 |
| 19 | section 13 |
| 20 | paquet, bundle, guide, ajout à un nœud en service ; `CFG-P037` |

La PR 7 est scindée : 7a (sections 2, 7 et 8 : descellement, format, base, fiches du type `password` et CLI) et 7b (section 9 : journal, et levée du refus du mode production). La PR 9 aussi : RDP et VNC d'abord, web ensuite. La PR 8 est faite en une fois ; le relais (`via = "core"`) et l'emploi de la clé d'enveloppe sont venus avec la PR 9a.

**Après la PR 9a**, restaient : à la PR 9b, les applications web et la levée d'`INV-E010` (fait) ; à la PR 10, SSH (fait) ; à la PR 11, `VLT-E010` et l'annonce de fin de session (fait) ; à la PR 20 et au laboratoire, les preuves « ajout sans interruption », « aucune connexion vers le bastion » et « passerelle compromise » de la section 16.

## Conséquences

- Un agent volé ou compromis ne livre plus tous les secrets de son groupe, mais ceux dont il se sert. Tant que des fichiers locaux subsistent, ce gain n'existe pas pour ces comptes.
- La compromission du core reste grave : elle ouvre des sessions. Elle ne donne plus de mot de passe, et laisse une trace dans un second journal qu'elle ne contrôle pas.
- L'exploitant gagne une machine à tenir, cinq dépositaires, et une dépendance à l'ouverture des sessions. Après une coupure de courant, il faut trois personnes, ou accepter le compromis du TPM.
- L'administrateur du coffre saisit les destinations une seconde fois. C'est voulu : les reprendre du core sans contrôle annulerait la protection de la section 5. Le core peut fournir une proposition, que l'administrateur valide.
- Les certificats SSH demandent une ligne de configuration sur chaque cible ; les autres gardent la clé de l'agent.
- Une cible fait confiance à l'autorité SSH du coffre pour **tous** ses comptes, sauf si `AuthorizedPrincipalsFile` la borne. Un coffre compromis ouvre donc ces cibles.
- CLAUDE.md et l'ADR-0009 ne changent pas ; `ostena-crypto::sealed` devient paramétrable, `ostena-ldap` gagne une écriture, `ostena_ssh::cert` un type de certificat, et la chaîne d'audit une couche commune.

**Limites connues.**

- Root sur le coffre descellé lit tout.
- Un mot de passe sans rotation, une fois libéré à un agent compromis, reste connu de l'attaquant jusqu'à ce qu'on le change.
- Un ticket Kerberos obtenu avec un secret survit à sa rotation jusqu'à son expiration (10 h au plus dans le cache de l'agent, ADR-0019). Active Directory peut aussi accepter l'ancien mot de passe en NTLM pendant un temps réglable après un changement.
- Pas de rotation en zone isolée, pour les équipements réseau, les bases de données ni les comptes de service ; pas de haute disponibilité du coffre ; pas de module matériel.
- Une ligne **entière** du registre des pairs, ou toute la base, remise dans un état antérieur est authentique : un pair révoqué redeviendrait valable. Même limite que la section 8, mêmes réponses.
- Chaque nœud d'une paire de cores (ADR-0041) a sa propre identité au coffre. Un nœud en attente ne peut pas s'appairer (sa base est en lecture seule) : l'appairer après sa première promotion.
- Certificats mTLS classiques (P-256) : l'authentification n'est pas post-quantique, la confidentialité l'est (ADR-0009, risque accepté).

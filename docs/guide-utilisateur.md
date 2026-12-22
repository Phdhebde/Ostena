# Guide de l'utilisateur

Ce guide s'adresse aux administrateurs qui passent par le bastion Ostena pour joindre leurs ressources : serveurs Linux et Windows, bureaux VNC, consoles web. Il décrit le portail web, les clients natifs (SSH, RDP, VNC) et les messages d'erreur les plus courants.

L'installation et le réglage du bastion relèvent de l'exploitation : voir [docs/exploitation](exploitation/). Les choix techniques sont dans les [ADR](adr/README.md).

## 1. Principes

- **Vous ne recevez jamais le mot de passe d'une ressource.** Le bastion décide, puis il vous remet un **grant** : un jeton signé, à **usage unique**, valable **60 secondes**, qui porte l'autorisation et jamais le secret. La passerelle du groupe de ressources (l'agent) ouvre ensuite la session vers la cible avec ses propres secrets.
- **Chaque session est tracée.** Ce que montre le terminal ou l'écran est enregistré, chiffré au repos et scellé dans la chaîne d'audit. Ce qui est enregistré et pour combien de temps est indiqué par la mention d'information, sur la page de connexion du portail et avant chaque connexion SSH.
- **Les droits sont limités dans le temps.** Un droit a une date de fin. Il peut aussi avoir une fenêtre horaire, par exemple les jours ouvrés de 8 h à 18 h. La session est coupée à la fin du droit ou de la fenêtre, avec un avertissement 15 secondes avant pour SSH.
- **Le bastion décide à chaque connexion.** Un alias, un fichier `.rdp` ou un onglet resté ouvert ne donne aucun accès : un droit retiré coupe aussi les sessions déjà ouvertes, en 30 secondes au plus.

Dans ce guide, *ressource* désigne une machine ou une application inscrite dans l'inventaire, et *compte* l'un de ses comptes (`root`, `CORP\adm`…). L'adresse `bastion.exemple.local` est un exemple : votre administrateur vous donne la vraie.

## 2. Le portail

### 2.1 Connexion

Ouvrez l'adresse du portail dans un navigateur récent. La page **Connexion au bastion** propose, selon le réglage de votre organisation :

- **Identifiant**, **Mot de passe** et **Code à usage unique** : les six chiffres affichés par votre application d'authentification (TOTP). L'heure de votre téléphone doit être juste, à 30 secondes près.
- **Se connecter avec une clé de sécurité** (FIDO2), si vous en avez enregistré une (section 2.7).
- **Ou connectez-vous avec :** une source d'identité de votre organisation (fournisseur OIDC ou SAML). Au retour, l'écran **Second facteur** demande un code à usage unique ou votre clé de sécurité, sauf si la source atteste déjà d'une authentification à plusieurs facteurs que le bastion admet.
- **Session Windows (Kerberos).** Sur un poste du domaine dont le navigateur est configuré pour le portail, votre ticket Kerberos remplace l'identifiant et le mot de passe. Le second facteur reste demandé.

Le menu **Préférences d'affichage** règle la langue (français ou anglais) et le thème (système, clair ou sombre). **Se déconnecter** ferme la session du portail. Une session inactive expire d'elle-même.

Certaines actions qui accordent des droits (approuver une demande, autoriser un poste) demandent une authentification de **moins de 5 minutes**. Le portail affiche alors **Confirmer votre identité** : saisissez de nouveau un code, utilisez votre clé, ou repassez par votre source d'identité.

### 2.2 Catalogue

La page **Catalogue** liste les comptes que vous pouvez ouvrir **maintenant**, avec leur date de fin (**Autorisé jusqu'au**). Le champ **Filtrer** accepte un nom de ressource ou de compte (`root@srv`). La liste est limitée aux 500 premiers comptes : affinez le filtre si le portail vous le signale.

Pour chaque compte, la colonne **Accès** propose un bouton par protocole :

| Bouton | Effet |
|---|---|
| **Terminal SSH** | ouvre un terminal dans la page (section 2.3) |
| **Bureau RDP** | ouvre un bureau Windows dans la page (section 2.4) |
| **RDP direct**, **Fichier .rdp** | préparent une connexion avec votre client RDP habituel (sections 3.2 et 3.3) |
| **Bureau VNC** | ouvre un bureau VNC dans la page (section 2.5) |
| **Application web** | ouvre la console web dans un nouvel onglet (section 2.6) |
| *SSH : client natif* | l'accès n'est servi qu'à votre client SSH (section 3.1) |
| *… : hors fenêtre*, **Demander** | l'accès existe mais sa fenêtre horaire est fermée : faites une demande (section 2.8) |

**Mode lecteur d'écran du terminal** rend le terminal lisible par un lecteur d'écran.

### 2.3 Terminal SSH

**Terminal SSH** ouvre le terminal dans la page. La session dure au plus la durée maximale de votre droit, bornée par la fin de sa fenêtre horaire. Avant une coupure annoncée, un avertissement s'affiche dans le terminal.

Le copier-coller suit les habitudes du navigateur. Les transferts de fichiers, redirections de ports et d'agent ne sont pas proposés dans le portail : passez par votre client SSH (section 3.1) si votre droit les inclut.

### 2.4 Bureau RDP

**Bureau RDP** ouvre le bureau Windows dans un canevas à la taille de la fenêtre. La passerelle s'authentifie auprès du serveur cible pour vous : aucun mot de passe n'est demandé. Le presse-papiers suit les fonctions de votre droit.

### 2.5 Bureau VNC

**Bureau VNC** ouvre l'écran de la cible à sa taille : la cible impose sa résolution. Le bureau est partagé : les autres spectateurs de la cible ne sont pas déconnectés. **Ctrl+Alt+Maj+F12** rend le clavier au portail. Le presse-papiers n'est pas encore proposé pour VNC.

### 2.6 Application web

**Application web** ouvre la console dans un nouvel onglet. Si le navigateur bloque l'onglet, le portail affiche un lien **ouvrir l'application**, valable une minute et une seule fois.

La console est servie par la passerelle, qui garde les cookies de l'application : ils n'atteignent jamais votre navigateur. Conséquences visibles :

- une redirection vers un site hors de la liste de l'application est bloquée (erreur `502`, code `WPX-E004`) ;
- une application déclarée **en lecture seule** refuse toute modification (`403`, `WPX-E003`) ;
- une console qui lit un cookie en JavaScript peut ne pas fonctionner : signalez-le à l'exploitation.

Chaque requête est journalisée, sans corps, valeur d'en-tête ni paramètre d'URL. Le journal se lit dans **Mes sessions**, bouton **Journal**.

### 2.7 Postes et clés de sécurité

**Autoriser un poste** sert à `ostena login --device` (section 3.1) : saisissez le code affiché par votre terminal (`BCDF-GHJK`), puis **Vérifier**. Le portail montre l'adresse du poste et l'**empreinte de la clé**.

> Approuvez seulement si l'empreinte est celle qu'affiche votre terminal. N'approuvez jamais un code que vous n'avez pas demandé : le poste qui l'affiche ouvrirait une session en votre nom.

**Clés de sécurité** enregistre une clé FIDO2 (**Enregistrer une clé**, avec un nom de 1 à 64 caractères) ou en retire une. La clé remplace le code à usage unique à la connexion. Le code reste valable : gardez votre application d'authentification en secours.

### 2.8 Demandes d'accès et approbation

Un accès **hors de sa fenêtre horaire**, ou que vos droits ne couvrent pas, se demande. Depuis le catalogue (**Demander**) ou la page **Mes demandes**, **Nouvelle demande** :

- **Durée demandée** : de 15 minutes à 12 heures ;
- **Début (facultatif)** : vide pour « dès l'approbation », sinon au plus 7 jours à l'avance ;
- **Motif** : de 10 à 500 caractères, obligatoire. Il est conservé et transmis à l'approbateur.

La demande est **En attente**, puis **Approuvée**, **Refusée**, **Expirée** (sans décision au bout d'une heure par défaut) ou **Annulée** (bouton **Annuler** tant qu'elle attend). Un bandeau vous prévient de la décision, sans courriel. Vous ne pouvez avoir qu'une demande en attente par compte et par protocole, et 20 au plus en tout.

Une demande ne lève jamais une **interdiction** : si une règle vous interdit l'accès, la demande est refusée d'emblée (`APR-E003`).

**Approbations** (rôle `policy` seulement) liste les demandes en attente des autres utilisateurs, avec leur motif et leur nature (hors fenêtre ou hors droit). **Approuver** crée une autorisation temporaire pour la période demandée ; **Refuser** exige un motif. Personne ne décide de sa propre demande. Un badge du menu indique le nombre de demandes en attente.

Une fois approuvé, l'accès apparaît dans le catalogue. La session est coupée à la fin de la période accordée.

### 2.9 Mes sessions et rejeu

**Mes sessions** liste vos dernières sessions, par le portail (**Portail**) ou par un client natif (**Client natif**) : ouverture, compte, protocole, état (**Ouverte**, ou **Fermée le … :** et la raison) et enregistrement :

| Enregistrement | Signification |
|---|---|
| **En cours** | la session est ouverte |
| **Scellé** | enregistrement complet, scellé dans la chaîne d'audit |
| **Incomplet** | la session a été coupée (passerelle arrêtée, lien perdu) : on rejoue ce qui a été écrit |
| **Aucun** | rien n'a été enregistré |

**Rejouer** ouvre le lecteur :

- **SSH** : le terminal enregistré, avec la commande lancée s'il y en a une et la liste des **Marqueurs** posés pendant la session ;
- **RDP et VNC** : l'écran enregistré ;
- **Application web** : bouton **Journal**, la liste des requêtes relayées ou refusées.

Commandes : **Lecture**, **Pause**, **Recommencer** et **Vitesse** (1×, 2×, 4×, 8×). Le lecteur lit l'enregistrement par morceaux de 4 Mio, au fil de la lecture : un enregistrement de plusieurs gigaoctets se rejoue sans charger tout le fichier dans le navigateur. L'empreinte de l'enregistrement est comparée à son sceau avant la première image ; un enregistrement modifié est refusé (`WEB-E012`).

**Sessions (audit)** (rôle `audit` seulement) liste les sessions de **tous** les utilisateurs, avec un filtre par utilisateur, compte ou ressource. Rejouer la session d'une autre personne demande un **motif** de 10 à 256 caractères (référence d'incident, de demande ou de contrôle). Le motif est écrit en clair dans le journal d'audit, comme chaque rejeu.

## 3. Clients natifs

Les clients natifs sont ceux que vous utilisez déjà : OpenSSH, le client Bureau à distance de Windows (`mstsc`), un client VNC qui sait VeNCrypt. Aucun module n'est à installer, à part le binaire `ostena` pour SSH.

### 3.1 SSH par certificats

Le bastion n'accepte pas de mot de passe ni de clé nue en SSH : seulement un **certificat OpenSSH** de 8 heures au plus, que `ostena login` obtient pour vous. Le détail (fichiers, options, erreurs) est dans [connexion-administrateur.md](exploitation/connexion-administrateur.md). En bref :

```bash
# Première fois : adresse du core, racine remise par l'administrateur (vérifiez son empreinte).
ostena login --core core.exemple.local:8445 --root root.pem --user jdupont --install-include
# Ensuite :
ostena login              # mot de passe puis code à usage unique
ostena login --device     # sans mot de passe dans le terminal : confirmez dans le portail (section 2.7)
```

La connexion désigne le compte et la ressource avant le nom du bastion :

```bash
ssh root@srv-lab01@bastion.exemple.local
scp fichier root@srv-lab01@bastion.exemple.local:/tmp/
ssh 'CORP\adm@win-lab01'@bastion.exemple.local   # compte avec un caractère spécial : guillemets
```

`ostena config ssh` écrit des alias pour les accès que vous détenez : `ssh srv-lab01`, ou `ssh postgres.db01` quand la ressource a plusieurs comptes. Relancez-la quand vos droits changent.

Les transferts (`scp`, `sftp`), les redirections de ports (`-L`, `-R`), d'agent (`-A`) et X11 (`-X`) ne passent que si votre droit porte la fonction correspondante. Sinon, la demande est refusée et la session continue.

`ostena logout` révoque la session sur le bastion, ce qui coupe les sessions SSH qui en dépendent, puis efface la clé et le certificat du poste.

### 3.2 RDP natif : `compte#cible` et grant

La passerelle Windows peut écouter en RDP (port 3389, ou un autre port donné par l'exploitation). Votre client s'y connecte avec un nom d'utilisateur `compte#ressource` et, comme mot de passe, un grant.

1. Dans le catalogue, cliquez **RDP direct** sur le compte voulu. Le portail affiche le **Nom d'utilisateur** (`CORP\adm#win-lab01`) et le **Mot de passe à usage unique**, avec un bouton **Copier** et son heure de fin.
2. Dans votre client RDP, connectez-vous à la passerelle (`passerelle.exemple.local`, ou `passerelle.exemple.local:port`), avec ce nom et ce mot de passe, **dans les 60 secondes**.

Le grant ne sert qu'une fois : une reconnexion demande un nouveau grant. L'authentification au niveau du réseau (NLA) est obligatoire. Les modes Restricted Admin, Remote Credential Guard et la reconnexion automatique sont refusés (`RDP-E031`). Le certificat de la passerelle est émis par la racine du bastion, que votre poste doit connaître (déploiement par stratégie de groupe ou Intune).

### 3.3 Fichier `.rdp` signé

**Fichier .rdp** télécharge un fichier signé par le bastion, à usage unique. Ouvrez-le avec votre client RDP avant l'heure indiquée :

- **par la passerelle RD Gateway** (réglage le plus courant) : le fichier contient le jeton, aucun mot de passe n'est à saisir ;
- **en mode direct** : le fichier vise la porte `compte#ressource` de la section 3.2 ; collez le mot de passe à usage unique affiché par le portail quand le client le demande.

Le client vérifie la signature du fichier et le certificat de la passerelle : n'acceptez pas un avertissement sur un fichier ou un certificat inconnu, prévenez l'exploitation. Sans réglage des fichiers `.rdp` côté bastion, le bouton répond `ACC-E011`.

### 3.4 RD Gateway

La RD Gateway de la passerelle Windows (port 443) transporte RDP dans HTTPS, ce qui traverse les pare-feux qui ne laissent passer que le web. Elle se règle par le fichier `.rdp` de la section 3.3 : vous n'avez rien à configurer. La passerelle n'accepte que le jeton du fichier (ou, si l'exploitation l'a activé, le grant en mot de passe sur TLS) ; l'authentification NTLM de la passerelle et le transport UDP sont refusés. Le nom de serveur demandé doit être celui de la ressource du jeton (`TSG-E005`).

### 3.5 VNC natif

La passerelle peut écouter en **RFB 3.8 avec VeNCrypt** (TLS 1.3, sous-type *X509Plain*). Votre client VNC doit savoir VeNCrypt et faire confiance à la racine du bastion ; les clients sans chiffrement et l'authentification VNC classique par défi ne sont pas acceptés.

- **Nom d'utilisateur** : `ressource` ou `compte#ressource` ;
- **Mot de passe** : un grant VNC du canal natif, valable 60 secondes et une seule fois.

Le portail n'a pas encore de bouton pour ce grant : il s'obtient par l'API du portail (`POST /api/v1/access`, protocole `vnc`, canal `vnc-native`), voir la [référence OpenAPI](../crates/ostena-core/api/openapi.json). Le **Bureau VNC** du portail (section 2.5) reste le chemin le plus simple.

En cas de refus, le client affiche seulement « acces refuse » : la cause est dans le journal de la passerelle.

## 4. Messages d'erreur courants

Le bastion répond par un code court (`PRÉFIXE-Ennn`). Pour un refus d'accès, le portail ne donne qu'un libellé générique ; la cause précise va dans la chaîne d'audit, où l'exploitation la retrouve. Donnez le code et l'heure quand vous signalez un problème.

### 4.1 Connexion

| Code | Message ou cause | Que faire |
|---|---|---|
| `AUTH-E001` | identifiant, mot de passe ou code incorrect | vérifiez la saisie et l'heure du téléphone ; après plusieurs échecs le compte est verrouillé un temps |
| `AUTH-E002` | trop de tentatives | attendez une minute |
| `WEB-E001` | session du portail expirée ou révoquée | reconnectez-vous |
| `WEB-E004` | rôle nécessaire absent | demandez le rôle à l'administrateur |
| `WEB-E007`, `WEB-E011` | action sensible : authentification trop ancienne | confirmez votre identité (section 2.1) |
| `WEB-E005` | code de poste inconnu, expiré ou déjà utilisé | relancez `ostena login --device` |
| `SSO-E002` | connexion expirée ou ouverte dans un autre navigateur | recommencez depuis la page de connexion |
| `SSO-E003`, `SSO-E009` | la source d'identité refuse, ou votre compte n'est pas admis sur le bastion | adressez-vous à l'administrateur |
| `SSO-E004` | source d'identité injoignable | réessayez plus tard |
| `SSO-E010` | aucun code à usage unique enrôlé | adressez-vous à l'administrateur |
| `WAN-E005` | clé de sécurité désactivée (copie possible) | adressez-vous à l'administrateur |
| `LOGIN-E001`, `LOGIN-E005` | (`ostena login`) core injoignable, ou racine différente de celle épinglée | vérifiez l'adresse et la racine ([connexion-administrateur.md](exploitation/connexion-administrateur.md)) |

### 4.2 Accès

| Code | Message ou cause | Que faire |
|---|---|---|
| `POL-E001` | aucune règle ne vous autorise cet accès | faites une demande (section 2.8) |
| `POL-E007` | accès hors de sa fenêtre horaire | faites une demande, ou attendez l'ouverture de la fenêtre |
| `POL-E002` | la politique refuse l'accès (interdiction, ou fonction retirée) | une demande n'y peut rien : adressez-vous au responsable de la politique |
| `ACC-E003` | votre session de connexion a été révoquée | reconnectez-vous (`ostena login`, ou le portail) |
| `ACC-E005` | compte désactivé | adressez-vous à l'administrateur |
| `ACC-E006` | pas de droit valide sur ce compte | vérifiez le compte et la ressource, ou faites une demande |
| `ACC-E009` | trop de demandes d'accès | attendez une minute |
| `INV-E001`, `INV-E003` | ressource ou compte inconnu | vérifiez l'orthographe (`compte@ressource`) |
| `GTW-E003` | aucune passerelle connectée pour ce groupe de ressources | prévenez l'exploitation |
| `GTW-E004` | lien trop lent : session coupée | rouvrez la session ; prévenez l'exploitation si cela se répète |
| `APR-E004` | accès déjà autorisé | ouvrez-le depuis le catalogue |
| `APR-E007` | demande déjà décidée, expirée ou annulée | refaites une demande si besoin |
| `APR-E012` | une demande attend déjà pour ce compte et ce protocole | attendez sa décision, ou annulez-la |

### 4.3 Sessions et rejeu

| Message ou code | Cause | Que faire |
|---|---|---|
| « La durée maximale de la session est atteinte. » | fin du droit, de sa fenêtre ou de la durée maximale | rouvrez une session, ou faites une demande |
| « L'accès a été révoqué. » | droit retiré, session de connexion révoquée | adressez-vous au responsable de la politique |
| « La session a été fermée après une période d'inactivité. » | inactivité | rouvrez une session |
| « La session a été coupée par une erreur (enregistrement compris). » | l'enregistrement ne pouvait plus être écrit : le bastion coupe plutôt que de laisser une session sans trace | rouvrez ; prévenez l'exploitation si cela se répète |
| « La ressource est injoignable. » | cible éteinte, hors réseau ou hors du périmètre autorisé de la passerelle | vérifiez la cible ; prévenez l'exploitation |
| `WEB-E012` | enregistrement différent de son sceau, ou journal web trop grand pour le portail | prévenez l'exploitation : l'outil `ostena-verify` contrôle la chaîne |
| `WEB-E013` | rejeu de la session d'autrui sans motif valable | saisissez un motif de 10 à 256 caractères |
| `REC-E005` (« L'enregistrement s'arrête ici ») | enregistrement incomplet | normal pour une session coupée ; le reste n'existe pas |

### 4.4 Clients natifs

| Code ou symptôme | Cause | Que faire |
|---|---|---|
| SSH : `Permission denied (publickey)` | certificat absent ou expiré, ou accès refusé | relancez `ostena login` ; vérifiez `compte@ressource` |
| SSH : demande de transfert ou de redirection refusée | fonction absente de votre droit | demandez la fonction, ou passez sans |
| `RDP-E027` | client sans NLA, ou sécurité RDP ancienne | activez NLA (réglage par défaut des clients récents) |
| `RDP-E028` | nom d'utilisateur sans `#`, ou mal formé | saisissez `compte#ressource` |
| `RDP-E029`, `RDP-E030` | grant absent, déjà utilisé, expiré ou refusé | demandez un nouveau grant (**RDP direct**) et collez-le dans les 60 secondes |
| `RDP-E031` | mode du client refusé (Restricted Admin, Remote Credential Guard, reconnexion automatique) | désactivez ce mode dans le client |
| `TSG-E002` | client de passerelle en NTLM ou UDP | ouvrez le fichier `.rdp` du portail tel quel |
| `TSG-E004` | jeton absent, expiré ou déjà utilisé | téléchargez un nouveau fichier `.rdp` |
| `TSG-E005` | serveur demandé différent de la ressource du jeton | ne modifiez pas le fichier `.rdp` |
| VNC : « acces refuse » | grant refusé, ou nom d'une autre ressource | demandez un nouveau grant ; vérifiez le nom d'utilisateur |
| `ACC-E011` | fichiers `.rdp` non activés sur le bastion | utilisez **RDP direct** ou **Bureau RDP** |

## 5. Bonnes pratiques

- Fermez vos sessions et déconnectez-vous du portail (**Se déconnecter**, `ostena logout`) à la fin du travail.
- Ne transmettez jamais un grant, un fichier `.rdp` ou un code de poste : ils ouvrent une session à votre nom.
- Rédigez des motifs utiles (référence de ticket ou d'incident) : ils sont lus par l'approbateur et conservés.
- Signalez tout avertissement de certificat inattendu au lieu de l'accepter.

# Guide de l'utilisateur

Ce guide s'adresse aux administrateurs qui passent par le bastion Ostena pour joindre leurs ressources : serveurs Linux et Windows, bureaux VNC, consoles web. Il décrit le portail web, les clients natifs (SSH, RDP, VNC) et les messages d'erreur les plus courants.

L'installation et le réglage du bastion relèvent de l'exploitation : voir [docs/exploitation](exploitation/). Les choix techniques sont dans les [ADR](adr/README.md).

## 1. Principes

- **Vous ne recevez jamais le mot de passe d'une ressource.** Le bastion décide, puis il vous remet un **grant** : un jeton signé, à **usage unique**, valable **60 secondes**, qui porte l'autorisation et jamais le secret. La passerelle du groupe de ressources (l'agent) ouvre ensuite la session vers la cible avec ses propres secrets.
- **Chaque session est tracée.** Ce que montre le terminal ou l'écran est enregistré, chiffré au repos et scellé dans la chaîne d'audit. Ce qui est enregistré et pour combien de temps est indiqué par la mention d'information, sur la page de connexion du portail, avant chaque connexion SSH, avant le premier accès par Bureau à distance demandé dans le portail et à l'ouverture d'un fichier `.rdp` qui passe par la RD Gateway.
- **Les droits sont limités dans le temps.** Un droit a une date de fin. Il peut aussi avoir une fenêtre horaire, par exemple les jours ouvrés de 8 h à 18 h. La session est coupée à la fin du droit ou de la fenêtre, avec un avertissement 15 secondes avant pour SSH.
- **Le bastion décide à chaque connexion.** Un alias, un fichier `.rdp` ou un onglet resté ouvert ne donne aucun accès : un droit retiré coupe aussi les sessions déjà ouvertes, en 30 secondes au plus.

Dans ce guide, *ressource* désigne une machine ou une application inscrite dans l'inventaire, et *compte* l'un de ses comptes (`root`, `CORP\adm`…). L'adresse `bastion.exemple.local` est un exemple : votre administrateur vous donne la vraie.

## 2. Le portail

### 2.1 Connexion

Ouvrez l'adresse du portail dans un navigateur récent. La page de connexion (**Bonjour**) propose, selon le réglage de votre organisation :

- **Identifiant**, **Mot de passe** et **Code à six chiffres** : le code affiché par votre application d'authentification (TOTP). L'heure de votre téléphone doit être juste, à 30 secondes près. **Entrer** valide.
- **Utiliser ma clé de sécurité** (FIDO2), à la place du code, si vous en avez enregistré une (section 2.7). Saisissez d'abord l'identifiant et le mot de passe.
- **Continuer avec …** : une source d'identité de votre organisation (fournisseur OIDC ou SAML). Au retour, l'écran **Encore un pas** demande un code à six chiffres ou votre clé de sécurité, sauf si la source atteste déjà d'une authentification à plusieurs facteurs que le bastion admet. **Utiliser un mot de passe** et **Autre méthode** passent d'un mode à l'autre.
- **Continuer avec …** pour la session Windows (Kerberos) : sur un poste du domaine dont le navigateur est configuré pour le portail, votre ticket Kerberos remplace l'identifiant et le mot de passe. Le second facteur reste demandé.

La langue (français ou anglais) et le thème (**Auto**, **Clair** ou **Sombre**) se règlent au bas de cette page, puis dans votre compte. Une session inactive expire d'elle-même.

Certaines actions (accepter une demande, autoriser un ordinateur, ajouter ou retirer une clé) demandent une authentification de **moins de 5 minutes**. Le portail affiche alors **C'est bien vous ?** : saisissez de nouveau votre mot de passe et un code, utilisez votre clé (**Confirmer avec ma clé**), ou repassez par votre source d'identité (**Confirmer auprès de ma source d'identité**).

En haut de chaque page : **Accueil**, **Mots de passe** si le coffre peut les afficher, **Mes demandes**, **Historique** et, si vous avez un rôle, **Administration**, dont le menu est à gauche, une partie dépliée à la fois ; en haut de ses pages, un fil d'Ariane dit où vous êtes et ramène en arrière. La **cloche** dit ce qui attend une réponse de votre part, et y mène. Le rond à vos initiales ouvre votre **compte** : clés de sécurité, affichage, **Autoriser un ordinateur**, **Se déconnecter** et, selon vos rôles, **Administration** et **Toutes les sessions**.

### 2.2 Accueil : vos destinations

L'accueil montre vos **destinations**, les dernières utilisées d'abord : une par compte et par ressource. Une destination porte le nom affiché choisi par l'administrateur ou, à défaut, le nom de la ressource. Le nom technique (`root@srv-lab01`) figure toujours dans les détails, et c'est lui qu'il faut donner à un client natif.

**Un clic ouvre la session.** Le champ de recherche (**Tapez un nom**) accepte le nom affiché, la ressource ou le compte ; **Entrée** ouvre la première destination trouvée. Seules les 500 premières destinations sont affichées : tapez un nom pour trouver les autres.

Sous le nom, le portail dit ce qui s'ouvre :

| Mention | Effet d'un clic |
|---|---|
| **Terminal** | ouvre un terminal SSH (section 2.4) |
| **Bureau Windows** | ouvre un bureau RDP (section 2.5) |
| **Écran distant** | ouvre un bureau VNC (section 2.5) |
| **Application web** | ouvre l'application dans un nouvel onglet (section 2.6) |
| **Avec votre logiciel habituel** | l'accès n'est servi qu'à un client natif : le clic ouvre les détails (section 3) |
| **Fermé à cette heure. Demander** | la fenêtre horaire est fermée : le clic prépare une demande (section 2.8) |
| **Fermé depuis ce réseau** | l'accès ne s'ouvre que depuis un réseau précis, et vous êtes ailleurs |
| **Demande en attente**, **S'ouvre …** | une demande attend une décision, ou est acceptée pour plus tard |

Le bouton **…** d'une destination ouvre ses **détails** : la date de fin de votre autorisation, la durée maximale d'une session, un bouton par type d'accès (**Ouvrir le terminal**, **Ouvrir le bureau Windows**, **Ouvrir l'écran distant**, **Ouvrir l'application, dans un nouvel onglet**), et de quoi vous connecter **Avec Bureau à distance** ou **Avec votre client SSH** (section 3). Quand une destination a plusieurs types d'accès, un clic sur son nom ouvre le premier de cette liste : bureau Windows, écran distant, terminal, application.

### 2.3 Pendant une session

À l'ouverture, un écran de passage nomme la destination et rappelle ce qui est enregistré. S'il échoue (« … ne s'ouvre pas »), il donne la raison, un code à transmettre à votre support, et **Réessayer** ou **Demander l'accès**.

La session occupe ensuite toute la fenêtre, sur fond sombre. Une pastille, au-dessus de l'écran distant, donne le nom de la destination, le **temps restant** et **Quitter**. Un clic sur le nom ouvre ses options :

- **Plein écran, ou en sortir** ;
- **Aller ailleurs sans quitter** : retour à l'accueil, la session reste ouverte dans l'onglet. Elle apparaît en bas de la page sous **En ce moment**, avec **Y retourner**. Elle compte toujours dans vos sessions et reste soumise à son échéance.

**Ctrl+Alt+Maj+F12** rend le clavier au portail. Le portail prévient quand il reste moins de cinq minutes. À la fin, il dit pourquoi la session s'est arrêtée et propose **Y retourner** ou **Aller ailleurs**.

Fermer l'onglet, le recharger ou se déconnecter du portail ferme les sessions ouvertes dans cet onglet.

### 2.4 Terminal

La session dure au plus la durée maximale de votre droit, bornée par la fin de sa fenêtre horaire. Avant une coupure annoncée, un avertissement s'affiche dans le terminal. Ce que le terminal affiche est enregistré, pas vos frappes.

Le copier-coller suit les habitudes du navigateur. Les transferts de fichiers, redirections de ports et d'agent ne sont pas proposés dans le portail : passez par votre client SSH (section 3.1) si votre droit les inclut.

**Terminal adapté au lecteur d'écran**, dans votre compte, rend le terminal lisible par un lecteur d'écran.

### 2.5 Bureau Windows et écran distant

**Bureau Windows (RDP)** : le bureau s'ouvre à la taille de la fenêtre. La passerelle s'authentifie auprès du serveur cible pour vous : aucun mot de passe n'est demandé. Le presse-papiers suit les fonctions de votre droit.

**Écran distant (VNC)** : la cible impose sa résolution. Le bureau est partagé : les autres spectateurs de la cible ne sont pas déconnectés. Le presse-papiers suit les fonctions de votre droit.

Dans les deux cas, l'écran est enregistré, ni le clavier ni la souris.

Certaines applications web s'ouvrent aussi dans cette page, dans un **navigateur isolé** : vous les utilisez comme un bureau distant. L'écran et les requêtes sont enregistrés, ni vos frappes ni la souris ; vous pouvez revoir la session dans l'historique. Selon votre droit :

- **copier et coller** du texte, avec les raccourcis habituels ;
- **donner un fichier** : quand l'application en demande un, le portail ouvre une fenêtre où vous le choisissez ;
- **récupérer un fichier** : il est enregistré par votre navigateur, dans vos téléchargements ;
- **imprimer** : vous recevez un PDF, à ouvrir et imprimer sur votre poste.

Le nom et l'empreinte de chaque fichier sont enregistrés. Rien de la session ne reste dans ce navigateur : vous vous reconnectez à l'application à chaque fois.

**Disposition du clavier (RDP)** : le portail annonce au serveur la disposition de votre clavier, pour que chaque touche donne son caractère. Il la reconnaît par le navigateur (Chrome, Edge) ou, à défaut, par sa langue. Si les caractères affichés ne sont pas ceux de vos touches, choisissez la vôtre dans votre compte, **Clavier des bureaux Windows**, puis ouvrez le bureau à nouveau. **Celle du serveur** n'annonce rien. Le choix reste dans ce navigateur.

### 2.6 Application web

L'application s'ouvre dans un nouvel onglet. Si le navigateur le bloque, le portail affiche un lien **ouvrir l'application**, valable une minute et une seule fois.

L'application est servie par la passerelle, qui garde ses cookies : ils n'atteignent jamais votre navigateur. Conséquences visibles :

- une redirection vers un site hors de la liste de l'application est bloquée (erreur `502`, code `WPX-E004`) ;
- une application déclarée **en lecture seule** refuse toute modification (`403`, `WPX-E003`) ;
- une application qui lit un cookie en JavaScript peut ne pas fonctionner : signalez-le à l'exploitation.

Quand l'exploitation l'a réglé, l'application s'ouvre **déjà connectée** : vous n'avez pas à connaître son mot de passe. Si une page « Connexion automatique impossible » s'affiche, ne saisissez rien et transmettez son code (`WPX-E015` à `WPX-E017`) à l'exploitation. Si la session de l'application expire, fermez l'onglet et rouvrez l'application depuis le portail.

Chaque requête est journalisée, sans corps, valeur d'en-tête ni paramètre d'URL. Le journal se lit dans **Historique**, bouton **Voir le journal**.

### 2.7 Votre compte : ordinateurs et clés de sécurité

**Autoriser un ordinateur** sert à `ostena login --device` (section 3.1) : saisissez le code affiché par votre terminal (`BCDF-GHJK`), puis **Continuer**. Le portail demande **C'est bien votre ordinateur ?** et montre l'**empreinte de la clé**, l'adresse du poste et l'heure de la demande.

> Répondez **Oui, c'est le mien** seulement si l'empreinte est celle qu'affiche votre terminal ; sinon **Non, refuser**. N'acceptez jamais un code que vous n'avez pas demandé : l'ordinateur qui l'affiche ouvrirait une session en votre nom.

**Vos clés de sécurité** enregistre une clé FIDO2 (un nom de 1 à 64 caractères, puis **Ajouter cette clé**) ou en retire une (**Retirer**). La clé remplace le code à six chiffres. Le code marche toujours : gardez votre application d'authentification en secours.

**À votre goût** règle le thème, la langue et le terminal adapté au lecteur d'écran.

### 2.8 Demandes d'accès et validation

Un accès **hors de sa fenêtre horaire**, ou que vos droits ne couvrent pas, se demande : depuis l'accueil (destination fermée) ou depuis **Mes demandes**, bouton **Nouvelle demande**. La demande s'écrit comme une phrase :

- **Je veux aller sur** une destination fermée, ou **autre destination…** : vous donnez alors la **Machine**, le **Compte** et le **Type d'accès** ;
- le **début** : **dès l'accord**, **ce soir à 22 h**, **demain à 8 h** ou **une autre date…**, au plus 7 jours à l'avance ;
- **pendant** : de 15 minutes à 12 heures ;
- **J'ai aussi besoin de** : ce que vous ferez de plus dans la session, selon le type d'accès. En SSH : transférer des fichiers, rediriger des ports, l'agent de clés ou l'affichage. Sur un bureau RDP : coller vers la machine, copier depuis la machine, échanger des fichiers par les lecteurs de votre poste (avec un client RDP natif seulement). Sur un bureau VNC : le presse-papiers. Dans une application web : déposer ou récupérer des fichiers, modifier, et copier ou coller quand elle s'ouvre dans un navigateur isolé. Rien n'est coché d'avance : ne demandez que le nécessaire ;
- **pour** : la raison, de 10 à 500 caractères, obligatoire. La personne qui décide la lit, et elle est conservée ;
- **Numéro de ticket**, si votre organisation en utilise : le numéro du changement ou de l'incident, au format indiqué sous le champ. Certaines destinations l'exigent (`APR-E013`). N'y mettez rien d'autre.

**Envoyer** transmet la demande. Elle est **En attente**, puis **Acceptée**, **Refusée**, **Sans réponse** (aucune décision au bout d'une heure par défaut) ou **Annulée** (bouton **Annuler la demande** tant qu'elle attend). Un message du portail vous prévient de la décision, sans courriel. Vous ne pouvez avoir qu'une demande en attente par compte et par protocole, et 20 au plus en tout.

Certaines destinations demandent l'accord de **deux personnes différentes**. **Mes demandes** affiche alors l'avancement : « Accords : 1 sur 2, de … ». L'accès ne s'ouvre qu'au second accord, à donner avant l'expiration de la demande ; « dès l'accord » part de ce second accord. Un seul refus suffit à terminer la demande.

Une demande ne lève jamais une **interdiction** : si une règle vous interdit l'accès, la demande est refusée d'emblée (`APR-E003`).

**Administration**, puis **Demandes à valider** (rôle `policy` seulement) présente les demandes en attente des autres personnes, avec leur raison et leur nature (**Un droit y mène, mais il demande un accord en ce moment.** ou **Hors de ses droits.**). **Accepter** ouvre un accès temporaire pour la période demandée ; **Refuser** exige un mot d'au moins 10 caractères (**Un mot pour cette personne**). Personne ne décide de sa propre demande. L'écran montre aussi ce que la personne veut faire de plus, son numéro de ticket, et, quand deux accords sont nécessaires, combien sont donnés, par qui et avec quel mot. Après le vôtre, « Accord enregistré. Une autre personne doit encore accepter. » : la demande quitte votre liste et reste ouverte pour les autres. Contrôlez le ticket dans votre outil : le bastion n'en vérifie que la forme, sauf si votre organisation l'a relié à l'outil de tickets. Un badge du menu indique le nombre de demandes en attente.

Une fois la demande acceptée, la destination s'ouvre depuis l'accueil. La session est coupée à la fin de la période accordée.

#### En cas d'urgence

Certaines destinations fermées s'ouvrent tout de suite, sans accord, quand attendre n'est pas possible : **Détails** de la destination, **En cas d'urgence**, ou le lien **Ouvrir en urgence** du formulaire de demande. Si le bouton n'y est pas, votre règle ne le prévoit pas : faites une demande.

- Donnez la raison, puis confirmez votre identité. L'accès s'ouvre pour la durée affichée, à ne pas dépasser.
- Une **alerte** est envoyée aussitôt, vos sessions sont enregistrées, et **une autre personne** vérifie ensuite cet accès. Vous lirez son avis dans **Mes demandes**.
- Terminé plus tôt ? **Mes demandes**, **Mettre fin à l'accès**.
- Le nombre d'accès d'urgence est limité, par personne et pour tous. Si la revue du précédent est en retard, vous ne pouvez pas en ouvrir d'autre.

**Accès d'urgence** (rôle `policy` seulement), dans **Administration**, liste les accès des autres personnes à revoir ; la cloche vous prévient. Vous pouvez y mettre fin s'il est encore ouvert, puis dire s'il était **Justifié** ou **Pas justifié**, avec ce que vous avez vérifié (10 caractères au moins). La personne concernée lit cette note.

#### Voir un mot de passe

**Mots de passe** apparaît dans le menu si votre organisation l'a activé. Il sert **hors d'Ostena** seulement, par exemple à la console d'un boîtier : pour vous connecter par le bastion, ouvrez la destination, sans mot de passe.

1. Choisissez le **Compte**, donnez la **Raison** et au besoin le **Numéro de ticket**, puis **Envoyer**. La liste ne montre que les comptes que vous pouvez ouvrir en ce moment.
2. Une autre personne accepte ou refuse ; deux, pour certaines destinations.
3. Une fois la demande acceptée, vous avez une heure pour **Afficher**, une seule fois. Le portail peut vous demander de confirmer votre identité.
4. Le mot de passe reste 60 secondes à l'écran ; **Masquer maintenant** l'efface plus tôt. **Copier** le met dans votre presse-papiers : videz-le ensuite, le portail ne le fait pas.

Le coffre change ce mot de passe à l'heure affichée, même si vous l'utilisez encore. Ne le notez pas.

Si vous avez le rôle `policy`, les demandes des autres sont en haut de cet écran. Avant d'accepter, demandez-vous si une session ordinaire ne suffirait pas : avec un mot de passe, rien n'est enregistré.

**Coffre**, dans l'administration, montre les comptes dont le coffre garde le mot de passe, et ceux qui demandent un geste d'abord. La fiche d'un compte raconte son histoire et permet de **changer le mot de passe maintenant**. Un incident se traite sur le coffre.

### 2.9 Historique et relecture

**Historique** (**Vos derniers passages**) liste vos dernières sessions par jour, celles du portail et celles d'un client natif (« avec un client natif ») : heure, durée, type d'accès, raison de la fin quand elle n'est pas ordinaire, nom technique et état de l'enregistrement :

| Enregistrement | Signification |
|---|---|
| **Enregistrement en cours** | la session est ouverte |
| **Enregistrement scellé** | enregistrement complet, scellé dans la chaîne d'audit |
| **Enregistrement incomplet** | la session a été coupée (passerelle arrêtée, lien perdu) : on relit ce qui a été écrit |
| **Sans enregistrement** | rien n'a été enregistré |

**Revoir** ouvre le lecteur :

- **terminal** : le terminal enregistré, avec la commande lancée s'il y en a une et la liste des **repères** posés pendant la session ;
- **bureau Windows et écran distant** : l'écran enregistré ;
- **application web** : le bouton est **Voir le journal**, la liste des requêtes relayées ou refusées.

Commandes : **Lecture**, **Pause**, **Recommencer** et **Vitesse** (1×, 2×, 4×, 8×) ; **Revenir à la liste** ferme le lecteur. Le lecteur lit l'enregistrement par morceaux de 4 Mio, au fil de la lecture : un enregistrement de plusieurs gigaoctets se relit sans charger tout le fichier dans le navigateur. L'empreinte de l'enregistrement est comparée à son sceau avant la première image ; un enregistrement modifié est refusé (`WEB-E012`).

**Chercher dans le contenu** retrouve ce qui s'est affiché dans une session SSH terminée, ou une adresse demandée dans une application web :

- Tapez des mots entiers : `iptables`, `10.1.2.3`, `sshd_config`. Tous doivent être présents. Entre guillemets, le texte doit se suivre exactement : `"rm -rf /srv"`. Un début de mot ne suffit pas.
- Chaque résultat montre la ligne trouvée et ses voisines. **Revoir** ouvre la relecture juste avant ce moment.
- Une session en cours ne se trouve pas, ni le contenu d'un bureau Windows ou d'un écran distant, qui n'est qu'une image. Une session qui vient de finir se trouve au bout de quelques secondes.
- Avec le rôle `audit`, **Dans les sessions de tout le monde** cherche partout, avec une raison. Le journal d'audit garde la raison et chaque session montrée, pas les mots cherchés. La relecture reprend la même raison.

**Toutes les sessions** (rôle `audit` seulement), dans **Administration**, montre les dernières sessions de tout le monde, avec une recherche par personne, compte ou machine. Revoir la session d'une autre personne demande une **raison** de 10 à 256 caractères (référence d'incident, de demande ou de contrôle), puis **Revoir avec cette raison**. La raison est écrite en clair dans le journal d'audit, comme chaque relecture, et elle est visible de la personne concernée.

**Sessions en cours** (rôle `supervisor` seulement), dans **Administration**, liste les sessions ouvertes en ce moment, pour tout le monde. **Écrire** affiche une ligne dans la session de la personne ; **Observer** montre son écran ou son terminal en direct, avec une raison, et la personne en est avertie ; **Couper** y met fin aussitôt, avec une raison gardée dans le journal d'audit. La personne garde son droit d'accès : elle peut ouvrir une autre session.

Si un superviseur vous écrit, son message s'affiche au bas de votre session, ou dans votre terminal avec un client SSH natif. S'il observe votre session, le bandeau affiche « Observée en direct » tant qu'il regarde ; un client SSH natif écrit une ligne au début et à la fin. S'il coupe votre session, la page vous le dit ; la raison n'est pas affichée, demandez-la à votre équipe de sécurité.

Certaines destinations exigent un superviseur : leurs détails le disent. La session s'ouvre dans le navigateur et vous la voyez, avec le message « En attente d'un superviseur ». Rien de ce que vous tapez n'est transmis, ni gardé pour plus tard, tant qu'un superviseur ne suit pas la session. Il est prévenu dans son portail ; s'il part, le message revient.

### 2.10 Aide

Le bouton **?** de l'en-tête ouvre ce guide et ceux de l'exploitation, dans le portail, sans accès à Internet. **Chercher un titre** filtre la liste ; un lien vers une section garde son adresse, que vous pouvez transmettre. Les guides sont en français.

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

Les transferts (`scp`, `sftp`), les redirections de ports (`-L`, `-R`), d'agent (`-A`) et X11 (`-X`) ne passent que si votre droit porte la fonction correspondante. Sinon, la demande est refusée et la session continue. Chaque fichier transféré par `sftp` ou `scp` est noté dans l'enregistrement de la session : nom, taille et empreinte SHA-256, jamais son contenu. Avec `rsync`, seule la commande est notée.

Votre droit peut limiter la taille de chaque fichier. Un fichier trop grand est refusé avec un message (« fichier au-delà de la taille maximale du droit »), les autres passent et la session continue ; le début d'un fichier refusé peut rester sur la destination, supprimez-le. Sous une limite, `rsync` et l'ajout à la fin d'un fichier (`put -a`) sont refusés : utilisez `scp` ou `sftp`. Dans une application web, l'envoi est refusé (`WPX-E018`) ou le téléchargement s'interrompt.

`ostena logout` révoque la session sur le bastion, ce qui coupe les sessions SSH qui en dépendent, puis efface la clé et le certificat du poste.

### 3.2 RDP natif : `compte#cible` et grant

La passerelle Windows peut écouter en RDP (port 3389, ou un autre port donné par l'exploitation). Votre client s'y connecte avec un nom d'utilisateur `compte#ressource` et, comme mot de passe, un grant.

1. Sur l'accueil, ouvrez les détails de la destination (bouton **…**) puis, sous **Avec Bureau à distance**, cliquez **Mot de passe unique**. Le portail affiche le **Nom d'utilisateur** (`CORP\adm#win-lab01`) et le **Mot de passe à usage unique**, chacun avec un bouton de copie, et les secondes qui restent.
2. Dans votre client RDP, connectez-vous à la passerelle (`passerelle.exemple.local`, ou `passerelle.exemple.local:port`), avec ce nom et ce mot de passe, **dans les 60 secondes**.

La première fois dans une session du portail, la **mention d'information** de votre organisation s'affiche avant le mot de passe (ou le fichier `.rdp`) : lisez-la, puis **Continuer**. Les 60 secondes ne commencent qu'après. Si elle ne peut pas être lue, rien n'est délivré : réessayez.

La disposition du clavier est celle de votre client.

Le grant ne sert qu'une fois : une reconnexion demande un nouveau grant. L'authentification au niveau du réseau (NLA) est obligatoire. Les modes Restricted Admin, Remote Credential Guard et la reconnexion automatique sont refusés (`RDP-E031`). Le certificat de la passerelle est émis par la racine du bastion, que votre poste doit connaître (déploiement par stratégie de groupe ou Intune).

### 3.3 Fichier `.rdp` signé

**Fichier .rdp**, au même endroit, télécharge un fichier signé par le bastion, à usage unique. Ouvrez-le avec votre client RDP dans les secondes indiquées :

- **par la passerelle RD Gateway** (réglage le plus courant) : le fichier contient le jeton, aucun mot de passe n'est à saisir ;
- **en mode direct** : le fichier vise la porte `compte#ressource` de la section 3.2 ; collez le mot de passe à usage unique affiché par le portail quand le client le demande.

Le client vérifie la signature du fichier et le certificat de la passerelle : n'acceptez pas un avertissement sur un fichier ou un certificat inconnu, prévenez l'exploitation. Sans réglage des fichiers `.rdp` côté bastion, le bouton répond `ACC-E011`.

### 3.4 RD Gateway

La RD Gateway de la passerelle Windows (port 443) transporte RDP dans HTTPS, ce qui traverse les pare-feux qui ne laissent passer que le web. Elle se règle par le fichier `.rdp` de la section 3.3 : vous n'avez rien à configurer.

Avant d'ouvrir la session, votre client affiche la **mention d'information** de votre organisation : ce qui est enregistré, pourquoi, combien de temps. Vous avez deux minutes pour l'accepter ; au-delà, ou si vous refusez, aucune session n'est ouverte et rien n'est enregistré : téléchargez un nouveau fichier. Un client qui ne sait pas afficher ce message se connecte sans lui ; la session est enregistrée de la même façon. Pour le RDP direct (section 3.2), qui n'a pas de message équivalent, c'est le portail qui l'affiche.

La passerelle n'accepte que le jeton du fichier (ou, si l'exploitation l'a activé, le grant en mot de passe sur TLS) ; l'authentification NTLM de la passerelle et le transport UDP sont refusés. Le nom de serveur demandé doit être celui de la ressource du jeton (`TSG-E005`).

### 3.5 VNC natif

La passerelle peut écouter en **RFB 3.8 avec VeNCrypt** (TLS 1.3, sous-type *X509Plain*). Votre client VNC doit savoir VeNCrypt et faire confiance à la racine du bastion ; les clients sans chiffrement et l'authentification VNC classique par défi ne sont pas acceptés.

- **Nom d'utilisateur** : `ressource` ou `compte#ressource` ;
- **Mot de passe** : un grant VNC du canal natif, valable 60 secondes et une seule fois.

Le portail n'a pas encore de bouton pour ce grant : il s'obtient par l'API du portail (`POST /api/v1/access`, protocole `vnc`, canal `vnc-native`), voir la [référence OpenAPI](../crates/ostena-core/api/openapi.json). L'**écran distant** du portail (section 2.5) reste le chemin le plus simple.

VNC ne permet pas d'afficher la mention d'information : le titre de la fenêtre le rappelle (« `ressource` - session enregistree / recorded session »).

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
| `WEB-E005` | code d'ordinateur inconnu, expiré ou déjà utilisé | relancez `ostena login --device` |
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
| `POL-E008` | accès fermé depuis ce réseau | connectez-vous depuis le réseau prévu, ou voyez avec l'administrateur |
| `POL-E002` | la politique refuse l'accès (interdiction, ou fonction retirée) | une demande n'y peut rien : adressez-vous au responsable de la politique |
| `ACC-E003` | votre session de connexion a été révoquée | reconnectez-vous (`ostena login`, ou le portail) |
| `ACC-E005` | compte désactivé | adressez-vous à l'administrateur |
| `ACC-E006` | pas de droit valide sur ce compte | vérifiez le compte et la ressource, ou faites une demande |
| `ACC-E009` | trop de demandes d'accès | attendez une minute |
| `INV-E001`, `INV-E003` | ressource ou compte inconnu | vérifiez l'orthographe (`compte@ressource`) |
| `GTW-E003` | aucune passerelle connectée pour ce groupe de ressources | prévenez l'exploitation |
| `GTW-E004` | lien trop lent : session coupée | rouvrez la session ; prévenez l'exploitation si cela se répète |
| `GTW-E008`, `GTW-E009` | session non reprise après une coupure (« Reconnexion… ») | rouvrez la session depuis l'accueil |
| `APR-E004` | accès déjà autorisé | ouvrez-le depuis l'accueil |
| `APR-E007` | demande déjà décidée, expirée ou annulée | refaites une demande si besoin |
| `APR-E012` | une demande attend déjà pour ce compte et ce protocole | attendez sa décision, ou annulez-la |
| `APR-E013` | cette destination exige un numéro de ticket | complétez la demande ; si vous validez une demande envoyée avant cette exigence, refusez-la et faites-la refaire |
| `APR-E014` | numéro de ticket mal formé | suivez l'un des formats indiqués sous le champ, majuscules comprises |
| `APR-E015` | vous avez déjà accepté cette demande | une autre personne doit accepter |
| `APR-E016` | ticket exigé, mais aucun format configuré | prévenez l'exploitation |
| `APR-E017` | l'outil de tickets ne reconnaît pas ce ticket pour cet accès | vérifiez le numéro et l'état du ticket |
| `APR-E018` | l'outil de tickets ne répond pas | réessayez plus tard ; prévenez l'exploitation |
| `EMG-E005` | aucune règle ne prévoit d'urgence ici | faites une demande |
| `EMG-E006`, `EMG-E007` | limite d'accès d'urgence sur 24 heures atteinte | faites une demande |
| `EMG-E008` | la revue de votre accès d'urgence précédent est en retard | demandez-la à une personne du rôle `policy` |
| `CKO-E004` | aucun droit sur ce compte en ce moment | demandez d'abord l'accès (section 2.8) |
| `CKO-E023` | un superviseur doit suivre les sessions de ce compte | ouvrez une session dans le portail : le mot de passe ne s'affiche pas |
| `CKO-E024` | ce mot de passe ne s'affiche pas depuis ce réseau | connectez-vous depuis le réseau prévu |
| `CKO-E018`, `VLT-E007` | demande expirée ou déjà servie | refaites une demande |
| `CKO-E019` | un accord ne vaut plus (personne partie ou sans le rôle) | refaites une demande |
| `VLT-E010` | mot de passe en cours de changement, ou vu par une autre personne | réessayez plus tard ; prévenez l'exploitation si cela dure |

### 4.3 Sessions et relecture

| Message ou code | Cause | Que faire |
|---|---|---|
| « La durée maximale de la session est atteinte. » | fin du droit, de sa fenêtre ou de la durée maximale | rouvrez une session, ou faites une demande |
| « L'accès a été révoqué. » | droit retiré, session de connexion révoquée | adressez-vous au responsable de la politique |
| « La session a été fermée après une période d'inactivité. » | inactivité | rouvrez une session |
| « La session a été coupée par une erreur (enregistrement compris). » | l'enregistrement ne pouvait plus être écrit : le bastion coupe plutôt que de laisser une session sans trace | rouvrez ; prévenez l'exploitation si cela se répète |
| « La ressource est injoignable. » | cible éteinte, hors réseau ou hors du périmètre autorisé de la passerelle | vérifiez la cible ; prévenez l'exploitation |
| `WEB-E012` | enregistrement différent de son sceau | prévenez l'exploitation : l'outil `ostena-verify` contrôle la chaîne |
| `WEB-E013` | relecture de la session d'autrui sans raison valable | saisissez une raison de 10 à 256 caractères |
| `SCH-E001` | la recherche dans les sessions n'est pas activée sur ce bastion | demandez à un administrateur |
| `SCH-E002` | recherche trop longue | précisez les mots, la machine ou la période |
| `SCH-E003` | trop de recherches en cours | réessayez dans quelques instants |
| `WEB-E014` | trop de relectures en cours, sur le bastion ou de votre part | fermez les autres relectures ou réessayez dans quelques instants |
| `REC-E005` (« L'enregistrement s'arrête ici ») | enregistrement incomplet | normal pour une session coupée ; le reste n'existe pas |

### 4.4 Clients natifs

| Code ou symptôme | Cause | Que faire |
|---|---|---|
| SSH : `Permission denied (publickey)` | certificat absent ou expiré, ou accès refusé | relancez `ostena login` ; vérifiez `compte@ressource` |
| SSH : demande de transfert ou de redirection refusée | fonction absente de votre droit | demandez la fonction, ou passez sans |
| `RDP-E027` | client sans NLA, ou sécurité RDP ancienne | activez NLA (réglage par défaut des clients récents) |
| `RDP-E028` | nom d'utilisateur sans `#`, ou mal formé | saisissez `compte#ressource` |
| `RDP-E029`, `RDP-E030` | grant absent, déjà utilisé, expiré ou refusé | demandez un nouveau grant (**Mot de passe unique**) et collez-le dans les 60 secondes |
| `RDP-E031` | mode du client refusé (Restricted Admin, Remote Credential Guard, reconnexion automatique) | désactivez ce mode dans le client |
| `TSG-E002` | client de passerelle en NTLM ou UDP | ouvrez le fichier `.rdp` du portail tel quel |
| `TSG-E004` | jeton absent, expiré ou déjà utilisé | téléchargez un nouveau fichier `.rdp` |
| `TSG-E005` | serveur demandé différent de la ressource du jeton, ou session du portail révoquée pendant la lecture de la mention | ne modifiez pas le fichier `.rdp` ; reconnectez-vous au portail et téléchargez-en un nouveau |
| VNC : « acces refuse » | grant refusé, ou nom d'une autre ressource | demandez un nouveau grant ; vérifiez le nom d'utilisateur |
| `ACC-E014` | quelqu'un d'autre utilise ce compte, ou vient de le quitter : la machine doit d'abord fermer sa session | réessayez dans quelques minutes |
| `ACC-E015` | cette machine demande une connexion à Microsoft à chaque session | ouvrez-la dans le portail |
| `ACC-E012` | un superviseur doit suivre ces sessions | ouvrez-la dans le portail ; une application web de ce type n'est pas accessible |
| `ACC-E011` | fichiers `.rdp` non activés sur le bastion | utilisez **Mot de passe unique**, ou ouvrez le **Bureau Windows** dans le portail |

## 5. Bonnes pratiques

- Fermez vos sessions et déconnectez-vous du portail (**Se déconnecter**, `ostena logout`) à la fin du travail.
- Ne transmettez jamais un grant, un fichier `.rdp` ou un code de poste : ils ouvrent une session à votre nom.
- Donnez des raisons utiles (référence de ticket ou d'incident) : elles sont lues par la personne qui décide et conservées.
- Signalez tout avertissement de certificat inattendu au lieu de l'accepter.

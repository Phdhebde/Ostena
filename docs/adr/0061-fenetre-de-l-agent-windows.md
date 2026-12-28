# ADR-0061 : Fenêtre de l'agent Windows et fichier d'invitation

- **Statut** : Accepté.
- **Date** : 2026-12-28
- **Complète** : ADR-0007 (service agent), ADR-0024 (paquets de l'agent), ADR-0053 (administration des passerelles)

## Contexte

L'assistant du portail (ADR-0053) donnait deux fichiers et une longue commande à lancer dans une console d'administrateur. C'est juste pour un déploiement par outils, mais pas pour quelqu'un qui installe une première passerelle à la main : il doit ranger les fichiers au bon endroit, ouvrir la bonne console, puis lire un journal pour savoir si tout s'est bien passé. Une fois l'agent installé, son état ne se lisait qu'avec `ostena agent status`.

Contraintes : aucune dépendance réseau, aucune mémoire prise quand personne ne regarde, `ostena.exe` sans DLL graphique (ADR-0009, vérifié par `cargo xtask check-release`), Windows Server 2016 compris, licences de `deny.toml`.

## Décision

### 1. Un fichier d'invitation

Le portail donne **un seul fichier**, `<passerelle>.ostena`, pour Windows comme pour Linux. C'est un JSON : version du format, nom de la passerelle, adresses du core et de l'enrôlement, groupe, protocoles, plafond réseau, accès à la machine elle-même (`own_host`, ADR-0062), certificat de la racine, jeton, fin du jeton.

- `ostena agent setup --invitation <fichier>` le lit. Il remplace tous les autres paramètres et se refuse à côté d'eux (`AGT-E020`), sauf `--root-fingerprint`, qui vérifie alors sa racine contre le procès-verbal de la cérémonie.
- Son contenu n'est pas cru sur parole : 64 Kio au plus, aucun champ inconnu, et chaque valeur passe par le contrôle du paramètre qu'elle remplace.
- `ostena agent invitation <fichier>` montre ce qu'il dit, empreinte de la racine comprise, **sans le jeton**.
- Il contient un secret, le jeton : à usage unique, 30 minutes. Le portail l'écrit dans le fichier sans l'afficher, et aucune ligne de commande ne le porte.
- Racine et jeton voyagent ensemble. Qui remplace le fichier en route peut donc relier la machine à un autre Ostena. L'empreinte est affichée des deux côtés, dans le portail et dans la fenêtre, pour qui veut comparer ; `ROOTFINGERPRINT` le fait dans un déploiement.
- Un premier enrôlement qui échoue retire la configuration et la racine qu'il vient d'écrire : l'essai suivant peut porter une autre adresse. Une configuration déjà en place n'est jamais touchée.

### 2. Une fenêtre à part, `ostena-agent-gui.exe`

Un second exécutable, dans le MSI, à côté d'`ostena.exe`. Il a deux rôles : relier la machine avec l'invitation, puis montrer l'état de l'agent (liaison, sessions ouvertes, certificat, cause d'une panne en clair), avec un bouton pour démarrer un service arrêté et un autre pour ouvrir le journal.

- **Aucune logique de l'agent, aucun secret** : chaque geste est une commande d'`ostena.exe` (`agent setup`, `agent status --json`, `agent invitation`), dont il lit la réponse. Une correction de l'installation vaut donc toujours pour les paquets, la console et la fenêtre.
- **Droits** : il tourne en administrateur, comme les commandes qu'il lance. Il le demande lui-même à Windows en s'ouvrant, et non par son manifeste : le MSI ne sait pas lancer un programme dont le manifeste le demande. Le plan de contrôle reste fermé aux autres.
- **Mémoire** : il ne tourne que fenêtre ouverte. Pas d'icône près de l'horloge, pas de démarrage avec la session, rien de plus dans le service.
- **Win32 direct**, sans boîte à outils : de vrais contrôles Windows, lus par un lecteur d'écran et pilotés au clavier, la densité de l'écran et le contraste élevé suivis. Le code `unsafe` est dans `ostena-platform` (module `window`, *feature* du même nom, que seul cet exécutable demande) ; les pages sont dans `ostena-agent-gui`, sans `unsafe`, testées sur toutes les plateformes.

### 3. Le MSI

- Ouvert **à la main**, sur une machine qui ne connaît pas Ostena, il pose les fichiers et ouvre la fenêtre. L'action est dans `InstallUISequence`, qu'une installation silencieuse n'exécute pas. Windows Installer y attend l'action, qui se termine aussitôt (`--open` lance la fenêtre à part) : une action qu'il n'attend pas ne démarre pas sur Windows Server 2022 (erreur 1631, sans message).
- **Silencieux**, il prend `INVITATIONFILE=<fichier>`. Les autres propriétés restent.
- Il inscrit les fichiers `.ostena` (un double-clic ouvre l'invitation) et le raccourci « Ostena - Passerelle » du menu Démarrer. La désinstallation retire les deux.

Le « binaire unique » (ADR-0007) reste vrai du produit : cette fenêtre est un accessoire, et l'agent fonctionne sans elle.

## Alternatives écartées

- **Fenêtre dans `ostena.exe`** : les DLL graphiques seraient chargées par le service, ce que l'ADR-0009 exclut.
- **Page web locale** : un port de plus et une authentification de plus sur une machine sensible, pour un écran qu'on ouvre deux fois.
- **WebView2** : absent de Windows Server 2016 et 2019 sans installation en ligne.
- **egui, iced, Slint** : rendu par GPU ou émulé, dizaines de crates, accessibilité partielle ; Slint a en plus une licence hors de notre liste.
- **Pages du MSI** : wixl n'en construit pas (ADR-0024), et elles ne montreraient pas l'état ensuite.
- **Même fenêtre sous Linux** : un serveur Debian n'a pas de bureau. L'invitation y réduit l'installation à une commande courte.

## Conséquences

- `root.pem`, `jeton.txt` et la longue commande disparaissent de l'assistant. Les paramètres un par un restent, pour les outils de déploiement et les configurations existantes.
- La CI signe et livre un exécutable de plus. `install-windows` ouvre le MSI comme une personne, appuie sur les boutons, et garde les captures d'écran (artefact `agent-window-*`).
- Une mise à jour doit remplacer les deux exécutables. Fenêtre ouverte, l'installation silencieuse aboutit quand même, avec le code 3010 si Windows doit attendre un redémarrage pour retirer l'ancien fichier ; mieux vaut la fermer d'abord.
- L'inscription auprès d'un vrai core depuis la fenêtre n'est pas rejouée par la CI, dont le core de test ne fait pas d'enrôlement. Les tests d'`ostena-cli` et du portail tiennent ce point.

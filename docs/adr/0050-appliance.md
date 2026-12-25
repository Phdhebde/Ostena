# ADR-0050 : Appliance

- **Statut** : Proposé
- **Date** : 2026-12-25
- **Portée** : jalon M5, ligne 16 de [plan-m5.md](../plan-m5.md)
- **Exploitation** : [appliance.md](../exploitation/appliance.md)

## Contexte

Le [guide tout-en-un](0032-installation-tout-en-un.md) suppose un Debian 12 déjà installé, chiffré et durci par l'exploitant. C'est là que se jouent des protections que le bastion ne contrôle pas : qui peut démarrer la machine, lire son disque, ouvrir un shell. L'appliance livre ce socle tout fait, avec les mêmes paquets, sans second chemin d'installation du produit.

Contraintes : aucune connexion au réseau, moins de 30 minutes, construction reproductible, mise à jour et retour arrière par `ostena update`, aucun Python ni Node sur la machine.

## Décision

### Un support d'installation, un seul système

`packaging/appliance/build.sh` assemble une image disque amorçable (clé USB ou disque virtuel, UEFI ; pas de CD) à partir du **bundle de l'appliance** : celui de l'ADR-0032 avec un verrou plus grand (`packaging/appliance/appliance-debian12-amd64.lock`), qui épingle Debian entier, noyau compris. Le système du support est, octet pour octet, celui qui est copié sur le disque. Le même bundle signé sert ensuite aux mises à jour.

L'image du système est construite à dates fixes ; la CI la construit deux fois et compare.

### Démarrage sécurisé avec les clés du site

- Noyau, initrd et ligne de commande forment **un seul fichier signé** (UKI). La ligne de commande ne se modifie plus au démarrage. L'initrd est générique et construit avec l'image : la machine n'a ni dracut ni compilateur, une mise à jour livre le fichier entier dans le paquet `ostena-appliance-boot`.
- La clé de signature est **tirée à l'installation**, gardée sur le disque chiffré et inscrite dans le micrologiciel, qui doit être en *Setup Mode*. Le projet n'a donc pas de clé de démarrage à protéger pour tous ses utilisateurs, et une machine ne démarre que ce qu'elle a signé elle-même.
- Les certificats d'usine du micrologiciel (`dbDefault`, `dbxDefault`) sont conservés : sans eux, certaines cartes ne s'initialisent plus. Un autre système signé par eux peut démarrer, mais n'ouvre pas le disque (voir plus bas).
- RSA-3072 et SHA-256 : UEFI ne sait pas vérifier ECDSA. Un micrologiciel qui n'accepte que RSA-2048 n'est **pas** pris en charge ; l'accepter serait un écart à l'[ADR-0009](0009-bibliotheques-cryptographiques.md), à décider par le responsable du projet. Cette clé ne sert qu'au micrologiciel et n'est jamais utilisée par Ostena ; elle est tirée par `openssl`, que l'outil de signature `sbsign` apporte déjà.

### Disque chiffré, ouvert par le TPM

- Tout est dans un volume LUKS2 (AES-256 en XTS, Argon2id), sauf la partition de démarrage, dont le contenu est signé.
- Le TPM 2.0 ouvre le volume au démarrage si le PCR 7 (démarrage sécurisé actif, mêmes clés, même signataire) n'a pas changé.
- Le PCR 7 seul ne suffit pas : qui remplace le volume par le sien, sous un mot de passe qu'il connaît, fait démarrer son propre système avec le bon PCR 7 et demande la clé au TPM. L'initrd **ferme donc la porte derrière lui** : la clé dépend aussi du PCR 15, que l'initrd étend avant de lancer le système. Une fois le système démarré, plus rien ne peut redemander la clé, même en root.
- Une **clé de secours** est affichée une seule fois à l'installation. Le premier démarrage la demande : c'est à ce moment que le TPM est associé, et l'installation ne peut pas se terminer si personne ne l'a notée.
- Le TPM ouvre sans code : la machine redémarre seule après une coupure de courant. Le vol de la machine entière reste donc couvert par les seuls contrôles d'accès du système démarré.

### Système

- Partitions et options de montage du guide [ANSSI-BP-028] : `/`, `/var`, `/var/log`, `/var/log/audit`, `/home` et `/tmp` séparés, `nodev`, `nosuid` et `noexec` là où c'est possible.
- Réglages du noyau du même guide, verrouillage du noyau imposé par le démarrage sécurisé, modules inutiles refusés.
- **AppArmor** : le core et l'agent sont confinés par un profil chacun, appliqué par leur unité, en plus de leur bac à sable systemd.
- Pare-feu : tout est refusé en entrée sauf les ports du produit.
- Ni serveur SSH d'administration, ni mot de passe root.

### Console limitée

Le compte `admin` n'a pas de shell : il arrive sur `ostena appliance console`, un menu (état, réseau, heure, journal, mot de passe, réassociation du TPM, arrêt). Une entrée **Intervention** ouvre un shell root après une nouvelle saisie du mot de passe. Elle sert à suivre le guide d'installation et de mise à jour, et chaque commande y est écrite par `auditd`.

Supprimer ce shell obligerait à refaire en menus la cérémonie, la sauvegarde et le dépannage, donc un second chemin d'installation que la CI ne jouerait pas.

## Alternatives écartées

- **Noyau et shim signés par Debian** : démarrerait toute version de Debian, y compris une ancienne vulnérable, et n'authentifie ni l'initrd ni la ligne de commande.
- **Clé de démarrage du projet** : une clé de plus à garder pour tous, dont la perte toucherait chaque appliance.
- **Système en lecture seule à deux partitions (A/B)** : plus fort contre une modification du système, mais les mises à jour ne passeraient plus par les paquets du bundle. À revoir après la 1.0.
- **Installateur Debian préconfiguré** : il chiffre le disque, mais n'inscrit ni clés de démarrage ni TPM, et sa sortie n'est pas reproductible.

## Conséquences

- Qui est root sur la machine peut signer un autre noyau avec la clé locale. Le démarrage sécurisé protège contre un accès au disque ou au support, pas contre un root déjà compromis.
- Une mise à jour du micrologiciel ou de sa liste de révocation change le PCR 7 : la clé de secours est demandée une fois, puis la console réassocie le TPM.
- L'image ne contient aucun micrologiciel propriétaire : une carte réseau qui en a besoin n'est pas prise en charge.
- La CI joue l'installation, le redémarrage et les attaques dans une machine virtuelle (OVMF, TPM logiciel). **Aucun essai sur une machine physique** n'est fait.

[ANSSI-BP-028]: https://cyber.gouv.fr/publications/recommandations-de-securite-relatives-un-systeme-gnulinux

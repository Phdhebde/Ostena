# Réglages recommandés pour la protection des données

> Ce n'est pas un avis juridique (voir le [README](README.md)). Les valeurs proposées sont des suggestions : le responsable de traitement fixe et justifie les siennes dans son [registre](registre-des-traitements.md). Chaque réglage cité existe dans la configuration du core de la branche `dev` du 2026-12-22 ; la référence complète est l'[installation du core](../exploitation/core-installation.md).

## Synthèse

| Sujet | Réglage ou commande | Par défaut en production | Recommandation |
|---|---|---|---|
| Durées | `[core.retention]` | **refus de démarrer sans** (`CFG-P034`) | 180 / 365 / 365 / 365 jours, justifiés |
| Époques de la chaîne | `core.audit.epoch_days` | 30 jours | garder 30 ; minuterie de retrait sous le compte propriétaire |
| Chiffrement des enregistrements | `core.ssh.recording_key` | **refus de démarrer sans** (`CFG-P035`) | credential systemd lié au TPM, copie de séquestre |
| Chiffrement des volumes | LUKS2 sur `/var/lib/ostena` et PostgreSQL | consigne, non vérifiée par le core | obligatoire |
| Information | `[core.notice]` | texte modèle, avertissement `CFG-W001` | personnalisé, sans blanc |
| Export SIEM | `core.audit.siem_pseudonym_key`, `core.audit.siem_names` | aucun nom vers le SIEM, références seules | garder le défaut ; la clé si le SIEM doit corréler par adresse ou par compte ; `siem_names` seulement si justifié au registre |
| Recherche dans les sessions d'autrui | motif `reason` ; `[core.search] enabled` | **motif toujours exigé** ; recherche active, à couper si l'AIPD ne la justifie pas | revue périodique des `recording.searched` |
| Rejeu de la session d'autrui | motif `reason` (10 à 256 caractères) | **toujours exigé** (`WEB-E013`) | revue périodique des `recording.viewed` |
| Droit d'accès | `ostena audit user-export` | rôle `audit` seulement | procédure de réponse écrite |
| Séparation des rôles | `core.admin.allow_role_cumulation` | `false` | laisser `false` |
| Départ d'une personne | `ostena core user disable`, puis `accounts_days` ou `ostena core user erase` | facteurs supprimés à la désactivation, compte effacé à l'échéance | désactiver le jour du départ |
| Gel pour contentieux | `ostena core retention hold add/remove/list` | — | sur décision écrite, motif précis |

## 1. Durées de conservation : `[core.retention]`

```toml
[core.retention]
recordings_days = 180   # transcripts et enregistrements, après leur scellement (1 à 1095)
sessions_days = 365     # sessions d'accès, grants, connexions, demandes d'accès, historique des droits (1 à 1095)
audit_days = 365        # chaîne d'audit (30 à 3650, au moins les deux précédentes)
accounts_days = 365     # comptes, après leur désactivation (1 à 3650)
```

- Les quatre champs sont obligatoires dès que la section existe ; hors bornes ou `audit_days` plus court que `recordings_days` ou `sessions_days` : `CFG-V012`. Sans la section, le core refuse de démarrer en production (`CFG-P034`), comme `ostena core migrate`.
- 180 jours pour les enregistrements : c'est la donnée la plus intrusive ; 6 mois couvrent la détection d'un incident et son enquête. 365 jours pour la chaîne et les sessions : borne haute de la recommandation de la CNIL sur la journalisation. Raccourcir `recordings_days` est la mesure la plus efficace pour réduire le risque.
- 365 jours pour les comptes, comme la chaîne : tant qu'elle garde des enregistrements d'une personne, la base relie son UUID à son nom. Plus court, l'écart est signalé au démarrage (`CFG-W002`) sans être refusé.
- La purge passe toutes les heures : `recording.purged` scelle chaque suppression, puis le fichier est retiré ; `retention.purged` compte les lignes supprimées. Une session dont l'enregistrement n'est pas encore purgé est gardée. Une demande d'accès terminée part avec ses motifs et la règle née de son approbation.
- Vérification : `ostena audit verify --transcripts` reconnaît les fichiers purgés (comptés, sans erreur).

## 2. Époques de la chaîne d'audit (R4)

`core.audit.epoch_days` (30 par défaut, de 1 à 365) découpe la chaîne. Une époque close dont le dernier enregistrement a plus de `audit_days` jours s'exporte, puis se retire sous le **compte propriétaire** de la base, jamais par le service ([ADR-0034](../adr/0034-epoques-de-la-chaine-d-audit.md)) :

```bash
sudo -u ostena ostena core audit epoch list --config /etc/ostena/ostena.toml
sudo -u ostena ostena core audit export --config /etc/ostena/ostena.toml --epoch 3 --out /var/lib/ostena/epoque-3.ostaud
ostena audit verify epoque-3.ostaud --key audit.pub
sudo -u ostena_admin ostena core audit epoch retire 3 --export /var/lib/ostena/epoque-3.ostaud --config /etc/ostena/ostena.toml
```

- Le core journalise `audit.epoch_retirement_due` tant qu'une époque attend : planifiez une minuterie systemd (export par le service, retrait par le propriétaire).
- Le retrait est refusé (`CORE-E012`) si l'époque nomme une session gelée, si elle n'est pas la plus ancienne, ou si l'export diffère de la base.
- L'export retiré devient la seule copie : fixez sa durée de conservation hors du bastion et effacez-le à son terme ([conservation hors produit](conservation-hors-produit.md)). C'est aussi par les époques que les noms en clair de la chaîne disparaissent écrits avant la migration 45 (les suivants n'en portent plus, [ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)).
- Procédure complète : [vérification de l'audit](../exploitation/audit-verification.md#époques-de-la-chaîne).

## 3. Chiffrement (R5)

- **Enregistrements** : `[core.ssh] recording_key = { credential = "recording.key" }`, 32 octets aléatoires, credential systemd chiffré lié au TPM. Obligatoire en production (`CFG-P035`). Le fichier en mode 0600 est toléré jusqu'au 2027-04-30 (`CFG-P011`, puis `CFG-P012`). Rotation : nouvelle clé dans `recording_key`, l'ancienne dans `recording_previous_keys` (lecture seule).
- **Séquestre** : perdre la clé maîtresse, c'est perdre tous les enregistrements qu'elle enveloppe ; un credential lié au TPM disparaît avec la carte mère. Faites une copie de séquestre hors du bastion, sous scellé, avant de chiffrer le credential ([ADR-0035](../adr/0035-chiffrement-des-enregistrements.md), conséquences).
- **Volumes** : LUKS2 pour `/var/lib/ostena` et le répertoire de données de PostgreSQL ; contrôle par `lsblk` et `cryptsetup status` ([installation du core](../exploitation/core-installation.md#chiffrement-au-repos-et-sauvegardes)).
- **Sauvegardes** : chiffrées avant de quitter la machine. Leur durée de conservation borne la durée réelle de l'effacement cryptographique : une sauvegarde de la base antérieure à une purge, avec la clé maîtresse, permet encore de lire les copies du fichier purgé. Alignez-la sur `recordings_days` ou documentez l'écart.

## 4. Pseudonymisation de l'export SIEM (R8b)

Sans réglage, les collecteurs de `[[audit.outputs]]` ne reçoivent aucun nom : l'UUID des personnes et des références que seul le bastion ouvre ([ADR-0036](../adr/0036-pseudonymes-de-la-chaine-d-audit.md)). Une adresse partagée par deux personnes y a deux références. Pour corréler par adresse, par compte ou par nom sans les envoyer, réglez :

```toml
[core.audit]
siem_pseudonym_key = { credential = "siem-pseudonym.key" }
```

```bash
sudo ostena ca key new-mac --out siem-pseudonym.key
sudo systemd-creds encrypt --with-key=tpm2 --name=siem-pseudonym.key siem-pseudonym.key /etc/ostena/ca/siem-pseudonym.key.cred
```

Les collecteurs reçoivent alors, en plus, `ps-` suivi de 32 chiffres hexadécimaux pour les champs `name`, `display_name`, `directory_dn`, `principal`, `account`, `reason`, l'adresse de `client_addr`, `peer_addr` et `source` (port retiré) et l'acteur d'un administrateur ou d'un pair (`ostena_audit::siem::PSEUDONYMIZED_TEXT`, `PSEUDONYMIZED_ADDRESS`). La clé est distincte de la clé des commandes (`CFG-V016`) et ne quitte pas le core. La chaîne elle-même ne change pas.

`siem_names = true` envoie les noms **en clair** à la place des pseudonymes. Le core le journalise à chaque démarrage (`audit.siem_names`) ; les deux réglages ensemble sont refusés (`CFG-V012`). Un nom reçu par le SIEM y reste après l'effacement du compte.

Ce qui reste et ce que cela implique pour le SIEM : [conservation hors produit](conservation-hors-produit.md#export-siem).

## 5. Motif de rejeu (R8a)

Rien à régler : le rôle `audit` qui rejoue la session d'un autre utilisateur doit donner un motif (`?reason=…`, 10 à 256 caractères, sans caractère de contrôle), écrit **en clair** dans `recording.viewed` avec le rôle et l'adresse du poste. Sans motif : `WEB-E013`, rien n'est lu ni écrit. La personne retrouve ces consultations dans l'export de ses données.

Recommandations organisationnelles : un motif qui renvoie à un dossier (numéro d'incident, de ticket, de demande de la personne) plutôt qu'à un nom ; une revue périodique des `recording.viewed` par le DPO ou le RSSI (dans l'export vérifié : `ostena audit verify … --json`, ou dans le SIEM).

## 6. Droit d'accès : export par personne (R6)

```bash
ostena login                                                   # compte du rôle audit
ostena audit user-export jdupont --out jdupont-2026-12-08.json # source/nom pour un compte d'annuaire
ostena audit user-export jdupont --out jdupont.json --since 2026-06-01   # long historique
```

- Format `ostena-user-export/1` (JSON) : fiche, présence des facteurs (jamais un secret), clés WebAuthn sans clé publique, rôles, groupes, droits, règles, demandes d'accès, sessions, sceaux des enregistrements, événements de la chaîne au format OCSF. Répondez à une demande d'accès **avant** d'effacer le compte : un compte effacé n'a plus de nom, son export n'est plus possible. Le contenu des enregistrements n'y est pas : la personne les visionne avec un auditeur, dans le portail.
- Fichier en mode 0600, jamais écrasé ; son SHA-256 est gardé dans la chaîne (`user.data_exported`), écrite avant que le document parte. 32 Mio au plus (`AUTH-E011`).
- Les données purgées et les époques retirées n'y sont plus : pour ces dernières, chercher dans l'export de l'époque conservé hors du bastion.
- Transmettez le document par un canal sûr, puis supprimez la copie de travail. Détail : [vérification de l'audit](../exploitation/audit-verification.md#données-dune-personne-droit-daccès).

## 7. Information : `[core.notice]` (R1)

Personnalisez la mention ([textes modèles](information-des-personnes.md)) ; le journal du core ne doit plus montrer `CFG-W001` au démarrage. Les durées écrites doivent être celles du § 1.

Pour le RDP natif, préférez la RD Gateway (`[core.rdp_files] mode = "gateway"`) à la porte directe : c'est la seule qui affiche la mention dans le client ([détail](information-des-personnes.md#où-elle-saffiche)).

## 8. Rôles et habilitations

- Laissez `core.admin.allow_role_cumulation = false` : le rôle `audit` reste séparé des rôles qui accordent des accès (`admin`, `policy`). Un accord donné pour un seul compte (portail, ou `role-grant --despite-advice`) est écrit dans l'audit et rappelé à chaque démarrage : préférez-le à l'option, qui vaut pour tous. L'option exige en production une justification (`role_cumulation_justification`, `CFG-P023`) et est journalisée à chaque usage (`admin.role_cumulation_used`).
- Limitez le nombre de comptes du rôle `audit` ; donnez-le par `ostena core user role-grant <compte> audit` et retirez-le au départ.
- Identifiants inconnus des refus de connexion : seuls la longueur et une empreinte sont gardées ; un auditeur peut vérifier un nom donné par `ostena audit hmac` (tracé par `audit.name_hmac_computed`).

## 9. Gel pour contentieux

```bash
sudo -u ostena ostena core retention hold add <session> --reason "dossier n° …, demande du service juridique"
sudo -u ostena ostena core retention hold list
sudo -u ostena ostena core retention hold remove <session> --reason "clôture du dossier n° … le …"
```

Motif de 10 à 256 caractères, écrit dans la chaîne (`retention.hold_added`, `retention.hold_removed`). Un gel bloque aussi le retrait de l'époque qui nomme la session, et des suivantes : levez-le dès qu'il n'a plus d'objet.

## 10. Départ d'un administrateur

1. **Le jour du départ**, désactivez la personne dans l'annuaire, ou par `ostena core user disable <nom>` pour un compte local. Ses sessions sont révoquées, son mot de passe, son secret TOTP et ses clés WebAuthn supprimés.
2. **Rien d'autre à faire** : `accounts_days` jours après, la purge efface le compte (`user.erased`).
3. **Sur demande d'effacement** (art. 17), sans attendre l'échéance, lancez `ostena core user erase <nom> --reason "<motif>"` ([commande complète](../exploitation/core-installation.md#effacement-des-comptes)). Notez le motif et la date dans votre registre : le bastion n'en garde que l'empreinte.

L'effacement est refusé pour un compte actif, un compte lié à une session gelée, ou un compte que sa source présente encore : retirez-le d'abord de l'annuaire. Les noms de la personne derrière la chaîne d'audit partent avec le compte ; effacez-la aussi des répertoires des noms gardés à part ([comment](conservation-hors-produit.md#exports-de-la-chaîne-et-époques-retirées)). Ce qui reste ensuite est décrit dans les [limites connues](inventaire-des-donnees.md#limites-connues).

# Information des personnes enregistrées

> Textes modèles à adapter avec le DPO. Ce n'est pas un avis juridique (voir le [README](README.md)). Chaque blanc `[[…]]` est à remplacer ; les phrases qui engagent l'organisme (par exemple « ne sert pas à évaluer votre activité ») ne restent que si elles sont vraies chez vous.

Le RGPD (art. 13) et le Code du travail (L1222-4 : aucune information concernant personnellement un salarié ne peut être collectée par un dispositif qui n'a pas été porté préalablement à sa connaissance) imposent d'informer les personnes **avant** l'enregistrement. Deux niveaux :

1. une **mention courte**, affichée par le bastion à chaque connexion (`[core.notice]`) ;
2. une **notice complète**, remise par l'organisme (charte d'administration, contrat de prestation, intranet), vers laquelle la mention peut renvoyer.

## 1. Mention courte : `[core.notice]`

### Où elle s'affiche

- sur la **page de connexion du portail** (servie par `GET /api/v1/notice`) ;
- dans le **portail, avant un accès RDP natif** : le premier **Mot de passe unique** ou **Fichier .rdp** demandé dans une session du portail affiche la mention, et le grant n'est demandé qu'après **Continuer**. Elle n'est pas répétée tant que la page n'est pas rechargée ni la session fermée. Sans section `[core.notice]`, il n'y a pas d'étape de plus. Si la mention est illisible (réseau), aucun grant n'est demandé et l'erreur est affichée : le grant vient du même serveur, l'attente ne coûte donc rien, et personne n'ouvre une session enregistrée sans l'information ;
- en **bannière SSH** de chaque agent, avant l'authentification (`SSH_MSG_USERAUTH_BANNER`) : `ssh` l'affiche avant de présenter le certificat. Le core la pousse aux agents par le tunnel ; ils l'appliquent à chaque connexion (`agent.notice_applied`).
- en **message de consentement de la RD Gateway** ([MS-TSGU], § 2.2.10.21), avant l'ouverture du canal : le client l'affiche et attend l'accord de la personne, deux minutes au plus. Refuser ferme le tunnel, sans session ni enregistrement. Le journal de l'agent dit ce qu'il en a été (`tsg.tunnel_opened`, champ `notice`) : `sent`, ou `unsupported` pour un client qui n'annonce pas savoir l'afficher et qui se connecte alors sans elle. L'affichage par `mstsc` et Windows App reste à constater au laboratoire.

Ce que les protocoles ne permettent pas :

| Accès natif | Message de la passerelle à la personne | Ce que fait Ostena |
|---|---|---|
| RDP direct (`compte#cible` ou fichier `.rdp` en mode direct) | aucun avant l'ouverture de la session : ni [MS-RDPBCGR], ni CredSSP, ni les propriétés des fichiers `.rdp` n'en portent | le portail affiche la mention avant de délivrer le grant ; rien dans le client, ce que seule la RD Gateway permet (`[core.rdp_files] mode = "gateway"`) |
| VNC natif | aucun dans RFB ([RFC 6143](https://www.rfc-editor.org/rfc/rfc6143)) | le nom du bureau, que les clients montrent en titre de fenêtre, dit « session enregistree / recorded session » : un rappel, pas la mention |

Ces deux portes demandent un grant. Pour RDP, le portail le délivre après avoir affiché la mention (ci-dessus). Pour **VNC natif**, le grant ne s'obtient que par l'API (`POST /api/v1/access`, canal `vnc-native`) : ni le portail ni la ligne de commande ne le proposent, aucun écran ne montre donc la mention à ce moment. Un client de l'API affiche `GET /api/v1/notice` avant de demander un grant `rdp-direct`, `rdp-file` ou `vnc-native` ; à défaut, remettez la notice complète et la charte **avant** le premier accès.

Les écrans du portail le rappellent à l'ouverture : le terminal SSH annonce que ce qu'il affiche est enregistré, pas les frappes ; les bureaux RDP et VNC, que l'écran est enregistré, ni le clavier ni la souris.

### Réglage

```toml
[core.notice]
fr_file = "/etc/ostena/notice.fr.txt"   # ou fr = """…""" ; obligatoire si la section est écrite
en_file = "/etc/ostena/notice.en.txt"   # ou en = """…""" ; à défaut, le texte français
```

Règles (`CFG-V023`) : texte brut UTF-8, 4 096 octets au plus par langue, aucun caractère de contrôle autre que la fin de ligne (tabulation comprise), aucune marque bidirectionnelle ou invisible. Sans la section, le texte modèle du dépôt (`crates/ostena-common/notice/information.fr.txt` et `information.en.txt`) est affiché tel quel ; tant qu'un blanc `[[…]]` reste, le core écrit l'avertissement `CFG-W001` à chaque démarrage en production. Une modification prend effet au redémarrage du core. Détail : [installation du core](../exploitation/core-installation.md#information-des-personnes-enregistrées).

### Texte proposé (français, environ 1 800 octets)

C'est le texte modèle livré (`crates/ostena-common/notice/information.fr.txt`), qui correspond au comportement actuel du produit (voir l'[inventaire](inventaire-des-donnees.md)).

```text
Information sur l'enregistrement de vos sessions d'administration

Ce bastion d'administration contrôle et trace les accès aux systèmes qu'il protège. Il enregistre :
- vos connexions, vos demandes d'accès et vos actions d'administration (identifiant, adresse du poste, dates, cibles, résultat), dans un journal d'audit scellé ;
- vos sessions SSH : ce que le terminal affiche ; une commande lancée directement (exec) figure dans l'enregistrement, et le journal n'en garde qu'une empreinte ; vos frappes ne sont pas enregistrées ;
- vos sessions RDP et VNC : l'image de l'écran ; ni le clavier ni la souris ;
- vos sessions d'applications web : l'adresse des pages demandées, sans leur contenu.

Finalité : sécurité du système d'information, traçabilité et preuve des opérations d'administration. [[Ce dispositif ne sert pas à évaluer votre activité.]]
Base légale : [[base légale du traitement, par exemple l'intérêt légitime de l'organisme]].
Responsable du traitement : [[nom et adresse de l'organisme]].
Durée de conservation : [[par exemple 6 mois pour les enregistrements et 1 an pour le journal d'audit]].
Destinataires : les seules personnes habilitées au rôle d'audit du bastion [[et, le cas échéant, les autres destinataires]]. Toute consultation de vos enregistrements par un tiers est motivée et tracée, y compris une recherche par mots dans ce qu'ils montrent. Un superviseur habilité peut observer une session en cours : vous en êtes averti pendant qu'il regarde, et c'est motivé et tracé.
Vos droits : vous pouvez accéder aux données qui vous concernent, en demander la rectification, la limitation ou vous opposer au traitement, en écrivant au délégué à la protection des données : [[adresse de contact du DPO]]. Vous pouvez adresser une réclamation à la CNIL.
```

Les durées écrites doivent être celles de `[core.retention]` ; si l'export SIEM conserve plus longtemps, le dire (« le journal d'audit est copié dans l'outil de supervision de sécurité, sous pseudonyme, pendant [[durée]] »).

### Texte proposé (anglais)

```text
Notice on the recording of your administration sessions

This administration bastion controls and records access to the systems it protects. It records:
- your logins, access requests and administration actions (identifier, workstation address, dates, targets, outcome), in a sealed audit log;
- your SSH sessions: what the terminal displays; a command run directly (exec) is in the recording, and the log keeps only a keyed hash of it; your keystrokes are not recorded;
- your RDP and VNC sessions: the screen image; neither keyboard nor mouse;
- your web application sessions: the address of the pages requested, not their content.

Purpose: information system security, traceability and proof of administration operations. [[This system is not used to assess your performance.]]
Legal basis: [[legal basis, for example the legitimate interest of the organisation]].
Controller: [[name and address of the organisation]].
Retention: [[for example 6 months for recordings and 1 year for the audit log]].
Recipients: only the persons holding the audit role of the bastion [[and other recipients, if any]]. Any viewing of your recordings by someone else is justified and logged. An authorised supervisor may watch a session in progress: you are told while they watch, and it is justified and logged.
Your rights: you may access the data about you, ask for its rectification or restriction, or object to the processing, by writing to the data protection officer: [[DPO contact address]]. You may lodge a complaint with the CNIL.
```

## 2. Notice complète (charte, intranet)

Modèle à intégrer à la charte d'administration ou à remettre aux prestataires.

> **Enregistrement des accès d'administration par le bastion `[[nom]]`**
>
> **Pourquoi.** `[[Organisme]]` protège l'administration de ses systèmes d'information par un bastion : tout accès d'administration aux systèmes `[[périmètre]]` passe par lui. Le bastion vérifie votre identité et vos droits, ouvre la session à votre place et en garde la trace, pour détecter et analyser les incidents de sécurité et prouver les opérations réalisées. `[[Il ne sert pas à évaluer votre activité ou votre productivité.]]`
>
> **Ce qui est enregistré.**
> - Votre compte : identifiant, nom d'affichage, source (annuaire, fournisseur d'identité ou compte local), rôles, groupes et droits, et les éléments de votre second facteur (secret TOTP chiffré, clés WebAuthn, jamais en clair).
> - Vos connexions et sessions : date, durée, adresse IP de votre poste, cible et compte utilisés, volumes échangés, raison de fin.
> - Vos demandes d'accès, leur motif et leur numéro de ticket, et la décision de chaque approbateur, dont le nom vous est montré.
> - Vos accès d'urgence, leur motif, et la revue qu'une autre personne en fait ensuite, dont le nom et l'avis vous sont montrés.
> - Le contenu de vos sessions : pour SSH, ce que le terminal affiche (y compris les commandes lancées directement et les noms des fichiers transférés, pas leur contenu) ; pour RDP et VNC, l'image de l'écran ; pour les applications web, l'adresse des pages demandées, sans leur contenu. **Vos frappes au clavier, vos mouvements de souris et leurs instants ne sont jamais enregistrés.** Ce qui s'affiche à l'écran, y compris ce que vous tapez lorsqu'il s'affiche, figure dans l'image ou le texte.
> - Un journal d'audit scellé de ces événements, dont l'intégrité peut être vérifiée.
>
> **Qui y a accès.** Vous, pour vos propres sessions, depuis le portail. Les personnes habilitées au rôle d'audit `[[fonction]]`, qui ne consultent l'enregistrement de votre session qu'en indiquant un motif, lui-même enregistré. Les superviseurs `[[fonction]]` voient quelles sessions sont en cours ; ils peuvent vous écrire, couper une session, et l'observer en direct en indiquant un motif. Le journal enregistre chacun de ces actes. **Votre session vous avertit tant que quelqu'un l'observe** ; une session qui ne peut pas vous avertir (client RDP ou VNC natif, application web) ne s'observe pas. Les administrateurs techniques du bastion `[[équipe]]`, pour son exploitation. `[[Le centre de supervision de sécurité reçoit une copie du journal, sous pseudonyme.]]`
>
> **Combien de temps.** Enregistrements des sessions : `[[durée]]`. Journal d'audit : `[[durée]]` (et jusqu'à `[[durée d'une époque]]` de plus, le temps de clore la période en cours). Sessions et connexions : `[[durée]]`. Votre compte : jusqu'à votre départ, puis `[[durée]]` ; votre mot de passe et votre second facteur sont supprimés dès sa désactivation (sous trois jours si l'annuaire ne fait que ne plus le montrer). À l'échéance, les enregistrements sont supprimés et rendus illisibles dans toutes leurs copies (destruction de leur clé). Une session visée par un contentieux peut être conservée au-delà, sur décision motivée et tracée. `[[Copies hors du bastion : SIEM, archives, sauvegardes, durées.]]`
>
> **Vos droits.** Vous pouvez demander les données qui vous concernent : un auditeur produit un export de votre fiche, de vos droits, de vos sessions et des événements du journal qui vous concernent, et vous pouvez visionner vos enregistrements. Vous pouvez demander la rectification de vos données d'identité (auprès de la source : annuaire, fournisseur d'identité), la limitation ou vous opposer au traitement ; le journal scellé et les enregistrements, qui servent de preuve, ne sont ni modifiés ni supprimés avant leur échéance `[[sauf …]]`. Contact : `[[DPO]]`. Réclamation : CNIL (www.cnil.fr).
>
> **Base légale** : `[[…]]`. **Responsable du traitement** : `[[…]]`. **Instances représentatives du personnel** : le CSE a été informé et consulté le `[[date]]`.

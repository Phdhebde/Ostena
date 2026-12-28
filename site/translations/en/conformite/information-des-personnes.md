<!-- source: eefb15ed4327 -->
# Informing the people who are recorded

> Template texts to be adapted with the DPO. This is not legal advice (see the [README](README.md)). Each blank `[[…]]` must be replaced; the sentences that commit the organisation (for example "is not used to assess your activity") stay only if they are true in your organisation.

The GDPR (Art. 13) and the French Labour Code (L1222-4: no information personally concerning an employee may be collected by a system that has not been brought to their attention beforehand) require people to be informed **before** the recording. Two levels:

1. a **short notice**, displayed by the bastion at each connection (`[core.notice]`);
2. a **full notice**, handed over by the organisation (administration charter, service contract, intranet), to which the short one can refer.

## 1. Short notice: `[core.notice]`

### Where it is displayed

- on the **sign-in page of the portal** (served by `GET /api/v1/notice`);
- in the **portal, before a native RDP access**: the first **One-time password** or **.rdp file** requested in a session of the portal displays the notice, and the grant is requested only after **Continue**. It is not repeated as long as the page is not reloaded or the session closed. Without a `[core.notice]` section, there is no extra step. If the notice cannot be read (network), no grant is requested and the error is displayed: the grant comes from the same server, so waiting costs nothing, and nobody opens a recorded session without the information;
- as the **SSH banner** of each agent, before the authentication (`SSH_MSG_USERAUTH_BANNER`): `ssh` displays it before presenting the certificate. The core pushes it to the agents through the tunnel; they apply it at each connection (`agent.notice_applied`).
- as the **consent message of the RD Gateway** ([MS-TSGU], § 2.2.10.21), before the channel is opened: the client displays it and waits for the person's agreement, two minutes at most. Refusing closes the tunnel, without a session or a recording. The log of the agent says what happened (`tsg.tunnel_opened`, field `notice`): `sent`, or `unsupported` for a client that does not announce that it can display it and that then connects without it. The display by `mstsc` and Windows App remains to be observed in the laboratory.

What the protocols do not allow:

| Native access | Message from the gateway to the person | What Ostena does |
|---|---|---|
| Direct RDP (`compte#cible`, account#target, or `.rdp` file in direct mode) | none before the session opens: neither [MS-RDPBCGR], nor CredSSP, nor the properties of `.rdp` files carry one | the portal displays the notice before issuing the grant; nothing in the client, which only the RD Gateway allows (`[core.rdp_files] mode = "gateway"`) |
| Native VNC | none in RFB ([RFC 6143](https://www.rfc-editor.org/rfc/rfc6143)) | the name of the desktop, which clients show as the window title, says "session enregistree / recorded session": a reminder, not the notice |

These two doors require a grant. For RDP, the portal issues it after displaying the notice (above). For **native VNC**, the grant can be obtained only through the API (`POST /api/v1/access`, channel `vnc-native`): neither the portal nor the command line offers it, so no screen shows the notice at that moment. A client of the API displays `GET /api/v1/notice` before requesting a grant `rdp-direct`, `rdp-file` or `vnc-native`; failing that, hand over the full notice and the charter **before** the first access.

The screens of the portal give a reminder when they open: the SSH terminal announces that what it displays is recorded, not the keystrokes; the RDP and VNC desktops, that the screen is recorded, not the keyboard nor the mouse.

### Setting

```toml
[core.notice]
fr_file = "/etc/ostena/notice.fr.txt"   # or fr = """…"""; mandatory if the section is written
en_file = "/etc/ostena/notice.en.txt"   # or en = """…"""; failing that, the French text
```

Rules (`CFG-V023`): plain UTF-8 text, 4,096 bytes at most per language, no control character other than the end of line (tabs included), no bidirectional or invisible mark. Without the section, the template text of the repository (`crates/ostena-common/notice/information.fr.txt` and `information.en.txt`) is displayed as is; as long as a blank `[[…]]` remains, the core writes the warning `CFG-W001` at every start in production. A change takes effect when the core restarts. Details: [core installation](../exploitation/core-installation.md#informing-the-people-recorded).

### Proposed text (French, about 1,800 bytes)

This is the template text delivered (`crates/ostena-common/notice/information.fr.txt`), which matches the current behaviour of the product (see the [inventory](inventaire-des-donnees.md)). Its English counterpart follows.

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

The periods written must be those of `[core.retention]`; if the SIEM export keeps data longer, say so ("the audit journal is copied into the security monitoring tool, under a pseudonym, for [[period]]").

### Proposed text (English)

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

## 2. Full notice (charter, intranet)

Template to be included in the administration charter or handed to contractors.

> **Recording of administration accesses by the bastion `[[name]]`**
>
> **Why.** `[[Organisation]]` protects the administration of its information systems with a bastion: every administration access to the systems `[[scope]]` goes through it. The bastion verifies your identity and your rights, opens the session in your place and keeps a trace of it, to detect and analyse security incidents and to prove the operations carried out. `[[It is not used to assess your activity or your productivity.]]`
>
> **What is recorded.**
> - Your account: identifier, display name, source (directory, identity provider or local account), roles, groups and rights, and the elements of your second factor (encrypted TOTP secret, WebAuthn keys, never in clear).
> - Your connections and sessions: date, length, IP address of your machine, target and account used, volumes exchanged, reason for the end.
> - Your access requests, their reason and their ticket number, and the decision of each approver, whose name is shown to you.
> - Your emergency accesses, their reason, and the review that another person makes of them afterwards, whose name and opinion are shown to you.
> - The content of your sessions: for SSH, what the terminal displays (including the commands launched directly and the names of the files transferred, not their content); for RDP and VNC, the image of the screen; for web applications, the address of the pages requested, without their content. **Your keystrokes, your mouse movements and their timing are never recorded.** What is displayed on the screen, including what you type when it is displayed, is in the image or the text.
> - A sealed audit journal of these events, whose integrity can be verified.
>
> **Who has access to it.** You, for your own sessions, from the portal. The people authorised for the audit role `[[function]]`, who view the recording of your session only by giving a reason, itself recorded. The supervisors `[[function]]` see which sessions are in progress; they can write to you, cut a session, and watch it live by giving a reason. The journal records each of these acts. **Your session warns you as long as someone is watching it**; a session that cannot warn you (native RDP or VNC client, web application) cannot be watched. The technical administrators of the bastion `[[team]]`, to run it. `[[The security operations centre receives a copy of the journal, under a pseudonym.]]`
>
> **For how long.** Recordings of the sessions: `[[period]]`. Audit journal: `[[period]]` (and up to `[[length of an epoch]]` more, the time to close the current period). Sessions and connections: `[[period]]`. Your account: until you leave, then `[[period]]`; your password and your second factor are deleted as soon as it is disabled (within three days if the directory merely no longer shows it). At the term, the recordings are deleted and made unreadable in all their copies (destruction of their key). A session concerned by a dispute can be kept longer, by a decision that is justified and logged. `[[Copies outside the bastion: SIEM, archives, backups, periods.]]`
>
> **Your rights.** You can ask for the data that concern you: an auditor produces an export of your record, of your rights, of your sessions and of the events of the journal that concern you, and you can watch your recordings. You can ask for the rectification of your identity data (from the source: directory, identity provider), for the restriction of the processing, or object to it; the sealed journal and the recordings, which serve as evidence, are neither modified nor deleted before their term `[[except …]]`. Contact: `[[DPO]]`. Complaints: CNIL (www.cnil.fr).
>
> **Legal basis**: `[[…]]`. **Controller**: `[[…]]`. **Staff representative bodies**: the works council was informed and consulted on `[[date]]`.

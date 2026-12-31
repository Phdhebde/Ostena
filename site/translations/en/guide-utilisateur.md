<!-- source: 2c078467ac35 -->
# User guide

This guide is for the administrators who go through the Ostena bastion to reach their resources: Linux and Windows servers, VNC desktops, web consoles. It describes the web portal, the native clients (SSH, RDP, VNC) and the most common error messages.

Installing and setting up the bastion is the job of the operations team: see [docs/exploitation](exploitation/). The technical choices are in the [ADRs](adr/README.md).

## 1. Principles

- **You never receive the password of a resource.** The bastion decides, then hands you a **grant**: a signed token, **usable once**, valid for **60 seconds**, which carries the authorisation and never the secret. The gateway of the group of resources (the agent) then opens the session to the target with its own secrets.
- **Every session is traced.** What the terminal or the screen shows is recorded, encrypted at rest and sealed in the audit chain. What is recorded and for how long is stated by the information notice, on the sign-in page of the portal, before each SSH connection, before the first Remote Desktop access requested in the portal and when opening an `.rdp` file that goes through the RD Gateway.
- **Rights are limited in time.** A right has an end date. It may also have a time window, for example working days from 8 am to 6 pm. The session is cut at the end of the right or of the window, with a warning 15 seconds before for SSH.
- **The bastion decides at each connection.** An alias, an `.rdp` file or a tab left open gives no access: removing a right also cuts the sessions already open, within 30 seconds at most.

In this guide, *resource* means a machine or an application registered in the inventory, and *account* one of its accounts (`root`, `CORP\adm`…). The address `bastion.exemple.local` is an example: your administrator gives you the real one.

## 2. The portal

### 2.1 Signing in

Open the address of the portal in a recent browser. The sign-in page (**Hello**) offers, depending on the settings of your organisation:

- **Username**, **Password** and **Six-digit code**: the code displayed by your authenticator application (TOTP). The clock of your phone must be right, within 30 seconds. **Enter** confirms.
- **Use my security key** (FIDO2), instead of the code, if you have registered one (section 2.7). First enter the username and the password.
- **Continue with …**: an identity source of your organisation (OIDC or SAML provider). On the way back, the screen **One more step** asks for a six-digit code or your security key, unless the source already attests a multi-factor authentication that the bastion accepts. **Use a password** and **Another way** switch from one mode to the other.
- **Continue with …** for the Windows session (Kerberos): on a machine of the domain whose browser is configured for the portal, your Kerberos ticket replaces the username and the password. The second factor is still asked for.

The language (French or English) and the theme (**Auto**, **Light** or **Dark**) are set at the bottom of this page, then in your account. An inactive session expires by itself.

Some actions (accepting a request, authorising a computer, adding or removing a key) require an authentication **less than 5 minutes** old. The portal then displays **Is it really you?**: enter your password and a code again, use your key (**Confirm with my key**), or go through your identity source again (**Confirm with my identity source**).

At the top of every page: **Home**, **Passwords** if the vault can display them, **My requests**, **History** and, if you have a role, **Administration**, whose menu is on the left, one part unfolded at a time; at the top of its pages, a breadcrumb says where you are and takes you back. The **bell** tells you what is waiting for an answer from you, and takes you there. The circle with your initials opens your **account**: security keys, display, **Authorise a computer**, **Sign out** and, depending on your roles, **Administration** and **All the sessions**.

### 2.2 Home: your destinations

The home page shows your **destinations**, the most recently used first: one per account and per resource. A destination carries the display name chosen by the administrator or, failing that, the name of the resource. The technical name (`root@srv-lab01`) is always in the details, and it is the one to give to a native client.

**One click opens the session.** The search field (**Type a name**) accepts the display name, the resource or the account; the **Enter** key opens the first destination found. Only the first 500 destinations are displayed: type a name to find the others.

Under the name, the portal says what will open:

| Label | What a click does |
|---|---|
| **Terminal** | opens an SSH terminal (section 2.4) |
| **Windows desktop** | opens an RDP desktop (section 2.5) |
| **Remote screen** | opens a VNC desktop (section 2.5) |
| **Web application** | opens the application in a new tab (section 2.6) |
| **With your usual client** | the access is served only to a native client: the click opens the details (section 3) |
| **Closed at this hour. Ask** | the time window is closed: the click prepares a request (section 2.8) |
| **Closed from this network** | the access opens only from a specific network, and you are elsewhere |
| **Request waiting**, **Opens …** | a request is waiting for a decision, or is accepted for later |

The **…** button of a destination opens its **details**: the end date of your authorisation, the maximum length of a session, one button per type of access (**Open the terminal**, **Open the Windows desktop**, **Open the remote screen**, **Open the application, in a new tab**), and what you need to connect **With Remote Desktop** or **With your SSH client** (section 3). When a destination has several types of access, a click on its name opens the first one in this list: Windows desktop, remote screen, terminal, application.

### 2.3 During a session

On opening, a passage screen names the destination and reminds you of what is recorded. If it fails, it gives the reason, a code to pass on to your support, and **Try again** or **Ask for the access**.

The session then fills the whole window, on a dark background. A pill, above the remote screen, gives the name of the destination, the **time left** and **Leave**. A click on the name opens its options:

- **Full screen, or leave it**;
- **Go elsewhere without leaving**: back to the home page, the session stays open in the tab. It appears at the bottom of the page under **Right now**, with **Go back**. It still counts among your sessions and remains subject to its deadline.

**Ctrl+Alt+Shift+F12** gives the keyboard back to the portal. The portal warns you when less than five minutes are left. At the end, it says why the session stopped and offers **Go back** or **Go elsewhere**.

Closing the tab, reloading it or signing out of the portal closes the sessions open in that tab.

### 2.4 Terminal

The session lasts at most the maximum length set by your right, bounded by the end of its time window. Before an announced cut, a warning appears in the terminal. What the terminal displays is recorded, not your keystrokes.

Copy and paste follow the habits of the browser. File transfers, port and agent forwarding are not offered in the portal: use your SSH client (section 3.1) if your right includes them.

**Terminal suited to a screen reader**, in your account, makes the terminal readable by a screen reader.

### 2.5 Windows desktop and remote screen

**Windows desktop (RDP)**: the desktop opens at the size of the window. The gateway authenticates to the target server for you: no password is asked for. The clipboard follows the functions of your right.

**Remote screen (VNC)**: the target imposes its resolution. The desktop is shared: the other viewers of the target are not disconnected. The clipboard follows the functions of your right.

In both cases the screen is recorded, neither the keyboard nor the mouse.

Some web applications also open in this page, in an **isolated browser**: you use them like a remote desktop. The screen and the requests are recorded, neither your keystrokes nor the mouse; you can watch the session again in the history. Depending on your right:

- **copy and paste** text, with the usual shortcuts;
- **give a file**: when the application asks for one, the portal opens a window where you choose it;
- **get a file**: your browser saves it, in your downloads;
- **print**: you receive a PDF, to open and print on your own machine.

The name and the fingerprint of each file are recorded. Nothing of the session stays in this browser: you sign in to the application again each time.

**Keyboard layout (RDP)**: the portal announces the layout of your keyboard to the server, so that each key gives its character. It recognises it through the browser (Chrome, Edge) or, failing that, by its language. If the characters displayed are not those of your keys, choose yours in your account, **Keyboard of the Windows desktops**, then open the desktop again. **The server's own** announces nothing. The choice stays in this browser.

### 2.6 Web application

The application opens in a new tab. If the browser blocks it, the portal displays a link, **open the application**, valid for one minute and only once.

The application is served by the gateway, which keeps its cookies: they never reach your browser. What you will notice:

- a redirection to a site outside the list of the application is blocked (error `502`, code `WPX-E004`);
- an application declared **read-only** refuses any modification (`403`, `WPX-E003`);
- an application that reads a cookie in JavaScript may not work: report it to the operations team.

When the operations team has set it up, the application opens **already signed in**: you do not have to know its password. If a page says that automatic sign-in is impossible, enter nothing and pass its code (`WPX-E015` to `WPX-E017`) on to the operations team. If the session of the application expires, close the tab and open the application again from the portal.

Each request is logged, without its body, header values or URL parameters. The journal is read in **History**, button **See the journal**.

### 2.7 Your account: computers and security keys

**Authorise a computer** is for `ostena login --device` (section 3.1): enter the code displayed by your terminal (`BCDF-GHJK`), then **Continue**. The portal asks **Is this your computer?** and shows the **fingerprint of the key**, the address of the machine and the time of the request.

> Answer **Yes, it is mine** only if the fingerprint is the one your terminal displays; otherwise **No, refuse**. Never accept a code you did not ask for: the computer that displays it would open a session in your name.

**Your security keys** registers a FIDO2 key (a name of 1 to 64 characters, then **Add this key**) or removes one (**Remove**). The key replaces the six-digit code. The code still works: keep your authenticator application as a backup.

**To your taste** sets the theme, the language and the terminal suited to a screen reader.

### 2.8 Access requests and approval

An access **outside its time window**, or that your rights do not cover, can be requested: from the home page (closed destination) or from **My requests**, button **New request**. The request is written like a sentence:

- **I want to go to** a closed destination, or **another destination…**: you then give the **Machine**, the **Account** and the **Type of access**;
- the **start**: **from the approval**, **tonight at 10 pm**, **tomorrow at 8 am** or **another date…**, at most 7 days ahead;
- **for**: from 15 minutes to 12 hours;
- **I also need to**: what else you will do in the session, depending on the type of access. In SSH: transfer files, forward ports, the key agent or the display. On an RDP desktop: paste to the machine, copy from the machine, exchange files through the drives of your own machine (with a native RDP client only). On a VNC desktop: the clipboard. In a web application: upload or download files, modify, and copy or paste when it opens in an isolated browser. Nothing is ticked in advance: ask only for what you need;
- **to**: the reason, from 10 to 500 characters, mandatory. The person who decides reads it, and it is kept;
- **Ticket number**, if your organisation uses them: the number of the change or of the incident, in the format shown under the field. Some destinations require it (`APR-E013`). Put nothing else in it.

**Send** submits the request. It is **Waiting**, then **Accepted**, **Refused**, **No answer** (no decision after one hour by default) or **Cancelled** (button **Cancel the request** as long as it is waiting). A message in the portal tells you the decision, without any email. You can have only one request waiting per account and per protocol, and 20 at most in all.

Some destinations require the approval of **two different people**. **My requests** then displays the progress, for example one approval out of two, and from whom. The access opens only at the second approval, to be given before the request expires; "from the approval" counts from this second one. A single refusal is enough to end the request.

A request never lifts a **prohibition**: if a rule forbids you the access, the request is refused at once (`APR-E003`).

**Administration**, then **Requests to approve** (`policy` role only) presents the waiting requests of other people, with their reason and their nature (**A right leads there, but it needs an agreement right now.** or **Beyond the granted rights.**). **Accept** opens a temporary access for the period requested; **Refuse** requires a word of at least 10 characters (**A word for this person**). Nobody decides on their own request. The screen also shows what else the person wants to do, their ticket number and, when two approvals are needed, how many have been given, by whom and with what comment. After yours, "Approval recorded. Another person must still accept.": the request leaves your list and stays open for the others. Check the ticket in your own tool: the bastion verifies only its form, unless your organisation has connected it to the ticketing tool. A badge in the menu shows the number of waiting requests.

Once the request is accepted, the destination opens from the home page. The session is cut at the end of the period granted.

#### In an emergency

Some closed destinations open at once, without approval, when waiting is not possible: details of the destination, **In an emergency**, or the link **Open as an emergency** in the request form. If the button is not there, your rule does not provide for it: send a request.

- Give the reason, then confirm your identity. The access opens for the duration displayed, not to be exceeded.
- An **alert** is sent immediately, your sessions are recorded, and **another person** then checks this access. You will read their opinion in **My requests**.
- Finished earlier? **My requests**, **End the access**.
- The number of emergency accesses is limited, per person and for everyone. If the review of the previous one is late, you cannot open another.

**Emergency accesses** (`policy` role only), in **Administration**, lists the accesses of other people to review; the bell tells you about them. You can end one if it is still open, then say whether it was **Justified** or **Not justified**, with what you checked (at least 10 characters). The person concerned reads this note.

#### Seeing a password

**Passwords** appears in the menu if your organisation has enabled it. It is for use **outside Ostena** only, for example at the console of an appliance: to connect through the bastion, open the destination, without any password.

1. Choose the **Account**, give the **Reason** and, if needed, the **Ticket number**, then **Send**. The list shows only the accounts you can open right now.
2. Another person accepts or refuses; two, for some destinations.
3. Once the request is accepted, you have one hour to **Show** it, only once. The portal may ask you to confirm your identity.
4. The password stays on the screen for 60 seconds; **Hide now** erases it earlier. **Copy** puts it in your clipboard: empty it afterwards, the portal does not.

The vault changes this password at the time displayed, even if you are still using it. Do not write it down.

If you have the `policy` role, the requests of others are at the top of this screen. Before accepting, ask yourself whether an ordinary session would not be enough: with a password, nothing is recorded.

**Vault**, in the administration, shows the accounts whose password the vault keeps, and those that need something done first. The page of an account tells its history and lets you **change the password now**. An incident is dealt with on the vault.

### 2.9 History and replay

**History** (**Your last visits**) lists your latest sessions by day, those of the portal and those of a native client ("with a native client"): time, length, type of access, reason for the end when it is not an ordinary one, technical name and state of the recording:

| Recording | Meaning |
|---|---|
| **Recording** | the session is open |
| **Sealed recording** | complete recording, sealed in the audit chain |
| **Incomplete recording** | the session was cut (gateway stopped, link lost): you can replay what was written |
| **No recording** | nothing was recorded |

**Watch** opens the player:

- **terminal**: the recorded terminal, with the command run if there is one and the list of **markers** set during the session;
- **Windows desktop and remote screen**: the recorded screen;
- **web application**: the button is **See the journal**, the list of requests relayed or refused.

Controls: **Play**, **Pause**, **Restart** and **Speed** (1×, 2×, 4×, 8×); **Back to the list** closes the player. The player reads the recording in 4 MiB pieces, as it goes: a recording of several gigabytes is replayed without loading the whole file in the browser. The fingerprint of the recording is compared with its seal before the first image; a modified recording is refused (`WEB-E012`).

**Search the content** finds what was displayed in a finished SSH session, or an address requested in a web application:

- Type whole words: `iptables`, `10.1.2.3`, `sshd_config`. All of them must be present. Between quotation marks, the text must follow exactly: `"rm -rf /srv"`. The beginning of a word is not enough.
- Each result shows the line found and its neighbours. **Watch** opens the replay just before that moment.
- A session in progress cannot be found, nor can the content of a Windows desktop or a remote screen, which is only an image. A session that has just ended can be found after a few seconds.
- With the `audit` role, **In the sessions of everyone** searches everywhere, with a reason. The audit journal keeps the reason and each session shown, not the words searched for. The replay takes the same reason.

**All the sessions** (`audit` role only), in **Administration**, shows the latest sessions of everyone, with a search by person, account or machine. Watching someone else's session requires a **reason** of 10 to 256 characters (reference of an incident, a request or a control), then **Watch with this reason**. The reason is written in clear in the audit journal, like every replay, and it is visible to the person concerned.

**Live sessions** (`supervisor` role only), in **Administration**, lists the sessions open right now, for everyone. **Write** displays a line in the session of the person; **Watch** shows their screen or their terminal live, with a reason, and the person is told; **Cut** ends it at once, with a reason kept in the audit journal. The person keeps their right of access: they can open another session.

If a supervisor writes to you, their message appears at the bottom of your session, or in your terminal with a native SSH client. If they watch your session, the banner displays "Watched live" for as long as they are looking; a native SSH client writes a line at the beginning and at the end. If they cut your session, the page tells you so; the reason is not displayed, ask your security team for it.

Some destinations require a supervisor: their details say so. The session opens in the browser and you see it, with the message "Waiting for a supervisor". Nothing you type is transmitted, or kept for later, as long as no supervisor is following the session. They are notified in their portal; if they leave, the message comes back.

### 2.10 Help

The **?** button in the header opens this guide and those for the operations team, in the portal, without Internet access. **Find a title** filters the list; a link to a section keeps its address, which you can pass on. In the portal, the guides are in French.

## 3. Native clients

Native clients are the ones you already use: OpenSSH, the Remote Desktop client of Windows (`mstsc`), a VNC client that supports VeNCrypt. No module has to be installed, apart from the `ostena` binary for SSH.

### 3.1 SSH with certificates

The bastion accepts neither a password nor a bare key in SSH: only an **OpenSSH certificate** of 8 hours at most, which `ostena login` obtains for you. The details (files, options, errors) are in [connexion-administrateur.md](exploitation/connexion-administrateur.md). In short:

```bash
# First time: address of the core, root handed over by the administrator (check its fingerprint).
ostena login --core core.exemple.local:8445 --root root.pem --user jdupont --install-include
# Afterwards:
ostena login              # password, then one-time code
ostena login --device     # no password in the terminal: confirm in the portal (section 2.7)
```

The connection names the account and the resource before the name of the bastion:

```bash
ssh root@srv-lab01@bastion.exemple.local
scp file root@srv-lab01@bastion.exemple.local:/tmp/
ssh 'CORP\adm@win-lab01'@bastion.exemple.local   # account with a special character: quotes
```

`ostena config ssh` writes aliases for the accesses you hold: `ssh srv-lab01`, or `ssh postgres.db01` when the resource has several accounts. Run it again when your rights change.

Transfers (`scp`, `sftp`), port forwarding (`-L`, `-R`), agent forwarding (`-A`) and X11 (`-X`) go through only if your right carries the matching function. Otherwise the request is refused and the session goes on. Each file transferred by `sftp` or `scp` is noted in the recording of the session: name, size and SHA-256 fingerprint, never its content. With `rsync`, only the command is noted.

Your right may limit the size of each file. A file that is too large is refused with a message saying that it exceeds the maximum size of the right, the others go through and the session goes on; the beginning of a refused file may remain on the destination, delete it. Under a limit, `rsync` and appending to a file (`put -a`) are refused: use `scp` or `sftp`. In a web application, the upload is refused (`WPX-E018`) or the download is interrupted.

`ostena logout` revokes the session on the bastion, which cuts the SSH sessions that depend on it, then erases the key and the certificate from your machine.

### 3.2 Native RDP: `account#target` and grant

The Windows gateway can listen in RDP (port 3389, or another port given by the operations team). Your client connects to it with a user name `account#resource` and, as the password, a grant.

1. On the home page, open the details of the destination (**…** button) then, under **With Remote Desktop**, click **One-time password**. The portal displays the **User name** (`CORP\adm#win-lab01`) and the **One-time password**, each with a copy button, and the seconds left.
2. In your RDP client, connect to the gateway (`passerelle.exemple.local`, or `passerelle.exemple.local:port`), with this name and this password, **within 60 seconds**.

The first time in a session of the portal, the **information notice** of your organisation is displayed before the password (or the `.rdp` file): read it, then **Continue**. The 60 seconds start only afterwards. If it cannot be read, nothing is issued: try again.

The keyboard layout is that of your client.

The grant works only once: reconnecting requires a new grant. Network Level Authentication (NLA) is mandatory. The Restricted Admin and Remote Credential Guard modes and automatic reconnection are refused (`RDP-E031`). The certificate of the gateway is issued by the root of the bastion, which your machine must know (deployment by group policy or Intune).

### 3.3 Signed `.rdp` file

**.rdp file**, in the same place, downloads a file signed by the bastion, usable once. Open it with your RDP client within the seconds shown:

- **through the RD Gateway** (the most common setting): the file contains the token, there is no password to enter;
- **in direct mode**: the file points to the `account#resource` door of section 3.2; paste the one-time password displayed by the portal when the client asks for it.

The client verifies the signature of the file and the certificate of the gateway: do not accept a warning about an unknown file or certificate, tell the operations team. If `.rdp` files are not set up on the bastion, the button answers `ACC-E011`.

### 3.4 RD Gateway

The RD Gateway of the Windows gateway (port 443) carries RDP inside HTTPS, which gets through firewalls that only let the web pass. It is set by the `.rdp` file of section 3.3: you have nothing to configure.

Before opening the session, your client displays the **information notice** of your organisation: what is recorded, why, for how long. You have two minutes to accept it; beyond that, or if you refuse, no session is opened and nothing is recorded: download a new file. A client that cannot display this message connects without it; the session is recorded in the same way. For direct RDP (section 3.2), which has no equivalent message, the portal displays it.

The gateway accepts only the token of the file (or, if the operations team has enabled it, the grant as a password over TLS); NTLM authentication to the gateway and the UDP transport are refused. The server name requested must be that of the resource of the token (`TSG-E005`).

### 3.5 Native VNC

The gateway can listen in **RFB 3.8 with VeNCrypt** (TLS 1.3, subtype *X509Plain*). Your VNC client must support VeNCrypt and trust the root of the bastion; clients without encryption and the classic VNC challenge authentication are not accepted.

- **User name**: `resource` or `account#resource`;
- **Password**: a VNC grant for the native channel, valid for 60 seconds and only once.

The portal does not have a button for this grant yet: it is obtained through the API of the portal (`POST /api/v1/access`, protocol `vnc`, channel `vnc-native`), see the [OpenAPI reference](../crates/ostena-core/api/openapi.json). The **remote screen** of the portal (section 2.5) remains the simplest way.

VNC cannot display the information notice: the title of the window is the reminder ("`resource` - session enregistree / recorded session").

If access is refused, the client displays only "acces refuse": the cause is in the journal of the gateway.

## 4. Common error messages

The bastion answers with a short code (`PREFIX-Ennn`). For a refused access, the portal gives only a generic message; the precise cause goes into the audit chain, where the operations team finds it. Give the code and the time when you report a problem.

### 4.1 Signing in

| Code | Message or cause | What to do |
|---|---|---|
| `AUTH-E001` | wrong username, password or code | check what you typed and the clock of the phone; after several failures the account is locked for a while |
| `AUTH-E002` | too many attempts | wait one minute |
| `WEB-E001` | session of the portal expired or revoked | sign in again |
| `WEB-E004` | required role missing | ask the administrator for the role |
| `WEB-E007`, `WEB-E011` | sensitive action: authentication too old | confirm your identity (section 2.1) |
| `WEB-E005` | computer code unknown, expired or already used | run `ostena login --device` again |
| `SSO-E002` | sign-in expired or opened in another browser | start again from the sign-in page |
| `SSO-E003`, `SSO-E009` | the identity source refuses, or your account is not admitted on the bastion | contact the administrator |
| `SSO-E004` | identity source unreachable | try again later |
| `SSO-E010` | no one-time code enrolled | contact the administrator |
| `WAN-E005` | security key disabled (possible copy) | contact the administrator |
| `LOGIN-E001`, `LOGIN-E005` | (`ostena login`) core unreachable, or root different from the pinned one | check the address and the root ([connexion-administrateur.md](exploitation/connexion-administrateur.md)) |

### 4.2 Access

| Code | Message or cause | What to do |
|---|---|---|
| `POL-E001` | no rule allows you this access | send a request (section 2.8) |
| `POL-E007` | access outside its time window | send a request, or wait for the window to open |
| `POL-E008` | access closed from this network | connect from the intended network, or see the administrator |
| `POL-E002` | the policy refuses the access (prohibition, or function removed) | a request will not help: contact the person in charge of the policy |
| `ACC-E003` | your login session has been revoked | log in again (`ostena login`, or the portal) |
| `ACC-E005` | account disabled | contact the administrator |
| `ACC-E006` | no valid right on this account | check the account and the resource, or send a request |
| `ACC-E009` | too many access requests | wait one minute |
| `INV-E001`, `INV-E003` | unknown resource or account | check the spelling (`account@resource`) |
| `GTW-E003` | no gateway connected for this group of resources | tell the operations team |
| `GTW-E004` | link too slow: session cut | open the session again; tell the operations team if it happens again |
| `GTW-E008`, `GTW-E009` | session not resumed after a cut ("Reconnecting…") | open the session again from the home page |
| `APR-E004` | access already authorised | open it from the home page |
| `APR-E007` | request already decided, expired or cancelled | send a new request if needed |
| `APR-E012` | a request is already waiting for this account and this protocol | wait for its decision, or cancel it |
| `APR-E013` | this destination requires a ticket number | complete the request; if you are approving a request sent before this requirement, refuse it and have it sent again |
| `APR-E014` | malformed ticket number | follow one of the formats shown under the field, capital letters included |
| `APR-E015` | you have already accepted this request | another person must accept |
| `APR-E016` | ticket required, but no format configured | tell the operations team |
| `APR-E017` | the ticketing tool does not recognise this ticket for this access | check the number and the state of the ticket |
| `APR-E018` | the ticketing tool does not answer | try again later; tell the operations team |
| `EMG-E005` | no rule provides for an emergency here | send a request |
| `EMG-E006`, `EMG-E007` | limit of emergency accesses over 24 hours reached | send a request |
| `EMG-E008` | the review of your previous emergency access is late | ask someone with the `policy` role for it |
| `CKO-E004` | no right on this account at the moment | request the access first (section 2.8) |
| `CKO-E023` | a supervisor must follow the sessions of this account | open a session in the portal: the password is not displayed |
| `CKO-E018`, `VLT-E007` | request expired or already served | send a new request |
| `CKO-E019` | an approval is no longer valid (person gone or without the role) | send a new request |
| `CKO-E024` | this password is not displayed from this network | connect from the intended network |
| `VLT-E010` | password being changed, or seen by another person | try again later; tell the operations team if it lasts |

### 4.3 Sessions and replay

| Message or code | Cause | What to do |
|---|---|---|
| "The maximum length of the session was reached." | end of the right, of its window or of the maximum length | open a session again, or send a request |
| "The access was revoked." | right removed, login session revoked | contact the person in charge of the policy |
| "The session was closed after a period of inactivity." | inactivity | open a session again |
| "The session was cut by an error (recording included)." | the recording could no longer be written: the bastion cuts rather than leaving a session without a trace | open it again; tell the operations team if it happens again |
| "The resource cannot be reached." | target switched off, off the network or outside the scope allowed to the gateway | check the target; tell the operations team |
| `WEB-E012` | recording different from its seal | tell the operations team: the `ostena-verify` tool checks the chain |
| `WEB-E013` | replay of someone else's session without a valid reason | enter a reason of 10 to 256 characters |
| `SCH-E001` | searching in sessions is not enabled on this bastion | ask an administrator |
| `SCH-E002` | search too long | narrow down the words, the machine or the period |
| `SCH-E003` | too many searches in progress | try again in a moment |
| `WEB-E014` | too many replays in progress, on the bastion or from you | close the other replays or try again in a moment |
| `REC-E005` ("The recording stops here") | incomplete recording | normal for a session that was cut; the rest does not exist |

### 4.4 Native clients

| Code or symptom | Cause | What to do |
|---|---|---|
| SSH: `Permission denied (publickey)` | certificate missing or expired, or access refused | run `ostena login` again; check `account@resource` |
| SSH: transfer or forwarding request refused | function missing from your right | request the function, or do without |
| `RDP-E027` | client without NLA, or old RDP security | enable NLA (default setting of recent clients) |
| `RDP-E028` | user name without `#`, or malformed | enter `account#resource` |
| `RDP-E029`, `RDP-E030` | grant missing, already used, expired or refused | ask for a new grant (**One-time password**) and paste it within 60 seconds |
| `RDP-E031` | mode of the client refused (Restricted Admin, Remote Credential Guard, automatic reconnection) | disable this mode in the client |
| `TSG-E002` | gateway client using NTLM or UDP | open the `.rdp` file of the portal as it is |
| `TSG-E004` | token missing, expired or already used | download a new `.rdp` file |
| `TSG-E005` | server requested different from the resource of the token, or session of the portal revoked while the notice was being read | do not modify the `.rdp` file; sign in to the portal again and download a new one |
| VNC: "acces refuse" | grant refused, or name of another resource | ask for a new grant; check the user name |
| `ACC-E014` | someone else is using this account, or has just left it: the machine must first close their session | try again in a few minutes |
| `ACC-E015` | this machine requires a sign-in to Microsoft at each session | open it in the portal |
| `ACC-E012` | a supervisor must follow these sessions | open it in the portal; a web application of this kind is not accessible |
| `ACC-E011` | `.rdp` files not enabled on the bastion | use **One-time password**, or open the **Windows desktop** in the portal |

## 5. Good practices

- Close your sessions and sign out of the portal (**Sign out**, `ostena logout`) at the end of your work.
- Never pass on a grant, an `.rdp` file or a computer code: they open a session in your name.
- Give useful reasons (reference of a ticket or an incident): they are read by the person who decides, and kept.
- Report any unexpected certificate warning instead of accepting it.

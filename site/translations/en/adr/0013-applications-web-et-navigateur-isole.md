<!-- source: 4b3c7a652230 -->
# ADR-0013: Web applications through an isolated browser

- **Status**: Proposed; amended by [ADR-0030](0030-applications-web-par-proxy-isole.md) (accepted on 2026-12-07)
- **Date**: 2026-11-16
- **Revision**: 2026-12-07, ADR-0030: the isolated browser is no longer the only mode. It becomes **mode 3**, reserved for the untrusted consoles and planned for v1; milestone M3 delivers **mode 1**, an isolated proxy (dedicated origin per session, cookies kept by the bastion, headers imposed, origins authorised per application), described by ADR-0030, which answers the objection below. The rest of this ADR describes mode 3 and remains its reference.
- **Amendment**: 2026-12-25, results of the prototype of the sandbox (milestone M5, line 9): minimal root, `MemoryDenyWriteExecute` kept, policy corrected, latency measured beyond the objective (end of the document)
- **Amendment**: 2026-12-25, implementation of the display and of the inputs (milestone M5, line 13a): configuration in two files, unit proven, real events, limits (end of the document)
- **Amendment**: 2026-12-25, recording of the screen with the requests, live watch, search (milestone M5, line 13b) (end of the document)
- **Amendment**: 2026-12-25, clipboard, files and printing to PDF; proof that nothing remains (milestone M5, line 13c) (end of the document)

## Context

A good part of the administration goes through web consoles: hypervisors, server controllers (BMC), network and storage equipment, monitoring, consoles of controllers and of HMIs in industrial environments. The grant already provides for the protocol 4 "Web" (ADR-0004) and the framing provides for the "web application" sessions in the portal (ADR-0006). What remains is to decide how the gateway serves them.

Two approaches are possible:

- **Reverse HTTP proxy**: the gateway relays the requests, and it is **the administrator's browser that runs** the HTML and the JavaScript of the console. This is light. But a console that is compromised, or simply vulnerable (XSS, booby-trapped JavaScript dependency), then runs its code on the administration machine, the one that holds the most sensitive accesses. The proxy must also rewrite the URLs, the cookies and the `Origin` headers to make the target pass under the origin of the portal, which creates a surface of confusion between the portal and the targets.
- **Isolated browser**: a browser runs on the gateway, in a disposable sandbox specific to the session. The administration machine receives only images and sends only keyboard and mouse inputs, through the frames of ADR-0006, as for RDP or VNC. No code of the target runs on the machine.

Particular constraints:

- **Footprint**: a browser costs hundreds of MiB per session. This is out of all proportion with the few MiB of the agent (ADR-0007).
- **Latency**: the target is 10 ms added at p99 on the browser side, whereas the screen must be captured and encoded.
- **Unit of the agent**: it is hardened with `MemoryDenyWriteExecute`, `RestrictNamespaces` and a system call filter (ADR-0007). These protections are inherited: a browser launched by the agent can neither compile its JavaScript on the fly nor create its own sandbox. They must not be removed from the agent.
- **Scope**: the control of ADR-0005 applies to all the drivers. Yet a browser opens connections by itself (subresources, redirections) and resolves the names itself.
- **Offline**: the browser is not a Cargo dependency. `cargo deny` does not control it, and it must be possible to update it in an air gap.

## Decision

### Isolated browser only

> **Amended by ADR-0030**: this section stood as the choice of a single mode. The reverse proxy comes back as mode 1 (milestone M3), with the measures of ADR-0030 against the objection below; the isolated browser becomes mode 3 (v1), for the consoles that one does not want to let run on the user's machine.

`ostena-webproxy` serves the web applications **only through an isolated browser**. The reverse HTTP proxy is rejected: it would make the code of the targets run on the administration machine, which goes against the very purpose of the bastion. There is therefore no "native" access to the web applications: they always go through the portal.

The browser is **Chromium**, without a display (`--headless`), driven by the **Chrome DevTools Protocol** (CDP). It is free software (BSD licence), it is available in the Debian repositories, and the CDP provides everything needed: capture of the screen, injection of the inputs, interception of the downloads and of the file pickers.

### Linux only

The role exists only on the **Debian 12+** agent. Under Windows, the configuration that enables it is refused at start. A sandbox of the same level under Windows (AppContainer, job objects, firewall per process) will require a separate ADR.

### Separation of privileges: an isolation service

The browser is **never a child of the process of the agent**. A second service, `ostena-webiso`, launched by the same binary (`ostena webiso run`), takes care of it:

- **Account**: system user `ostena-web`, distinct from `ostena`. It has access neither to the key of the agent, nor to its configuration, nor to the anti-replay journal.
- **Unit**: same protections as the agent, except three that are lifted because the sandbox needs them:
  - `RestrictNamespaces` authorises the user, network, mount, PID and IPC namespaces;
  - `SystemCallFilter` admits what is needed to create them;
  - `MemoryDenyWriteExecute` is kept if the prototype shows that Chromium in a mode without JIT (see below) works with it, and removed otherwise. The measurement will settle it, and this ADR will be completed accordingly.
- **Dialogue**: the agent talks to the service through a Unix socket in `/run/ostena-webiso/` (mode 0660, shared group), with a check of the uid of the caller (`SO_PEERCRED`), as for the control plane (ADR-0007). The agent sends the description of the session (starting URL, authorised origins, pinned fingerprints, rights, limits) and receives in return the CDP stream.
- **Absence of power**: the service sees neither a grant, nor a secret, nor the core. It is the agent that verifies the grant and that decides.

### Sandbox of each session

For each session, the service creates a process in **new user, network, mount, PID and IPC namespaces**, then launches Chromium there. The code that creates these namespaces lives in `ostena-platform`, the only crate authorised to use `unsafe` (with `// SAFETY:` and one test per block).

- **File system**: read-only root. The Chromium profile (`--user-data-dir`) and the download folder are in a `tmpfs` specific to the session, destroyed at the end. No state survives from one session to another: neither cookies, nor cache, nor passwords.
- **Network**: the network namespace contains **only the loopback**. The only way out is a relay that listens on `127.0.0.1` in the session and transmits to the scope proxy of the agent (next paragraph), through a Unix socket on the file system.
- **Resources**: a cgroup v2 per session, with a ceiling of memory (`memory.max`), of CPU (`cpu.max`) and of number of processes (`pids.max`). Exceeding the memory ceiling kills the session, not the agent.
- **Chromium's own sandbox**: it stays active. `--no-sandbox` is forbidden, without an option to allow it.
- **Driving**: the CDP goes through `--remote-debugging-pipe` (descriptors 3 and 4). **No debugging port is opened**, not even on the loopback.
- **JavaScript without JIT**: Chromium is launched with `--js-flags=--jitless`. This removes the compilation on the fly, from which come a large part of the flaws exploited in JavaScript engines, at the price of lower performance on the heavy consoles.

### Policy of Chromium

A managed policy, mounted read-only in the mount namespace of the session, sets:

- only the schemes `https` and `http` towards the authorised origins (`URLAllowlist`), all the rest being blocked (`URLBlocklist` to `*`), including `file:`, `chrome:` and `devtools:`;
- developer tools, extensions, password manager, autofill, synchronisation, printing and audio disabled;
- QUIC disabled (`--disable-quic`): everything goes through the scope proxy over TCP.

### Scope proxy in the agent

Chromium is configured to send everything to an HTTP proxy (`--proxy-server`). **This proxy runs in the agent**, not in the isolation service. It accepts only `CONNECT host:port` (and the requests in clear HTTP if the target is declared in `http`) and, for each connection:

1. checks that the host and the port are among the **authorised origins of the session**;
2. passes the target through `ostena-scope`: strict parsing, single resolution, floor, pinning of the address (ADR-0005);
3. connects only to the pinned address.

Chromium therefore never resolves a name itself, and the scope control applies to each subresource and to each redirection, not only to the starting URL. The proxy **does not decrypt TLS**: it needs no crypto, and the verification of the certificate of the target remains with Chromium.

The parser of the `CONNECT` requests reads network data: it has its `cargo-fuzz` target.

### Certificates of the targets

Security by default, as for RDP (ADR-0003): a web target must present a certificate valid for the customer's PKI, or a pinned key.

- **Customer's PKI**: the authorities of the configuration are imported in the store of the profile of the session.
- **Pinning**: for a target without a PKI (self-signed certificate of a server controller, for example), the inventory carries the SHA-256 fingerprint of the public key (SPKI), passed to Chromium through `--ignore-certificate-errors-spki-list`. Only this key is accepted, and only for this session.
- **Refusal**: ignoring all the certificate errors is not offered.

### Display and inputs

- **Display**: capture through `Page.startScreencast`, in JPEG (codec `Jpeg` of ADR-0006), each image acknowledged (`Page.screencastFrameAck`). This acknowledgement regulates the rate naturally: Chromium does not send more images than the link can carry. H.264 will come with `ostena-recorder`.
- **Inputs**: the keyboard, mouse and touch frames are translated to `Input.dispatchKeyEvent`, `Input.dispatchMouseEvent` and `Input.dispatchTouchEvent`. The scheduler of ADR-0006 keeps the priority of the inputs over the images.
- **Size**: a request to change the size from the portal becomes `Emulation.setDeviceMetricsOverride`.

### Rights of the grant

Each right is refused by default and applied by the agent:

| Right (ADR-0004) | Effect |
|---|---|
| clipboard to the target (bit 0) | paste through `Input.insertText` |
| clipboard from the target (bit 1) | not supported at first: always refused |
| upload of files (bit 2) | file picker intercepted (`Page.setInterceptFileChooserDialog`) and fed by the file frames |
| download of files (bit 3) | downloads authorised (`Browser.setDownloadBehavior`) in the `tmpfs`, then transmitted by the file frames |
| redirections of drives, printer, audio, SSH ports and agent (bits 4 to 8) | not applicable: always refused |

### Frozen and controlled browser

- **Source**: the package `chromium` of Debian, installed by the package manager of the customer, from their local mirror in an air gap. It follows the Debian security fixes.
- **Minimum version**: the service refuses to start under a minimum version set in the configuration, and reports the version to the core at each session. A version older than `agent.web.max_browser_age_days` (60 days by default) triggers an alert, without blocking.
- **SBOM**: `cargo xtask sbom` adds the version of Chromium expected, outside the Cargo tree.

### Configuration

New section `[agent.web]`, disabled by default:

| Key | Default | Role |
|---|---|---|
| `enabled` | `false` | enables the role (refused under Windows) |
| `browser_path` | `/usr/bin/chromium` | binary of the browser |
| `min_browser_version` | to be set | minimum version accepted |
| `max_sessions` | 2 | simultaneous web sessions |
| `memory_max_mib` | 1536 (1024 before the amendment of 2026-12-25) | memory ceiling per session |
| `cpu_max_percent` | 100 | CPU ceiling per session (100 = one core) |
| `allow_jit` | `false` | enables the JavaScript JIT again: **weakening**, logged and refused in production mode |

The validation codes (`CFG-V0xx`, `CFG-P0xx`) are assigned in the configuration PR.

### Audit events

| Event | Content |
|---|---|
| `web.session_started` | jti, target, version of the browser, limits applied |
| `web.navigation` | origin and path of each top-level navigation, **without the query nor the fragment**, which can carry tokens |
| `web.connect_denied` | host, port and cause (origin not authorised, or code `SCP-E0xx`) |
| `web.certificate_denied` | host and SPKI fingerprint presented |
| `web.clipboard_to_target` | length only |
| `web.file_uploaded`, `web.file_downloaded` | name, size, SHA-256 |
| `web.transfer_denied` | direction and missing right |
| `web.sandbox_failed` | cause (memory, crash, version refused) |
| `web.session_ended` | reason, duration, maximum memory reached |

### Outside the scope of this ADR

- **Injection of credentials** in the console: it depends on the vault. It will be the subject of a separate ADR. Constraint already set: the secret enters the sandbox of the session, never the administration machine.
- **Video recording** of the sessions: with `ostena-recorder`.
- **Clipboard from the target**.
- **Windows agent**.

### Split into PRs

1. This ADR.
2. Section `[agent.web]`: reading and validation, tests.
3. Scope proxy in the agent, testable without a browser, with its fuzz target.
4. Service `ostena-webiso` and sandbox (`ostena-platform`), tested under Debian 12.
5. Minimal CDP client (on the `serde_json` already present in the *workspace*), capture of the screen and inputs towards the frames of ADR-0006.
6. Rights of the grant, transfers and audit events.

## Consequences

- The administration machine never runs code of the web targets. A compromised console stays confined in a disposable sandbox, without a network access other than the authorised origins, without a persistent state and without a way to the agent.
- The scope control applies to each connection of the browser, subresources and redirections included.
- **Footprint**: each session costs of the order of a few hundred MiB, **to be measured** at the prototype and to be published in this ADR. The ceiling `max_sessions` and the cgroup bound the consumption. The web sessions call for a sizing separate from the agent, and the footprint at rest of the agent does not change: the browser runs only during a session, in another service.
- **Latency**: the capture through JPEG images will probably not reach 10 ms added at p99. **This is a deviation to measure and to report**, with two leads if it is confirmed: H.264, or sending back only the modified zones.
- **Establishment**: the launch of Chromium in a new sandbox must fit in the 5 s of establishment. To be measured too.
- **Without JIT**, the consoles very heavy in JavaScript will be slower. Enabling the JIT again remains possible in development, not in production.
- **External dependency**: the security rests in part on a Chromium kept up to date, which `cargo deny` does not control. The version check and the ageing alert stand in for it. The customer must integrate this package in their cycle of fixes.
- **Second service**: there is one more systemd unit to install and to harden, and a group shared between `ostena` and `ostena-web`.
- **Verification**:
  - unit tests of the scope proxy and of the translation of the inputs;
  - proptest properties and fuzz target on the parsing of the `CONNECT` requests;
  - integration tests under Debian 12: a page that tries to reach an unauthorised origin, a metadata address, `file:` or a local port is blocked and logged; a certificate that is not pinned is refused; the `tmpfs` is empty after the session;
  - benches of footprint per session, of latency input → image and of establishment time, displayed in CI.

## Amendment of 2026-12-25: what the prototype shows (milestone M5, line 9)

A throwaway prototype launched Chromium 159 in the sandbox described above, driven by the CDP. **Mode 3 is feasible without weakening the agent**, with corrections to the original decision.

### What is proven

Ordinary account, `no_new_privs`, new user, network, mount, PID, IPC and UTS namespaces, no capability.

| Question | Finding |
|---|---|
| Does Chromium's own sandbox stay active, nested in ours? | Yes: the rendering processes have their own user namespace and a seccomp filter |
| Does the driving go through descriptors? | Yes: no debugging port listens |
| Does `MemoryDenyWriteExecute` hold? | **Yes with `--jitless`** (`PR_SET_MDWE` of the kernel). Without `--jitless`, the page does not display. The unit therefore keeps this protection, and `allow_jit` would oblige to lift it |
| Is the network closed? | Yes: the loopback alone. A page that aims at `127.0.0.1`, `[::1]`, `169.254.169.254`, `10.0.0.1` or another name reaches only the scope proxy, which refuses |
| Does anything remain? | No process, no file outside the `tmpfs` of the session after its end |

### Measurements

Virtual machine with 4 cores without a GPU, page of 720 cells in 1280 × 800, 100 keystrokes, local proxy.

| | One session | Four at once |
|---|---|---|
| Launch to the CDP | 0.3 s | 0.5 to 0.7 s |
| Launch to the first image of the page | 0.4 to 0.5 s | 0.8 to 1.2 s |
| Memory (PSS) | 418 MiB | 276 to 417 MiB each |
| Keystroke to the image received, p50 | 16 to 17 ms | 17 ms |
| Keystroke to the image received, p99 | 19 to 22 ms | 22 to 24 ms |

Without JIT, a computing loop is 5 to 6 times slower (520 ms instead of 91 ms).

### What changes in the decision

1. **The root is no longer that of the system read-only.** In a first version, `file:///etc/passwd` was displayed. The root of the session is now a `tmpfs` that contains only `/usr`, the fonts, the browser, four inert devices and the policy, read-only; the old root is detached (`pivot_root`).
2. **`DeveloperToolsAvailability` is not set.** At its value "disabled", Chromium also refuses the driving through descriptors. The tools remain out of reach: no port, no interface, `devtools:` blocked.
3. **`URLBlocklist` to `*` does not block `chrome:`.** These pages will be named in the policy, and the agent in addition controls each top-level navigation through the CDP.
4. **Chromium calls its own services** (component updates, time, suggestions) despite the options that cut them. The proxy refuses them: this refusal is expected, logged at the detail level only, and does not fill the audit chain.
5. **Footprint**: `memory_max_mib` goes from 1,024 to 1,536 by default, to let a heavy console live; count 0.5 GiB per session in the sizing.

### Deviation to report: the latency

The keystroke takes 16 to 17 ms at p50 and 19 to 24 ms at p99 to produce an image **before** the network. The objective of 10 ms at p99 on the browser side is therefore **not met** in mode 3, as the ADR feared. The global requirement (less than 20 ms) is not met either at p99 in all the cases. A complete image weighs 181 KiB at this format. The trial with the options that lift the frame rate limit improved nothing.

These 16 ms are the time that Chromium takes to draw the page, which the person would wait for in part on their own machine. The share of the bastion will be measured by comparison in PR 13a. Leads, in order: send only the modified zones, then H.264.

### Not proven

- `cgroup v2`: the machine of the prototype is in v1. Ceilings and death of the session when they are exceeded remain to be shown.
- The package `chromium` of Debian 12: the prototype uses a Chromium of the same origin, built differently.
- The systemd unit itself, its system call filter, the SPKI pinning and the file transfers.

## Amendment of 2026-12-25: implementation, display and inputs (milestone M5, line 13a)

Mode 3 opens from the portal, from end to end. Instructions: [navigateur-isole.md](../exploitation/navigateur-isole.md).

### What replaces the original decision

1. **Two configurations.** The service reads `/etc/ostena/webiso.toml`, section `[webiso]` (the keys of the table "Configuration", without `enabled`, plus `socket_dir` and `agent_account`), refused beside another role (`CFG-V031`). The agent has only two paths, in `[agent.web.isolated]`. `browser_path` is `/usr/lib/chromium/chromium`: `/usr/bin/chromium` is a script that reads options outside our control.
2. **No shared group.** Each side creates its socket in its own folder (`/run/ostena-webiso` and `/run/ostena-egress`, mode 0711) and checks the uid of the other (`SO_PEERCRED`). The agent admits at the way out of a session only the account that answered it as the service.
3. **The page presents the grant itself**, as for a desktop (ADR-0020): no launch URL, no throwaway origin, hence no need of `core.web.apps_domain`. The resumption after a cut (ADR-0041) works. `POST /api/v1/access` and the catalogue carry `isolated`.
4. **No secret**: an isolated application is in `auth = none`. Any other value is refused at the registration.
5. **Messages of the tunnel, version 8** (ADR-0008): the field `isolated` of the web parameters. The core does not present such a grant to an older agent (`INV-E008`), which would take it for an application of the proxy.
6. **Whole images** in JPEG, at the size of the page of the portal. The modified zones and H.264 remain leads.

### The systemd unit

`ostena-webiso.service`, delivered by the package `ostena-agent` and disabled. Proven with systemd, with these differences from the unit of the agent:

- **lifted because the kernel otherwise refuses the `/proc` of a session**: `ProtectKernelTunables`, `ProtectKernelLogs`, `ProtectProc`, `ProcSubset`. The account is ordinary and without a capability: it writes nothing in `/proc/sys`;
- **lifted for the cgroups and the machine name of each session**: `ProtectControlGroups` (the subtree is delegated by `Delegate=`), `ProtectHostname`;
- **call filter**: `@system-service`, plus `@mount`, `seccomp`, `capset` and `sethostname`;
- **added**: `PrivateNetwork=yes`. The service has no network at all.

`MemoryDenyWriteExecute` is kept.

### Real events

The table "Audit events" is replaced by:

| Where | Events |
|---|---|
| audit chain of the core | those of any session: `access.web_granted`, `gateway.opened`, `access.session_opened`, `gateway.closed`, `transcript.sealed` |
| sealed journal of the session (`web-jsonl-v1`) | each request without its parameters, each refusal with its code (`WPX-E0xx`), each destination refused once (`CONNECT`, 256 at most) |
| log of the agent | `web.isolated_opened`, `web.isolated_closed`, `web.isolated_refused`, `web.connect_denied`, `web.browser_outdated`, `web.egress_stranger` |
| log of the service | `webiso.started`, `webiso.session_ended`, `webiso.refused`, `webiso.stranger`, `webiso.browser_outdated` |

### Measurements of the implementation

Same machine as the prototype, page of 800 × 600 with a field, 200 keystrokes, two passes:

| | p50 | p99 |
|---|---|---|
| Chromium alone, driven directly | 7.1 and 7.5 ms | 9.3 and 10.9 ms |
| Through the sandbox, the service and the agent | 7.7 and 8.0 ms | 10.2 and 15.7 ms |

**The share of the bastion is about 0.5 ms at p50.** At p99, it is lost in the dispersion of Chromium. The rest is the time that the browser takes to draw, to be added to the network. The deviation from the objective of 10 ms, reported above, remains.

### Limits

- **The rights on the requests are held in Chromium** (read-only, paths, downloads), through the CDP. A page that would take control of the browser would escape them. The origins, the scope and the absence of a network are held outside it.
- **The public authorities remain admitted** by Chromium, even when the application has a fingerprint: the attacker would need a valid public certificate for this name **and** a position on the path of the agent.
- **A fingerprint holds for all the origins of the application**, not for its own alone: the option of Chromium is not per name.
- **The read-only mode** also refuses the WebSockets, the *workers* and the frames of another origin: some consoles do not display.
- **The WebSocket exchanges** are not logged one by one, only their opening.
- Recording of the screen and live monitoring: next amendment. Clipboard and files: line 13c.

## Amendment of 2026-12-25: recording, watch, search (milestone M5, line 13b)

A session of the isolated browser now records **what the person saw**, with the requests, in a single file. Format: [mkv-web.md](../formats/mkv-web.md).

### Decision on the recording

1. **One Matroska file per session**, `<session>.mkv`, `format = "mkv-web"` in `transcript.sealed`. It replaces the journal `web-jsonl-v1` for this mode: the same lines are there, at their instant, between the images. A single stream, a single seal, a single retention. The application served by the proxy keeps its journal.
2. **The JPEG as Chromium made it.** The agent checks its size in the header, without ever decoding it nor encoding it again: a hostile page makes it read no image. H.264 would have required a JPEG decoder in the agent, hence one more dependency and one more surface.
3. **One image every 500 ms at most, 128 KiB/s on average at most**: the longest session (8 h 10) fits in the limit of 4 GiB of a recording. An image that comes too early waits; the last one is always kept. What stays on the screen is therefore recorded, a display shorter than 500 ms can be missed.
4. **No recording, no session.** Beyond 1 MiB that the core has not taken, the session freezes: nothing is displayed and nothing is transmitted. Beyond 16 MiB, or if the core refuses, it is cut (`web.recording_lost`).
5. **The core knows which recording it expects**, from the access: that of a desktop is not taken for an application, nor the reverse.
6. **The session can be watched** ([ADR-0045](0045-supervision-des-sessions-en-direct.md)): it is displayed in the page of the portal, which tells the person. It is therefore also admitted where a supervisor is required, and receives their messages. `access.session_opened` carries `isolated`.
7. **The requests can be searched** ([ADR-0046](0046-recherche-dans-l-historique.md)), and a result opens the replay at that instant. The text of the images is not read.
8. **Neither keyboard nor mouse** is recorded. A password typed in a masked field does not appear; in a clear field, it is in the image.

### Two defects found on the way

- **A still page kept its old size** when the window changed: Chromium does not give a new image to a capture in progress if nothing moves. The agent stops and starts the capture again. The blinking cursor of a field hid it; it no longer blinks, so that a page at rest does not produce an image.
- **The delivered binary did not open the way out of the sandbox**, whereas that of the tests did: with musl, the standard library of Rust takes `O_PATH` for an access mode and erases it. The call is made directly, and the test of the package covers it.

### Limits of the recording

- The replay does not go back without starting again from the beginning, as for RDP.
- A supervisor sees the recorded images: two per second at most.
- Clipboard, upload, download and printing: next amendment.

## Amendment of 2026-12-25: clipboard, files, printing (milestone M5, line 13c)

### Decision on the files

1. **One function per direction**, as for a desktop: `clipboard-to-target`, `clipboard-from-target`, `upload`, `download`. Nothing by default. The printing is a download: it gives a PDF, and requires `download`.
2. **The clipboard holds only here.** Behind the proxy, the application is displayed in the browser of the user's machine, and no right holds back a copy. The core therefore removes these two functions from the grant of an application in `proxy` mode, even if the rule gives them: a right displayed must hold.
3. **Text only**, 256 KiB at most. No HTML nor images: they would require reading a hostile content in the agent or on the user's machine.
4. **The page never reads the clipboard by itself.** The person's text enters it when they paste, before the key. What the page copies goes out, and it prints, only in the 10 seconds that follow an action of the person.
5. **The agent writes no file**; the sandbox, for its part, has only an in-memory file system. A download is read in the response stopped by the control of the requests, and relayed by chunks; an upload enters the page by chunks. 256 MiB at most per file, less if the right says so.
6. **The content goes through no parser** of the agent. The name is reduced to a simple name before being shown or offered at the save.
7. **Each file has its line** in the recording: direction, name, size, SHA-256, or the reason of the stop. The clipboard is not there: it leaves with the agent its direction, its size and its fingerprint.
8. **Nothing remains.** A trial with a real Chromium checks it: after a session that kept a cookie, storage, a cache, a pasted text and a file, there remains neither a process, nor a new file on the machine, and the next session of the same service finds nothing.

### Two more defects found on the way

- **A browser could survive its session.** When the agent left while the page was still, the service saw nothing of it: the closing of the input of the browser had no effect, and the session kept its place and its memory. The service now stops the browser as soon as the agent closes its side. The trial of point 8 showed it.
- **A key could overtake the pasted text** in the page of the portal, in VNC and in RDP: the application then pasted the old content. The keys now wait for the text to have left.

### Limits of the files

- These rights are applied by the agent on what the browser says. A flaw of Chromium would make it possible to pass one content for another, but not to go out without the function: the agent opens to the portal only what the grant announces.
- A right `clipboard-from-target` or `download` refused does not prevent photographing the screen, nor copying it out by hand.
- **A `download` link** to a file of the application is requested from it twice: by the page, then by the agent.
- The bastion does not analyse the files: it is not an antivirus.
- Drag and drop, folders and choice of a file through a file system API are not served.

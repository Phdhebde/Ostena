<!-- source: 0c761925e29b -->
# ADR-0048: A published application instead of the desktop (RemoteApp)

- **Status**: Proposed; implemented (line 14)
- **Date**: 2026-12-25
- **Scope**: milestone M5, line 14 of [plan-m5.md](../plan-m5.md)
- **Complements**: [ADR-0019](0019-driver-rdp-et-passthrough-navigateur.md) (RDP driver), [ADR-0028](0028-rdp-natif-et-rd-gateway.md) (native doors), [ADR-0042](0042-fermes-rds.md) (RDS farms)

## Context

A Windows server can publish an **application** instead of a desktop ([MS-RDPERP]). For many accesses, an administration console is enough: the person finds their tool at once, and does not see the rest of the server.

Two ways of showing it:

- **integrated windows**: each window of the application becomes a window of the person's machine. The client then draws the frames, the icons, the notification areas and the movements itself;
- **a single image**: the session has the size of the window or of the tab, and the application fills it.

## Decision

### 1. The agent is the RemoteApp client

The agent announces the capability to the target, requests the program and follows the windows. The browser and the native client **know nothing** of RemoteApp: they receive an image, as for a desktop. Both doors therefore work in the same way, with the existing clients, and the recording, the clipboard, the watching and the cut do not change.

- The application is **maximised** when it first opens. A window that cannot be maximised (dialogue box, small tool) stays where the target puts it, on a plain background.
- A minimised window is **restored at once**: without a taskbar, the person could not find it again.
- Moving and resizing are done on the target. The agent announces none of the optional functions of the protocol.
- The session ends when the target closes it, after the last window.

### 2. Never the desktop instead

If the application does not open, the session ends with `RDP-E040` and its cause: application not published, not found, session locked, or target that does not offer RemoteApp. An agent older than this version refuses the session (`RDP-E017`), because it does not know the field. It does not open the desktop.

### 3. The setting is on the resource

```bash
ostena core resource remote-app console-ad '||dsa'
ostena core resource remote-app console-ad 'C:\Windows\System32\mmc.exe' --arguments 'dsa.msc'
ostena core resource remote-app console-ad          # the desktop, again
```

- `||alias` designates an application **published** on the target. A path requires the target to accept unpublished programs, which Windows refuses by default.
- A resource opens **one** application. To offer several of them on the same server, one resource is registered per application, each with its display name, its accounts and its access rules. No new notion enters the policy.
- Bounds: 260 characters for the program, 2,048 for the arguments, without a control character. The arguments are **not** a place for a secret: the target and its administrators see them.
- Migration 53, reversible as long as no resource opens an application: the old version would open the desktop.

### 4. It is not a security barrier

RemoteApp changes what is **shown**, not what the account can do. From an "Open" box or the help of an application, a person can often launch something else. The rights of the account on the target, AppLocker or WDAC remain the real limit. The guide says so.

### 5. Audit

- `resource.remote_app_set` (**granting**): the resource and the program (`remote_app`), absent when going back to the desktop.
- `access.session_opened` carries `remote_app` when the resource opens an application.
- The arguments are not in the chain, like the text of an `exec` command.

### 6. Data from the target

The messages of the `rail` channel and the window orders come from a target that may be hostile. A module without input or output reads them with bounds: 1 MiB per update, 1,024 windows followed. A malformed message ends the session. Property tests and fuzz target `rdp_remote_app`.

## Solutions rejected

- **Windows integrated into the user's machine**: impossible in a browser, and the native door would have to translate the window identifiers, the icons and the movements between two connections. A lot of exposed code for a comfort of display. To be reconsidered if users ask for it.
- **Startup program of the session** (field `AlternateShell`): the policy of the target can ignore it, and nothing then says why the program did not open. The person would have the desktop.
- **Several applications per resource**: one access decision per application would be needed, hence a new notion in the policy and its explanations.

## Consequences

- No new dependency, not one more byte on the path of an ordinary desktop.
- **Known limits**: no integrated windows, no notification area, no window title in the search of the history ([ADR-0046](0046-recherche-dans-l-historique.md), section 4, announced it). The RDP recording has no room for text; adding it changes a format that `ostena-verify` and the replay read. The image, on the other hand, is recorded.
- **Not yet tried on a real Windows Server**: the exchanges are checked against a test target that follows the specification. To be played with the demonstration of the milestone.

<!-- source: 3038aa6fc5ae -->
# ADR-0061: Window of the Windows agent and invitation file

- **Status**: Accepted.
- **Date**: 2026-12-28
- **Complements**: ADR-0007 (agent service), ADR-0024 (packages of the agent), ADR-0053 (administration of the gateways)

## Context

The assistant of the portal (ADR-0053) gave two files and a long command to launch in an administrator console. This is right for a deployment with tools, but not for someone who installs a first gateway by hand: they must put the files in the right place, open the right console, then read a log to know whether all went well. Once the agent was installed, its state could be read only with `ostena agent status`.

Constraints: no network dependency, no memory taken when nobody is looking, `ostena.exe` without a graphical DLL (ADR-0009, checked by `cargo xtask check-release`), Windows Server 2016 included, licences of `deny.toml`.

## Decision

### 1. An invitation file

The portal gives **a single file**, `<gateway>.ostena`, for Windows and for Linux alike. It is a JSON: version of the format, name of the gateway, addresses of the core and of the enrolment, group, protocols, network ceiling, access to the machine itself (`own_host`, ADR-0062), certificate of the root, token, end of the token.

- `ostena agent setup --invitation <file>` reads it. It replaces all the other parameters and is refused beside them (`AGT-E020`), except `--root-fingerprint`, which then verifies its root against the record of the ceremony.
- Its content is not taken at its word: 64 KiB at most, no unknown field, and each value goes through the check of the parameter that it replaces.
- `ostena agent invitation <file>` shows what it says, fingerprint of the root included, **without the token**.
- It contains a secret, the token: single-use, 30 minutes. The portal writes it in the file without displaying it, and no command line carries it.
- Root and token travel together. Whoever replaces the file on the way can therefore connect the machine to another Ostena. The fingerprint is displayed on both sides, in the portal and in the window, for whoever wants to compare; `ROOTFINGERPRINT` does it in a deployment.
- A first enrolment that fails removes the configuration and the root that it has just written: the next attempt can carry another address. A configuration already in place is never touched.

### 2. A separate window, `ostena-agent-gui.exe`

A second executable, in the MSI, beside `ostena.exe`. It has two roles: connect the machine with the invitation, then show the state of the agent (link, open sessions, certificate, cause of a failure in plain words), with a button to start a stopped service and another to open the log.

- **No logic of the agent, no secret**: each gesture is a command of `ostena.exe` (`agent setup`, `agent status --json`, `agent invitation`), whose answer it reads. A fix of the installation therefore always holds for the packages, the console and the window.
- **Rights**: it runs as an administrator, like the commands that it launches. It asks Windows for it itself when opening, and not through its manifest: the MSI cannot launch a program whose manifest asks for it. The control plane remains closed to the others.
- **Memory**: it runs only with the window open. No icon near the clock, no start with the session, nothing more in the service.
- **Direct Win32**, without a toolkit: real Windows controls, read by a screen reader and driven by the keyboard, the density of the screen and the high contrast followed. The `unsafe` code is in `ostena-platform` (module `window`, *feature* of the same name, that only this executable asks for); the pages are in `ostena-agent-gui`, without `unsafe`, tested on all the platforms.

### 3. The MSI

- Opened **by hand**, on a machine that does not know Ostena, it places the files and opens the window. The action is in `InstallUISequence`, which a silent installation does not run. Windows Installer waits there for the action, which ends at once (`--open` launches the window apart): an action that it does not wait for does not start on Windows Server 2022 (error 1631, without a message).
- **Silent**, it takes `INVITATIONFILE=<file>`. The other properties remain.
- It registers the `.ostena` files (a double-click opens the invitation) and the shortcut « Ostena - Passerelle » (Ostena - Gateway) of the Start menu. The uninstallation removes both.

The "single binary" (ADR-0007) remains true of the product: this window is an accessory, and the agent works without it.

## Alternatives rejected

- **Window in `ostena.exe`**: the graphical DLLs would be loaded by the service, which ADR-0009 excludes.
- **Local web page**: one more port and one more authentication on a sensitive machine, for a screen that is opened twice.
- **WebView2**: absent from Windows Server 2016 and 2019 without an online installation.
- **egui, iced, Slint**: rendering by GPU or emulated, dozens of crates, partial accessibility; Slint moreover has a licence outside our list.
- **Pages of the MSI**: wixl does not build any (ADR-0024), and they would not show the state afterwards.
- **Same window under Linux**: a Debian server has no desktop. The invitation reduces the installation there to a short command.

## Consequences

- `root.pem`, `jeton.txt` and the long command disappear from the assistant. The parameters one by one remain, for the deployment tools and the existing configurations.
- The CI signs and delivers one more executable. `install-windows` opens the MSI like a person, presses the buttons, and keeps the screenshots (artefact `agent-window-*`).
- An update must replace both executables. With the window open, the silent installation succeeds all the same, with code 3010 if Windows must wait for a restart to remove the old file; it is better to close it first.
- The registration with a real core from the window is not replayed by the CI, whose test core does no enrolment. The tests of `ostena-cli` and of the portal hold this point.

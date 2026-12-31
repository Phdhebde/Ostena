<script lang="ts">
  // The assistant of a new machine (ADR-0053, ADR-0061): the system, the
  // invitation file, the installation; then the page waits for the machine
  // and shows it. The token goes from the core to the file: it is never on
  // the page.
  import { onMount, tick } from "svelte";
  import { gateways, saveFile } from "./api";
  import type { GatewayGroup, GatewayMachine, GatewaySetup, Protocol, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Here from "./Here.svelte";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import Segmented from "./Segmented.svelte";
  import { SERVED, WINDOWS_FOLDER, certified, commandOf, hostOf, invitationName, invitationOf, packagesOf, reachOf, ready } from "./gateways";
  import type { Joining, Os } from "./gateways";
  import { formatTime, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    /** The gateway the machine joins. */
    id: string;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  const TOKEN_MINUTES = 30;

  let group = $state.raw<GatewayGroup | null>(null);
  let setup = $state.raw<GatewaySetup | null>(null);
  let error = $state<string | null>(null);
  let os = $state<Os>("linux");
  let serve = $state<Protocol[]>([...SERVED.linux]);
  /** Its own ceiling: the networks of today, or the private ones. */
  let strict = $state(false);
  /** Whether it accepts to be a destination itself: as its gateway says. */
  let ownHost = $state(false);
  let host = $state("");
  let corePort = $state(8443);
  let enrollmentPort = $state(8444);
  /** The invitation saved last: the end of its token, and its choices. */
  let saved = $state.raw<{ until: number; choices: string } | null>(null);
  let copied = $state<boolean | null>(null);
  /** The machines there before: the new one is not of them. */
  let known: Set<string> | null = null;
  let arrived = $state.raw<GatewayMachine | null>(null);
  let name = $state("");

  const networks = $derived((group?.allow ?? []).flatMap((r) => r.networks));
  const joining = $derived<Joining>({
    os,
    group: id,
    gateway: group?.name ?? "",
    host: host.trim(),
    corePort,
    enrollmentPort,
    serve,
    reach: reachOf(networks, strict),
    ownHost,
  });
  const choices = $derived(JSON.stringify(joining));
  const file = $derived(invitationName(group?.name ?? ""));
  const command = $derived(setup === null ? "" : commandOf(os, setup.version, file));

  async function look(background: boolean) {
    const now = (await gateways.list(background)).groups.find((g) => g.id === id);
    if (now === undefined) {
      error = "CORE-E009";
      return;
    }
    group = now;
    known ??= new Set(now.machines.map((m) => m.id));
    const first = arrived === null;
    arrived = now.machines.find((m) => !known?.has(m.id)) ?? null;
    if (arrived !== null && first) {
      await tick();
      document.getElementById("titre-arrivee")?.focus();
    }
  }
  onMount(() => {
    void (async () => {
      try {
        const [read] = await Promise.all([gateways.setup(), look(false)]);
        host = hostOf(read.names, window.location.hostname);
        corePort = read.core_port;
        enrollmentPort = read.enrollment_port;
        ownHost = group?.own_host ?? false;
        setup = read;
      } catch (e) {
        error = onFailure(e);
      }
    })();
    // A failed look is tried again: the machine takes minutes to install.
    const timer = window.setInterval(() => void look(true).catch(() => undefined), 3000);
    return () => window.clearInterval(timer);
  });

  function choose(next: Os) {
    os = next;
    serve = [...SERVED[next]];
  }
  function invite(s: GatewaySetup) {
    // Those of the press: they may change while the core answers.
    const [now, chosen, name] = [joining, choices, file];
    void changes.run(async () => {
      const given = await gateways.token(id, TOKEN_MINUTES);
      const text = invitationOf(now, s, given);
      if (text !== null) {
        saveFile(name, text, "application/octet-stream");
        saved = { until: given.expires_at, choices: chosen };
      }
    });
  }
  async function copy() {
    try {
      await navigator.clipboard.writeText(command);
      copied = true;
    } catch {
      copied = false;
    }
  }
  function finish(event: SubmitEvent) {
    event.preventDefault();
    const machine = arrived;
    void changes.run(async () => {
      if (machine !== null && name.trim() !== "") {
        await gateways.nameMachine(machine.id, name.trim());
      }
      window.location.hash = `#gateways/${id}`;
    });
  }
</script>

<section class={`narrow ${arrived === null ? "" : "link-ready"}`} aria-labelledby="titre-gateways">
  <Here name={t("gateways.addMachine")} under={{ page: id, name: group?.name ?? null }} />
  <h1 id="titre-gateways" tabindex="-1">{t("gateways.addMachine")}</h1>
  {#if error}
    <ErrorNote code={error} />
  {:else if setup === null}
    <p class="muted">{t("app.loading")}</p>
  {:else if arrived !== null}
    <h2 id="titre-arrivee" tabindex="-1">{t(arrived.link === undefined ? "gateways.joined" : "gateways.arrived")}</h2>
    <Ring kind="drawn" />
    <p class="muted" role="status">
      {arrived.link === undefined ? t("gateways.joinedHint") : t("gateways.arrivedFrom", { address: arrived.address ?? "" })}
    </p>
    <form onsubmit={finish}>
      <div class="field">
        <label for="machine-name">{t("gateways.machineName")}</label>
        <input id="machine-name" maxlength="128" autocomplete="off" bind:value={name} aria-invalid={changes.wrong("display_name")} />
      </div>
      <ChangeNotes {changes} {session} {onFailure} />
      <button type="submit" disabled={changes.busy}>{t("gateways.finish")}</button>
    </form>
  {:else}
    {@const s = setup}
    <p class="lead">{t("gateways.addIntro")}</p>
    <ol class="steps">
      <li>
        <h2>{t("gateways.stepMachine")}</h2>
        <Segmented
          legend={t("gateways.system")}
          name="gateway-os"
          value={os}
          options={[
            { value: "linux", label: "Linux" },
            { value: "windows", label: "Windows" },
          ]}
          onChange={choose}
        />
        <p class="hint">{t(`gateways.needs.${os}`)}</p>
        <fieldset class="roles">
          <legend>{t("gateways.serves")}</legend>
          {#each SERVED[os] as p (p)}
            <label
              ><input type="checkbox" value={p} bind:group={serve} /><span
                >{t(`protocol.${p}` as Key)}{#if p === "ssh"}<br /><span class="hint">{t("gateways.sshPort")}</span>{/if}</span
              ></label
            >
          {/each}
        </fieldset>
        {#if networks.length > 0}
          <fieldset class="roles">
            <legend>{t("gateways.ceiling")}</legend>
            <label
              ><input type="radio" name="gateway-reach" checked={!strict} onchange={() => (strict = false)} /><span
                >{t("gateways.ceilingPrivate")}<br /><span class="hint">{t("gateways.ceilingPrivateHint")}</span></span
              ></label
            >
            <label
              ><input type="radio" name="gateway-reach" checked={strict} onchange={() => (strict = true)} /><span
                >{t("gateways.ceilingStrict")}<br /><span class="hint">{t("gateways.ceilingStrictHint")}</span></span
              ></label
            >
          </fieldset>
        {/if}
        <fieldset class="roles">
          <legend>{t("gateways.ownHost")}</legend>
          <label
            ><input type="checkbox" bind:checked={ownHost} /><span
              >{t("gateways.ownHostAccept")}<br /><span class="hint"
                >{t(group?.own_host === true ? "gateways.ownHostAcceptHint" : "gateways.ownHostElsewhere")}</span
              ></span
            ></label
          >
        </fieldset>
        <div class="field">
          <label for="gateway-host">{t("gateways.host")}</label>
          <input
            id="gateway-host"
            class="mono"
            list="gateway-hosts"
            autocomplete="off"
            spellcheck="false"
            bind:value={host}
            aria-describedby="gateway-host-aide"
          />
          <datalist id="gateway-hosts">{#each s.names.filter((n) => !n.startsWith("*.")) as n (n)}<option value={n}></option>{/each}</datalist>
          <p id="gateway-host-aide" class="hint">
            {#if certified(s.names, host.trim()) === null}
              {t("gateways.hostIp")}
            {:else if certified(s.names, host.trim())}
              {t("gateways.hostHint")}
            {:else}
              {t("gateways.hostOther", { names: s.names.join(", ") })}
            {/if}
          </p>
        </div>
        <details>
          <summary>{t("gateways.portsOf")}</summary>
          <div class="cards">
            <div class="field">
              <label for="gateway-port">{t("gateways.corePort")}</label>
              <input id="gateway-port" type="number" min="1" max="65535" bind:value={corePort} />
            </div>
            <div class="field">
              <label for="gateway-enrol">{t("gateways.enrollmentPort")}</label>
              <input id="gateway-enrol" type="number" min="1" max="65535" bind:value={enrollmentPort} />
            </div>
          </div>
        </details>
      </li>
      <li>
        <h2>{t("gateways.stepInvitation")}</h2>
        <p>{t("gateways.invitationHint", { count: TOKEN_MINUTES })}</p>
        {#if !ready(joining)}
          <p class="error">{t("gateways.hostWrong")}</p>
        {/if}
        <button type="button" disabled={changes.busy || !ready(joining)} onclick={() => invite(s)}
          ><Icon name="down" />{t("gateways.saveInvitation")}</button
        >
        <p class={saved === null ? "visually-hidden" : "muted"} role="status">
          {#if saved !== null}
            {saved.choices === choices
              ? t("gateways.invitationSaved", { file, time: formatTime(saved.until) })
              : t("gateways.invitationOld")}
          {/if}
        </p>
        <ChangeNotes {changes} {session} {onFailure} />
        <details>
          <summary>{t("gateways.fingerprint")}</summary>
          <p class="hint">{t("gateways.fingerprintHint")}</p>
          <p class="mono" id="empreinte">{s.root_fingerprint.match(/.{1,8}/g)?.join(" ")}</p>
        </details>
      </li>
      <li>
        <h2>{t("gateways.stepInstall")}</h2>
        {#snippet shell()}
          <div class="copy-box command">
            <pre id="commande" translate="no">{command}</pre>
            <button type="button" onclick={() => void copy()}
              ><Icon name={copied === true ? "check" : "copy"} />{t("people.copy")}</button
            >
          </div>
          <p class={copied === null ? "visually-hidden" : "muted"} role="status">
            {copied === null ? "" : t(copied ? "gateways.copied" : "passwords.notCopied")}
          </p>
        {/snippet}
        {#if os === "windows"}
          <p>{t("gateways.installWindows")}</p>
          <ul class="rows">
            {#each packagesOf(os, s.version) as name (name)}
              <li><span class="row-text"><span class="mono">{name}</span><span class="hint">{t("gateways.package")}</span></span></li>
            {/each}
          </ul>
          <details>
            <summary>{t("gateways.withoutWindow")}</summary>
            <p>{t("gateways.run.windows", { folder: WINDOWS_FOLDER })}</p>
            {@render shell()}
          </details>
        {:else}
          <p>{t("gateways.run.linux", { files: packagesOf(os, s.version).join(", ") })}</p>
          {@render shell()}
        {/if}
      </li>
      <li>
        <h2>{t("gateways.stepWait")}</h2>
        <p class="muted">{t("gateways.waiting")}</p>
      </li>
    </ol>
  {/if}
</section>

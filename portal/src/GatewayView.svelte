<script lang="ts">
  // One gateway (ADR-0053): its machines as they are now, the networks it
  // reaches, its names, their updates (ADR-0063).
  import { onMount, tick } from "svelte";
  import { gateways } from "./api";
  import type { AgentRelease, GatewayGroup, GatewayMachine, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import NetworkLines from "./NetworkLines.svelte";
  import OwnHost from "./OwnHost.svelte";
  import { keepTitle } from "./focus";
  import { allowOf, denyOf, EXPLAINED, itemsOf, lineOf, nameOf, noteOf, refreshOf, underWay, updatable } from "./gateways";
  import type { Line } from "./gateways";
  import { counted, formatDate, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import UpdateDialog from "./UpdateDialog.svelte";

  interface Props {
    id: string;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let group = $state.raw<GatewayGroup | null>(null);
  let version = $state("");
  let release = $state.raw<AgentRelease | undefined>(undefined);
  let updating = $state.raw<GatewayMachine | null>(null);
  let error = $state<string | null>(null);
  /** The gateway its networks were read from: the core refuses to write
   *  over a change made since. */
  let from: GatewayGroup | null = null;
  let allow = $state<Line[]>([]);
  let deny = $state<Line[]>([]);
  let ownHost = $state(false);
  let name = $state("");
  let sshNames = $state("");
  let naming = $state<string | null>(null);
  let machineName = $state("");
  let leaving = $state.raw<GatewayMachine | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  /** Which card a change belongs to: its refusal is shown there. */
  type Place = "machines" | "networks" | "names";
  let place = $state<Place>("machines");

  /** Reads the gateway, and fills `forms` again: what is being typed in
   *  the others stays. */
  async function load(forms: readonly Place[], background = false) {
    const list = await gateways.list(background);
    const read = list.groups.find((g) => g.id === id);
    if (read === undefined) {
      error = "CORE-E009";
      return;
    }
    await keepTitle("titre-gateways", () => {
      version = list.version;
      release = list.release;
      group = read;
      error = null;
      if (forms.includes("networks")) {
        from = read;
        allow = read.allow.map(lineOf);
        deny = read.deny.map(lineOf);
        ownHost = read.own_host;
      }
      if (forms.includes("names")) {
        name = read.name;
        sshNames = read.ssh_names.join(", ");
      }
    });
  }
  onMount(() => {
    let timer = 0;
    let shown = true;
    const next = () => {
      if (shown) {
        timer = window.setTimeout(
          () => void load([], true).catch(() => undefined).then(next),
          refreshOf(group === null ? [] : [group]),
        );
      }
    };
    void load(["networks", "names"])
      .catch((e: unknown) => (error = onFailure(e)))
      .then(next);
    return () => {
      shown = false;
      window.clearTimeout(timer);
    };
  });

  async function run(at: Place, change: () => Promise<void>, message: Key) {
    place = at;
    await changes.run(async () => {
      await change();
      naming = null;
      await load([at]);
      changes.done = t(message);
      await tick();
      document.getElementById("gateways-result")?.focus();
    });
  }
  function saveNetworks(event: SubmitEvent) {
    event.preventDefault();
    const base = from;
    if (base !== null) {
      void run("networks", () => gateways.setScope(base, allowOf(allow), denyOf(deny), ownHost), "gateways.networksDone");
    }
  }
  function saveNames(event: SubmitEvent) {
    event.preventDefault();
    void run("names", () => gateways.rename(id, name, itemsOf(sshNames)), "gateways.namesDone");
  }
  async function startNaming(m: GatewayMachine) {
    naming = m.id;
    machineName = m.display_name ?? "";
    await tick();
    document.getElementById("machine-name")?.focus();
  }
  function saveName(event: SubmitEvent, m: GatewayMachine) {
    event.preventDefault();
    void run("machines", () => gateways.nameMachine(m.id, machineName.trim()), "gateways.machineNamed");
  }
  async function askRevoke(m: GatewayMachine) {
    leaving = m;
    await tick();
    dialog?.showModal();
  }
  function revoke(event: SubmitEvent) {
    event.preventDefault();
    const m = leaving;
    dialog?.close();
    if (m !== null) {
      void run("machines", () => gateways.revokeMachine(m.id), "gateways.revoked");
    }
  }
  function update(m: GatewayMachine, whenIdle: boolean) {
    const serial = release?.serial;
    if (serial !== undefined) {
      void run("machines", () => gateways.update(serial, [m.id], whenIdle), "updates.orderedOne");
    }
  }
  const whyOf = (code: string) => t((EXPLAINED.includes(code) ? `updates.${code}` : "updates.why") as Key);
  const labelOf = (m: GatewayMachine) =>
    m.display_name ?? t("gateways.machineOf", { date: formatDate(m.enrolled_at) });
</script>

{#snippet notes(at: Place)}
  {#if place === at}<ChangeNotes {changes} {session} {onFailure} />{/if}
{/snippet}

{#snippet updateOf(m: GatewayMachine)}
  {@const note = noteOf(m)}
  {#if note !== null}
    <span class="small {note.tone}">
      {t(note.key as Key, {
        version: m.update.order?.version ?? release?.version ?? "",
        sessions: counted("updates.sessions", m.update.sessions),
      })}
      {#if note.code !== undefined}{whyOf(note.code)} <span class="code">({note.code})</span>{/if}
    </span>
  {/if}
{/snippet}

<section class="stack" aria-labelledby="titre-gateways">
  <a class="back" href="#gateways"><Icon name="back" />{t("title.gateways")}</a>
  <div class="heading">
    <h1 id="titre-gateways" tabindex="-1">{group?.name ?? t("title.gateways")}</h1>
    {#if group !== null}
      <a class="button" href={`#gateways/add:${id}`}><Icon name="plus" />{t("gateways.addMachine")}</a>
    {/if}
  </div>
  <p id="gateways-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if group === null}
    {#if error === null}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    {@const g = group}
    <p class="lead">{counted("gateways.through", g.destinations)}</p>
    <section class="card" aria-labelledby="titre-machines">
      <h2 id="titre-machines">{t("gateways.machines")}</h2>
      {#if g.machines.length === 0}
        <p>{t("gateways.machinesNone")}</p>
      {:else}
        <ul class="rows">
          {#each g.machines as m (m.id)}
            <li>
              {#if naming === m.id}
                <form class="inline" onsubmit={(e) => saveName(e, m)}>
                  <div class="field">
                    <label for="machine-name">{t("gateways.machineName")}</label>
                    <input
                      id="machine-name"
                      maxlength="128"
                      autocomplete="off"
                      bind:value={machineName}
                      aria-invalid={changes.wrong("display_name")}
                    />
                  </div>
                  <button type="submit" disabled={changes.busy}>{t("gateways.save")}</button>
                  <button type="button" class="link" onclick={() => (naming = null)}>{t("common.cancel")}</button>
                </form>
              {:else}
                <span class="row-text">
                  <strong>{labelOf(m)}</strong>
                  <span class="muted small">
                    {#if m.link}
                      {t("gateways.link", { transport: t(`gateways.${m.link.transport}`), ms: m.link.rtt_ms })}
                    {:else}
                      {m.last_seen_at === undefined
                        ? t("gateways.neverSeen")
                        : t("gateways.lastSeen", { when: formatWhen(m.last_seen_at) })}
                    {/if}
                    {#if m.address}<span class="mono">{m.address}</span>{/if}
                  </span>
                  {#if m.version !== undefined && m.version !== version && !underWay(m)}
                    <span class="small">{t("gateways.version", { own: m.version, core: version })}</span>
                  {/if}
                  {@render updateOf(m)}
                </span>
                {#if m.link}
                  <span class="chip good"><Icon name="check" />{t("gateways.linked")}</span>
                {:else}
                  <span class="chip bad">{t("gateways.down")}</span>
                {/if}
                {#if release !== undefined && updatable(m)}
                  {@const again = m.update.order?.state === "failed"}
                  <button
                    type="button"
                    disabled={changes.busy}
                    aria-label={t(again ? "updates.retryLabel" : "updates.oneLabel", { name: labelOf(m) })}
                    onclick={() => (updating = m)}>{t(again ? "updates.retry" : "updates.one")}</button
                  >
                {:else if m.update.order?.state === "waiting"}
                  <button
                    type="button"
                    class="secondary"
                    disabled={changes.busy}
                    aria-label={t("updates.cancelLabel", { name: labelOf(m) })}
                    onclick={() => void run("machines", () => gateways.cancelUpdates([m.id]), "updates.cancelledOne")}
                    >{t("updates.cancelOne")}</button
                  >
                {/if}
                <button
                  type="button"
                  class="secondary"
                  aria-label={t("gateways.renameLabel", { name: labelOf(m) })}
                  onclick={() => void startNaming(m)}>{t("gateways.rename")}</button
                >
                <button
                  type="button"
                  class="secondary"
                  disabled={changes.busy}
                  aria-label={t("gateways.revokeLabel", { name: labelOf(m) })}
                  onclick={() => void askRevoke(m)}>{t("admin.remove")}</button
                >
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
      {@render notes("machines")}
    </section>

    <form class="card" aria-labelledby="titre-reseaux" onsubmit={saveNetworks}>
      <div>
        <h2 id="titre-reseaux">{t("gateways.reaches")}</h2>
        <p class="muted">{t("gateways.reachesHint")}</p>
      </div>
      {#if allow.length === 0}<p>{t("gateways.noNetworkYet")}</p>{/if}
      <NetworkLines kind="allow" bind:lines={allow} fault={place === "networks" ? changes.field : null} />
      <div>
        <h3>{t("gateways.never")}</h3>
        <p class="muted">{t("gateways.neverHint")}</p>
      </div>
      <NetworkLines kind="deny" bind:lines={deny} fault={place === "networks" ? changes.field : null} />
      <OwnHost bind:checked={ownHost} />
      {#if ownHost && g.machines.length > 0}
        <p class="hint">{t("gateways.ownHostInPlace")} <code translate="no">own_host = true</code></p>
      {/if}
      {@render notes("networks")}
      <div class="actions"><button type="submit" disabled={changes.busy}>{t("gateways.saveNetworks")}</button></div>
    </form>

    <form class="card" aria-labelledby="titre-noms" onsubmit={saveNames}>
      <h2 id="titre-noms">{t("gateways.names")}</h2>
      <div class="field">
        <label for="gateway-name">{t("gateways.name")}</label>
        <input
          id="gateway-name"
          required
          maxlength="63"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          bind:value={name}
          onchange={() => (name = nameOf(name))}
          aria-invalid={place === "names" ? changes.wrong("name") : undefined}
        />
      </div>
      <div class="field">
        <label for="gateway-ssh">{t("gateways.sshNames")}</label>
        <input
          id="gateway-ssh"
          class="mono"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          placeholder="ssh.example.com"
          bind:value={sshNames}
          aria-invalid={changes.wrong("ssh_names")}
          aria-describedby="gateway-ssh-aide"
        />
        <p id="gateway-ssh-aide" class="hint">{t("gateways.sshNamesHint")}</p>
      </div>
      {@render notes("names")}
      <div class="actions"><button type="submit" disabled={changes.busy}>{t("gateways.saveNames")}</button></div>
    </form>
  {/if}
</section>

{#if leaving !== null}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-retirer" onclose={() => (leaving = null)}>
    <form onsubmit={revoke}>
      <h2 id="titre-retirer">{t("gateways.revokeTitle", { name: labelOf(leaving) })}</h2>
      <p>{t("gateways.revokeIntro")}</p>
      {#if group?.machines.length === 1}<p>{t("gateways.revokeLast")}</p>{/if}
      <button type="submit" class="wide">{t("admin.remove")}</button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}

{#if updating !== null && release !== undefined}
  {@const m = updating}
  <UpdateDialog
    {release}
    machines={[m]}
    name={labelOf(m)}
    onOrder={(whenIdle) => update(m, whenIdle)}
    onClose={() => (updating = null)}
  />
{/if}

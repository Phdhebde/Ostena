<script lang="ts">
  // What a destination is (ADR-0054): where it is, what it opens, and what
  // the gateways see of it. The identity of the target is read on it, then
  // accepted by a person who compared it.
  import type { Snippet } from "svelte";
  import { ApiError, destinations } from "./api";
  import type { MachineTest, Protocol } from "./api";
  import type { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { PROTOCOLS, endsItself, onlyWeb, readable, trialsOf, trust } from "./destinations";
  import type { Draft, Trial } from "./destinations";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    draft: Draft;
    gateways: readonly string[];
    changes: Changes;
    /** An account the gateways must open with their SSH key. */
    account: string | undefined;
    /** What the page adds before the test. */
    children?: Snippet;
    onFailure: (e: unknown) => string | null;
  }
  let { draft = $bindable(), gateways, changes, account, children, onFailure }: Props = $props();

  interface Tried {
    trial: Trial;
    machines: MachineTest[];
    error: { code: string; field: string | null } | null;
  }
  let tried = $state.raw<Tried[]>([]);
  let trying = $state(false);
  /** What is said once the tries are over. */
  let told = $state("");
  const zones = Intl.supportedValuesOf("timeZone");

  const OLD_VNC = ["vnc_auth", "ard", "none", "plain"];
  const vncChoices = $derived([
    "vencrypt",
    ...OLD_VNC,
    // Several older types at once, declared by the commands.
    ...(draft.vnc.secured === "vencrypt" || OLD_VNC.includes(draft.vnc.secured) ? [] : [draft.vnc.secured]),
  ]);
  const of = (p: Protocol) => tried.filter((r) => r.trial.asked.protocol === p);
  const passed = (r: Tried) => r.machines.length > 0 && r.machines.every((m) => m.step === "done");
  /** Read, and nothing was expected yet: to compare, not a failure. */
  const toCompare = (r: Tried, m: MachineTest) =>
    m.step === "identity" && m.presented !== undefined && r.trial.asked.expected === undefined;

  /** Has the gateways try one protocol, or everything. */
  async function attempt(only?: Protocol) {
    const trials = trialsOf(draft, account).filter((r) => only === undefined || r.asked.protocol === only);
    // What was refused may be what is being corrected.
    changes.error = null;
    changes.field = null;
    trying = true;
    told = "";
    tried = tried.filter((r) => only !== undefined && r.trial.asked.protocol !== only);
    for (const trial of trials) {
      let result: Tried;
      try {
        result = { trial, machines: await destinations.test(trial.asked), error: null };
      } catch (e) {
        const code = onFailure(e);
        if (code === null) {
          break;
        }
        result = { trial, machines: [], error: { code, field: e instanceof ApiError ? e.field : null } };
      }
      tried = [...tried, result];
    }
    trying = false;
    told = t("test.over", { good: tried.filter(passed).length, all: tried.length });
  }
  function accept(r: Tried, presented: string) {
    trust(draft, r.trial, presented);
    void attempt(r.trial.asked.protocol);
  }
  /** Refused by the parser or by the core, under one name or the other. */
  const wrong = (...fields: string[]) => (fields.some((f) => changes.wrong(f)) ? "true" : undefined);
</script>

{#snippet results(p: Protocol)}
  {#each of(p) as r, i (i)}
    {@const { asked } = r.trial}
    <div class="trial" role="group" aria-label={t("test.of", { protocol: t(`protocol.${p}`), place: `${asked.host}:${asked.port}` })}>
      <p class="mono small">{asked.host}:{asked.port}</p>
      {#if r.error}
        <ErrorNote code={r.error.code} field={r.error.field} />
      {:else if r.machines.length === 0}
        <p><span class="chip bad">{t("test.nobody")}</span></p>
        <p>{t("test.nobodyWhy", { name: asked.group })}</p>
      {/if}
      {#each r.machines as m (m.id)}
        <p>
          {#if m.step === "done"}
            <span class="chip good"><Icon name="check" />{t("test.good")}</span>
          {:else}
            <span class={`chip ${toCompare(r, m) ? "wait" : "bad"}`}>{t(toCompare(r, m) ? "test.compare" : "test.bad")}</span>
          {/if}
          {#if m.name}<span class="muted">{t("test.from", { name: m.name })}</span>{/if}
        </p>
        <p>
          {#if toCompare(r, m)}
            {t(p === "ssh" ? "test.compareKey" : "test.compareCertificate")}
          {:else if m.step === "done" && p === "ssh" && asked.account !== undefined}
            {t("test.doneAccount", { account: asked.account })}
          {:else}
            {t(`test.step.${m.step}` as Key, { protocol: t(`protocol.${p}`), account: asked.account ?? "" })}
          {/if}
        </p>
        {#if m.step === "identity" && m.presented !== undefined}
          {@const presented = m.presented}
          <p class="mono fingerprint">{readable(m.fingerprint ?? presented)}</p>
          {#if p === "ssh"}<p class="hint">{t("test.howKey")} <code>ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub</code></p>{/if}
          <div>
            <button type="button" class="secondary" disabled={trying} onclick={() => accept(r, presented)}
              ><Icon name="check" />{t(asked.expected === undefined ? "test.accept" : "test.replace")}</button
            >
          </div>
        {:else if m.step !== "done" && m.detail}
          <p class="hint">{t("test.detail", { detail: m.detail })}</p>
        {/if}
        {#if m.agent_key !== undefined}
          <details open={m.step === "account"}>
            <summary>{t("test.gatewayKey")}</summary>
            <p class="hint">{t("test.gatewayKeyHint")}</p>
            <p class="mono small breaks" translate="no">restrict,pty {m.agent_key}</p>
          </details>
        {/if}
      {/each}
    </div>
  {/each}
{/snippet}

{#snippet read(p: Protocol)}
  <div>
    <button type="button" class="secondary" disabled={trying || draft.group === ""} onclick={() => void attempt(p)}
      ><Icon name="search" />{t(p === "ssh" ? "destinations.readKey" : "destinations.readCertificate")}</button
    >
  </div>
{/snippet}

{#snippet port(p: "ssh" | "rdp" | "vnc", field: string)}
  <div class="field">
    <label for={`destination-${p}-port`}>{t("admin.port")}</label>
    <input
      id={`destination-${p}-port`}
      class="mono"
      type="number"
      required
      min="1"
      max="65535"
      bind:value={draft[p].port}
      aria-invalid={wrong(field)}
    />
  </div>
{/snippet}

{#snippet target(p: "rdp" | "vnc")}
  <div class="field">
    <label for={`destination-${p}-name`}>{t("destinations.dns")}</label>
    <input
      id={`destination-${p}-name`}
      class="mono"
      maxlength="253"
      required={p === "rdp" && draft.rdp.mode === "entra"}
      autocomplete="off"
      autocapitalize="none"
      spellcheck="false"
      bind:value={draft[p].name}
      aria-invalid={wrong(`${p}.target_name`)}
      aria-describedby={`destination-${p}-name-aide`}
    />
    <p id={`destination-${p}-name-aide`} class="hint">{t("destinations.dnsHint")}</p>
  </div>
  <div class="field">
    <label for={`destination-${p}-pin`}>{t("destinations.pin")}</label>
    <input
      id={`destination-${p}-pin`}
      class="mono"
      autocomplete="off"
      spellcheck="false"
      bind:value={draft[p].pin}
      aria-invalid={wrong(`${p}.certificate_sha256`)}
      aria-describedby={`destination-${p}-pin-aide`}
    />
    <p id={`destination-${p}-pin-aide`} class="hint">{t("destinations.pinHint")}</p>
  </div>
  {@render read(p)}
{/snippet}

{#if !onlyWeb(draft)}
  <div class="field">
    <label for="destination-host">{t("admin.host")}</label>
    <input
      id="destination-host"
      class="mono"
      required
      maxlength="253"
      autocomplete="off"
      autocapitalize="none"
      spellcheck="false"
      placeholder="10.0.0.11"
      bind:value={draft.host}
      aria-invalid={wrong("host")}
      aria-describedby="destination-host-aide"
    />
    <p id="destination-host-aide" class="hint">{t("destinations.hostHint")}</p>
  </div>
{/if}
<div class="field">
  <label for="destination-group">{t("destinations.gateway")}</label>
  <select id="destination-group" required bind:value={draft.group} aria-invalid={wrong("group")} aria-describedby="destination-group-aide">
    <option value="" disabled>{t("admin.choose")}</option>
    {#each gateways as g (g)}<option value={g}>{g}</option>{/each}
  </select>
  <p id="destination-group-aide" class="hint">
    {#if gateways.length === 0}{t("destinations.noGateway")} <a href="#gateways/new">{t("gateways.new")}</a>{:else}{t(
        "destinations.gatewayHint",
      )}{/if}
  </p>
</div>

<fieldset class="roles across">
  <legend>{t("destinations.serves")}</legend>
  {#each PROTOCOLS as p (p)}
    <label><input type="checkbox" value={p} bind:group={draft.serves} /><span>{t(`destinations.serves.${p}`)}</span></label>
  {/each}
</fieldset>
{#if draft.serves.length === 0}<p class="hint">{t("destinations.servesNone")}</p>{/if}

{#if draft.serves.includes("ssh")}
  <section class="protocol" aria-labelledby="titre-ssh">
    <h3 id="titre-ssh">{t("protocol.ssh")}</h3>
    {@render port("ssh", "port")}
    <div class="field">
      <label for="destination-key">{t("admin.hostKey")}</label>
      <textarea
        id="destination-key"
        class="mono"
        maxlength="1024"
        rows="3"
        spellcheck="false"
        placeholder="ecdsa-sha2-nistp256 AAAA…"
        bind:value={draft.ssh.key}
        aria-invalid={wrong("ssh_host_key")}
        aria-describedby="destination-key-aide"
      ></textarea>
      <p id="destination-key-aide" class="hint">{t("destinations.keyHint")}</p>
    </div>
    {@render read("ssh")}
    {@render results("ssh")}
  </section>
{/if}

{#if draft.serves.includes("rdp")}
  <section class="protocol" aria-labelledby="titre-rdp">
    <h3 id="titre-rdp">{t("protocol.rdp")}</h3>
    {@render port("rdp", "rdp.port")}
    <fieldset class="roles">
      <legend>{t("destinations.rdpMode")}</legend>
      {#each ["restricted_admin", "delegation", "entra"] as const as mode (mode)}
        <label
          ><input type="radio" name="destination-rdp-mode" value={mode} bind:group={draft.rdp.mode} /><span
            >{t(`destinations.rdp.${mode}`)}<br /><span class="hint">{t(`destinations.rdp.${mode}.why`)}</span></span
          ></label
        >
      {/each}
    </fieldset>
    {@render target("rdp")}
    <details>
      <summary>{t("destinations.options")}</summary>
      <div class="field">
        <label for="destination-app">{t("destinations.app")}</label>
        <input
          id="destination-app"
          class="mono"
          maxlength="260"
          autocomplete="off"
          spellcheck="false"
          bind:value={draft.rdp.program}
          aria-invalid={wrong("remote_app")}
          aria-describedby="destination-app-aide"
        />
        <p id="destination-app-aide" class="hint">{t("destinations.appHint")}</p>
      </div>
      {#if draft.rdp.program.trim() !== ""}
        <div class="field">
          <label for="destination-app-arguments">{t("destinations.appArguments")}</label>
          <input id="destination-app-arguments" class="mono" maxlength="2048" autocomplete="off" spellcheck="false" bind:value={draft.rdp.arguments} />
        </div>
      {/if}
      <div class="roles">
        <label
          ><input
            type="checkbox"
            checked={endsItself(draft)}
            disabled={draft.rdp.mode === "entra"}
            onchange={(e) => (draft.rdp.ends = e.currentTarget.checked)}
            aria-invalid={wrong("target_ends_sessions")}
          /><span>{t("destinations.ends")}<br /><span class="hint">{t("destinations.endsHint")}</span></span></label
        >
      </div>
    </details>
    {@render results("rdp")}
  </section>
{/if}

{#if draft.serves.includes("vnc")}
  <section class="protocol" aria-labelledby="titre-vnc">
    <h3 id="titre-vnc">{t("protocol.vnc")}</h3>
    {@render port("vnc", "vnc.port")}
    <div class="field">
      <label for="destination-vnc">{t("destinations.vncSecurity")}</label>
      <select id="destination-vnc" bind:value={draft.vnc.secured} aria-invalid={wrong("vnc", "vnc.legacy")} aria-describedby="destination-vnc-aide">
        {#each vncChoices as c (c)}
          <option value={c}
            >{c
              .split(" ")
              .map((one) => t(`destinations.vnc.${one}` as Key))
              .join(" + ")}</option
          >
        {/each}
      </select>
      <p id="destination-vnc-aide" class="hint">
        {t(draft.vnc.secured === "vencrypt" ? "destinations.vncSafe" : "destinations.vncOld")}
      </p>
    </div>
    {#if draft.vnc.secured === "vencrypt"}
      <div class="field">
        <label for="destination-vnc-account">{t("destinations.vncCredentials")}</label>
        <select id="destination-vnc-account" bind:value={draft.vnc.credentials} aria-invalid={wrong("vnc.credentials")}>
          {#each ["password", "account", "none"] as const as c (c)}
            <option value={c}>{t(`destinations.vncCredentials.${c}`)}</option>
          {/each}
        </select>
      </div>
      {@render target("vnc")}
    {/if}
    {@render results("vnc")}
  </section>
{/if}

{#if draft.serves.includes("web")}
  <section class="protocol" aria-labelledby="titre-web">
    <h3 id="titre-web">{t("destinations.serves.web")}</h3>
    <div class="field">
      <label for="destination-origins">{t("destinations.origins")}</label>
      <textarea
        id="destination-origins"
        class="mono"
        required
        rows="2"
        spellcheck="false"
        placeholder="https://10.0.0.13"
        bind:value={draft.web.origins}
        aria-invalid={wrong("web", "web.origins")}
        aria-describedby="destination-origins-aide"
      ></textarea>
      <p id="destination-origins-aide" class="hint">{t("destinations.originsHint")}</p>
    </div>
    <fieldset class="roles">
      <legend>{t("destinations.webMode")}</legend>
      {#each ["proxy", "isolated"] as const as mode (mode)}
        <label
          ><input type="radio" name="destination-web-mode" value={mode} bind:group={draft.web.mode} /><span
            >{t(`destinations.web.${mode}`)}<br /><span class="hint">{t(`destinations.web.${mode}.why`)}</span></span
          ></label
        >
      {/each}
    </fieldset>
    {#if draft.web.mode === "proxy"}
      <div class="field">
        <label for="destination-auth">{t("destinations.auth")}</label>
        <select id="destination-auth" bind:value={draft.web.auth} aria-invalid={wrong("web.auth")}>
          {#each ["none", "basic", "header", "form"] as const as a (a)}
            <option value={a}>{t(`destinations.auth.${a}`)}</option>
          {/each}
        </select>
      </div>
      {#if draft.web.auth === "header"}
        <div class="field">
          <label for="destination-auth-header">{t("destinations.header")}</label>
          <input id="destination-auth-header" class="mono" required maxlength="64" spellcheck="false" bind:value={draft.web.header} aria-invalid={wrong("web.auth.name")} />
        </div>
        <div class="field">
          <label for="destination-auth-prefix">{t("destinations.prefix")}</label>
          <input id="destination-auth-prefix" class="mono" maxlength="64" spellcheck="false" bind:value={draft.web.prefix} aria-invalid={wrong("web.auth.prefix")} />
        </div>
      {:else if draft.web.auth === "form"}
        <div class="field">
          <label for="destination-auth-path">{t("destinations.formPath")}</label>
          <input id="destination-auth-path" class="mono" required maxlength="256" spellcheck="false" bind:value={draft.web.path} aria-invalid={wrong("web.auth.path")} />
        </div>
        <div class="field">
          <label for="destination-auth-user">{t("destinations.formUser")}</label>
          <input id="destination-auth-user" class="mono" required maxlength="64" spellcheck="false" autocomplete="off" bind:value={draft.web.user} aria-invalid={wrong("web.auth.fields")} />
        </div>
        <div class="field">
          <label for="destination-auth-password">{t("destinations.formPassword")}</label>
          <input id="destination-auth-password" class="mono" required maxlength="64" spellcheck="false" autocomplete="off" bind:value={draft.web.password} aria-invalid={wrong("web.auth.fields")} />
        </div>
        <div class="roles">
          <label
            ><input type="checkbox" bind:checked={draft.web.hidden} /><span
              >{t("destinations.formHidden")}<br /><span class="hint">{t("destinations.formHiddenHint")}</span></span
            ></label
          >
        </div>
      {/if}
    {/if}
    <div class="field">
      <label for="destination-web-pins">{t("destinations.pins")}</label>
      <textarea
        id="destination-web-pins"
        class="mono"
        rows="2"
        spellcheck="false"
        bind:value={draft.web.pins}
        aria-invalid={wrong("web.spki_sha256")}
        aria-describedby="destination-web-pins-aide"
      ></textarea>
      <p id="destination-web-pins-aide" class="hint">{t("destinations.pinsHint")}</p>
    </div>
    {@render read("web")}
    <details>
      <summary>{t("destinations.options")}</summary>
      <div class="field">
        <label for="destination-paths">{t("destinations.paths")}</label>
        <textarea
          id="destination-paths"
          class="mono"
          rows="2"
          spellcheck="false"
          bind:value={draft.web.paths}
          aria-invalid={wrong("web.paths")}
          aria-describedby="destination-paths-aide"
        ></textarea>
        <p id="destination-paths-aide" class="hint">{t("destinations.pathsHint")}</p>
      </div>
      <div class="roles">
        <label
          ><input type="checkbox" bind:checked={draft.web.tls12} /><span
            >{t("destinations.tls12")}<br /><span class="hint">{t("destinations.tls12Hint")}</span></span
          ></label
        >
      </div>
    </details>
    {@render results("web")}
  </section>
{/if}

<div class="field">
  <label for="destination-zone">{t("destinations.zone")}</label>
  <input
    id="destination-zone"
    list="destination-zones"
    maxlength="64"
    autocomplete="off"
    spellcheck="false"
    placeholder="Europe/Paris"
    bind:value={draft.zone}
    aria-invalid={wrong("time_zone")}
    aria-describedby="destination-zone-aide"
  />
  <datalist id="destination-zones">{#each zones as z (z)}<option value={z}></option>{/each}</datalist>
  <p id="destination-zone-aide" class="hint">{t("destinations.zoneHint")}</p>
</div>

{@render children?.()}

<div class="trying">
  <button type="button" class="secondary" disabled={trying || draft.group === "" || draft.serves.length === 0} onclick={() => void attempt()}
    ><Icon name="play" />{t("test.run")}</button
  >
  <p class="muted" role="status">{trying ? t("test.running") : told}</p>
</div>

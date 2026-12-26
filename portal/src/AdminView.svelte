<script lang="ts">
  // The minimal administration of the inventory (ADR-0020, PR 16b), for the
  // role admin: destinations and their display name (ADR-0037), accounts,
  // groups of accounts and their members. The core audits every change; the
  // ones that grant ask for an authentication of less than five minutes
  // (WEB-E007, WEB-E011): asked again (Reauth), then the change is retried
  // once.
  import { onMount, tick } from "svelte";
  import { ApiError, admin, inventory, needsFreshAuthentication } from "./api";
  import type { AccountGroupMember, InventoryView, ResourceItem, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { plain } from "./targets";

  interface Props {
    session: SessionInfo;
    /** The groups of accounts, or the destinations. */
    groups: boolean;
    onFailure: (e: unknown) => string | null;
  }
  let { session, groups, onFailure }: Props = $props();

  let view = $state<InventoryView | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  /** The field at fault, when the core names it. */
  let fault = $state<string | null>(null);
  /** The error belongs to the form of the panel, not to the list. */
  let inPanel = $state(false);
  let done = $state("");
  // The change waiting for a recent authentication, and what follows it.
  let pending = $state<{ action: () => Promise<void>; done: Key; then: () => void; panel: boolean } | null>(null);

  const EMPTY = { name: "", display: "", host: "", port: 22, group: "", ssh_host_key: "" };
  let query = $state("");
  let selected = $state<string | null>(null);
  let adding = $state(false);
  let fresh = $state({ ...EMPTY });
  let display = $state("");
  let account = $state("");
  let selectedGroup = $state<string | null>(null);
  let groupName = $state("");
  let member = $state("");

  const labelOf = (r: ResourceItem) => r.display_name ?? r.name;
  let found = $derived(
    (view?.resources ?? []).filter((r) =>
      plain(`${labelOf(r)} ${r.name} ${r.host} ${r.group}`).includes(plain(query.trim())),
    ),
  );
  let resource = $derived(view?.resources.find((r) => r.name === selected) ?? null);
  let group = $derived(view?.account_groups.find((g) => g.name === selectedGroup) ?? null);
  // Every account of the inventory out of the group, for its members.
  let others = $derived(
    (view?.resources ?? [])
      .flatMap((r) => r.accounts.map((a) => ({ resource: r.name, account: a, key: `${a}@${r.name}` })))
      .filter((a) => !(group?.members ?? []).some((m) => m.resource === a.resource && m.account === a.account)),
  );
  const groupsOf = (r: ResourceItem, a: string) =>
    (view?.account_groups ?? [])
      .filter((g) => g.members.some((m) => m.resource === r.name && m.account === a))
      .map((g) => g.name);

  function protocolsOf(r: ResourceItem): string {
    return [
      ...(r.rdp === null ? [] : ["RDP"]),
      ...(r.vnc === null ? [] : ["VNC"]),
      ...(r.host_key_pinned ? ["SSH"] : []),
      ...(r.web === null ? [] : ["Web"]),
    ].join(", ");
  }

  async function load() {
    try {
      view = await inventory();
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(load);

  async function run(action: () => Promise<void>, message: Key, then: () => void = () => {}, panel = true) {
    busy = true;
    error = null;
    fault = null;
    inPanel = panel;
    try {
      await action();
      done = t(message);
      await load();
      then();
      await tick();
      document.getElementById("admin-result")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { action, done: message, then, panel };
        return;
      }
      error = onFailure(e);
      fault = e instanceof ApiError ? e.field : null;
      // The field to correct, ready to be corrected.
      await tick();
      document.querySelector<HTMLElement>('.admin [aria-invalid="true"]')?.focus();
    } finally {
      busy = false;
    }
  }

  async function confirmed() {
    if (pending !== null) {
      const { action, done: message, then, panel } = pending;
      pending = null;
      await run(action, message, then, panel);
    }
  }

  /** Whether `field` of the form of the panel, or of the list, is at fault. */
  const wrong = (field: string, panel = true) => (inPanel === panel && fault === field ? "true" : undefined);

  async function focusPanel() {
    error = null;
    fault = null;
    await tick();
    document.getElementById("titre-panel")?.focus();
  }

  function choose(r: ResourceItem) {
    adding = false;
    selected = r.name;
    display = r.display_name ?? "";
    account = "";
    void focusPanel();
  }

  function startAdding() {
    selected = null;
    adding = true;
    void focusPanel();
  }

  function addResource(event: SubmitEvent) {
    event.preventDefault();
    const { display: shown, ...rest } = fresh;
    const r = { ...rest, name: rest.name.trim(), host: rest.host.trim(), ssh_host_key: rest.ssh_host_key.trim(), rdp: null };
    const label = shown.trim();
    void run(
      async () => {
        await admin.addResource(r);
        if (label !== "") {
          await admin.setDisplayName(r.name, label);
        }
      },
      "admin.done.resource",
      () => {
        fresh = { ...EMPTY, group: r.group };
        adding = false;
        selected = r.name;
        display = label;
      },
    );
  }

  function rename(event: SubmitEvent) {
    event.preventDefault();
    if (resource !== null) {
      const name = resource.name;
      const label = display.trim();
      void run(() => admin.setDisplayName(name, label === "" ? null : label), "admin.done.display");
    }
  }

  function addAccount(event: SubmitEvent) {
    event.preventDefault();
    if (resource !== null) {
      const a = { resource: resource.name, account: account.trim() };
      void run(() => admin.addAccount(a), "admin.done.account", () => {
        account = "";
      });
    }
  }

  function addGroup(event: SubmitEvent) {
    event.preventDefault();
    const name = groupName.trim();
    void run(() => admin.addAccountGroup(name), "admin.done.group", () => {
      groupName = "";
      selectedGroup = name;
    }, false);
  }

  function addMember(event: SubmitEvent) {
    event.preventDefault();
    const target = others.find((a) => a.key === member);
    if (target !== undefined && group !== null) {
      const m: AccountGroupMember = { group: group.name, resource: target.resource, account: target.account };
      void run(() => admin.addMember(m), "admin.done.member", () => {
        member = "";
      });
    }
  }
</script>

{#if pending}
  <ReauthDialog {session} onDone={confirmed} onCancel={() => (pending = null)} {onFailure} />
{/if}

{#snippet refused()}
  {#if error && inPanel}<ErrorNote code={error} field={fault} />{/if}
{/snippet}

<div class="admin">
  <section class="admin-list" aria-labelledby={groups ? "titre-groups" : "titre-admin"}>
    <div class="heading">
      <h1 id={groups ? "titre-groups" : "titre-admin"} tabindex="-1">
        {t(groups ? "admin.groups" : "admin.resources")}
      </h1>
      {#if !groups && !adding}
        <button type="button" onclick={startAdding}><Icon name="plus" />{t("admin.add")}</button>
      {/if}
    </div>
    <p id="admin-result" class={done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{done}</p>
    {#if error && !inPanel}<ErrorNote code={error} field={fault} />{/if}
    {#if view === null}
      <p class="muted">{error === null ? t("admin.loading") : ""}</p>
    {:else}
      {#if view.truncated}<p class="hint">{t("admin.truncated")}</p>{/if}
      {#if groups}
        {#if view.account_groups.length === 0}
          <p class="lead">{t("admin.noGroup")}</p>
        {:else}
          <ul class="lines">
            {#each view.account_groups as g (g.name)}
              <li>
                <button
                  type="button"
                  class="line line-go"
                  aria-pressed={g.name === selectedGroup}
                  onclick={() => {
                    selectedGroup = g.name;
                    member = "";
                    void focusPanel();
                  }}
                >
                  <span class="line-text mono">{g.name}</span>
                  <span class="muted">{t("admin.memberCount", { count: g.members.length })}</span>
                </button>
              </li>
            {/each}
          </ul>
        {/if}
        <form class="inline-form" aria-label={t("admin.addGroup")} onsubmit={addGroup}>
          <div class="field">
            <label for="group-name">{t("admin.addGroup")}</label>
            <input
              id="group-name"
              class="mono"
              required
              maxlength="63"
              autocapitalize="none"
              spellcheck="false"
              bind:value={groupName}
              aria-invalid={wrong("name", false)}
              aria-describedby="group-name-aide"
            />
            <p id="group-name-aide" class="hint">{t("admin.groupHint")}</p>
          </div>
          <button type="submit" class="secondary" disabled={busy}><Icon name="plus" />{t("admin.create")}</button>
        </form>
      {:else}
        <div class="search">
          <label class="visually-hidden" for="admin-search">{t("admin.search")}</label>
          <Icon name="search" />
          <input id="admin-search" type="search" maxlength="64" placeholder={t("admin.search")} bind:value={query} />
        </div>
        {#if found.length === 0}
          <p class="lead">{t(view.resources.length === 0 ? "admin.noResource" : "admin.noMatch")}</p>
        {:else}
          <ul class="lines">
            {#each found as r (r.name)}
              <li>
                <button type="button" class="line line-go" aria-pressed={r.name === selected} onclick={() => choose(r)}>
                  <span class="line-text">
                    <span class="line-name">{labelOf(r)}</span>
                    <span class="mono muted">{r.name}</span>
                  </span>
                  <span class="muted">{protocolsOf(r)}</span>
                  <span class="mono muted">{r.group}</span>
                </button>
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
    {/if}
  </section>

  {#if view !== null && !groups && adding}
    <form class="card panel" aria-labelledby="titre-panel" onsubmit={addResource}>
      <h2 id="titre-panel" tabindex="-1">{t("admin.addResource")}</h2>
      {@render refused()}
      <div class="field">
        <label for="resource-display">{t("admin.display")}</label>
        <input id="resource-display" maxlength="64" bind:value={fresh.display} aria-describedby="resource-display-aide" />
        <p id="resource-display-aide" class="hint">{t("admin.displayHint")}</p>
      </div>
      <div class="field">
        <label for="resource-name">{t("admin.name")}</label>
        <input
          id="resource-name"
          class="mono"
          required
          maxlength="63"
          autocapitalize="none"
          spellcheck="false"
          bind:value={fresh.name}
          aria-invalid={wrong("name")}
          aria-describedby="resource-name-aide"
        />
        <p id="resource-name-aide" class="hint">{t("admin.nameHint")}</p>
      </div>
      <div class="pair">
        <div class="field">
          <label for="resource-host">{t("admin.host")}</label>
          <input
            id="resource-host"
            class="mono"
            required
            maxlength="253"
            autocapitalize="none"
            spellcheck="false"
            bind:value={fresh.host}
            aria-invalid={wrong("host")}
          />
        </div>
        <div class="field">
          <label for="resource-port">{t("admin.port")}</label>
          <input id="resource-port" class="mono" type="number" required min="1" max="65535" bind:value={fresh.port} aria-invalid={wrong("port")} />
        </div>
      </div>
      <div class="field">
        <label for="resource-group">{t("admin.gatewayGroup")}</label>
        <select id="resource-group" required bind:value={fresh.group} aria-invalid={wrong("group")}>
          <option value="" disabled>{t("admin.choose")}</option>
          {#each view.gateway_groups as g (g)}
            <option value={g}>{g}</option>
          {/each}
        </select>
      </div>
      <div class="field">
        <label for="resource-key">{t("admin.hostKey")}</label>
        <textarea
          id="resource-key"
          class="mono"
          required
          maxlength="1024"
          rows="3"
          spellcheck="false"
          bind:value={fresh.ssh_host_key}
          aria-invalid={wrong("ssh_host_key")}
          aria-describedby="resource-key-aide"
        ></textarea>
        <p id="resource-key-aide" class="hint">{t("admin.hostKeyHint")}</p>
      </div>
      <div class="actions">
        <button type="submit" disabled={busy}>{t("admin.add")}</button>
        <button type="button" class="secondary" onclick={() => (adding = false)}>{t("common.cancel")}</button>
      </div>
    </form>
  {:else if !groups && resource !== null}
    {@const r = resource}
    <section class="card panel" aria-labelledby="titre-panel">
      <div>
        <h2 id="titre-panel" tabindex="-1">{labelOf(r)}</h2>
        <p class="mono muted">{r.name}</p>
      </div>
      {@render refused()}
      <dl class="facts">
        <dt>{t("admin.address")}</dt>
        <dd class="mono">{r.host}:{r.port}</dd>
        <dt>{t("admin.accesses")}</dt>
        <dd>{protocolsOf(r) || t("admin.noAccess")}</dd>
        <dt>{t("admin.gatewayGroup")}</dt>
        <dd class="mono">{r.group}</dd>
        <dt>{t("admin.hostKey")}</dt>
        <dd>{t(r.host_key_pinned ? "admin.pinned" : "admin.notPinned")}</dd>
      </dl>
      <form onsubmit={rename}>
        <div class="field">
          <label for="display-name">{t("admin.display")}</label>
          <input
            id="display-name"
            maxlength="64"
            placeholder={r.name}
            bind:value={display}
            aria-invalid={wrong("display_name")}
            aria-describedby="display-name-aide"
          />
          <p id="display-name-aide" class="hint">{t("admin.displayHint")}</p>
        </div>
        <button type="submit" class="secondary" disabled={busy || display.trim() === (r.display_name ?? "")}>
          {t("admin.rename")}
        </button>
      </form>
      <h3>{t("admin.accounts")}</h3>
      {#if r.accounts.length > 0}
        <ul class="rows">
          {#each r.accounts as a (a)}
            <li>
              <span class="row-text mono">{a}</span>
              <span class="muted">{groupsOf(r, a).join(", ") || t("admin.inNoGroup")}</span>
            </li>
          {/each}
        </ul>
      {:else}
        <p class="muted">{t("admin.noAccount")}</p>
      {/if}
      <form onsubmit={addAccount}>
        <div class="field">
          <label for="account-name">{t("admin.addAccount")}</label>
          <input
            id="account-name"
            class="mono"
            required
            maxlength="256"
            autocapitalize="none"
            spellcheck="false"
            bind:value={account}
            aria-invalid={wrong("account")}
          />
        </div>
        <button type="submit" class="secondary" disabled={busy}><Icon name="plus" />{t("admin.addAccountAction")}</button>
      </form>
    </section>
  {:else if groups && group !== null}
    {@const g = group}
    <section class="card panel" aria-labelledby="titre-panel">
      <h2 id="titre-panel" class="mono" tabindex="-1">{g.name}</h2>
      {@render refused()}
      <p class="muted">{t("admin.groupIntro")}</p>
      {#if g.members.length === 0}
        <p>{t("admin.noMember")}</p>
      {:else}
        <ul class="rows">
          {#each g.members as m (`${m.account}@${m.resource}`)}
            <li>
              <span class="row-text mono">{m.account}@{m.resource}</span>
              <button
                type="button"
                class="secondary"
                disabled={busy}
                aria-label={t("admin.removeLabel", { account: m.account, resource: m.resource, group: g.name })}
                onclick={() => run(() => admin.removeMember({ group: g.name, ...m }), "admin.done.removed")}
                >{t("admin.remove")}</button
              >
            </li>
          {/each}
        </ul>
      {/if}
      <form aria-label={t("admin.addMember")} onsubmit={addMember}>
        <div class="field">
          <label for="member-account">{t("admin.addMember")}</label>
          <select id="member-account" class="mono" required bind:value={member}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each others as a (a.key)}
              <option value={a.key}>{a.key}</option>
            {/each}
          </select>
        </div>
        <button type="submit" disabled={busy}><Icon name="plus" />{t("admin.addMemberAction")}</button>
      </form>
    </section>
  {/if}
</div>

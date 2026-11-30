<script lang="ts">
  // The minimal administration of the inventory (ADR-0020, PR 16b), for the
  // role admin: resources, accounts, groups of accounts and their members.
  // The core audits every change; the ones that grant ask for an
  // authentication of less than five minutes (WEB-E007): the view asks the
  // two factors again, then retries the change once.
  import { onMount, tick } from "svelte";
  import { ApiError, admin, inventory, reauthenticate } from "./api";
  import type { AccountGroupMember, InventoryView } from "./api";
  import { refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    onFailure: (e: unknown) => string | null;
  }
  let { onFailure }: Props = $props();

  let view = $state<InventoryView | null>(null);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<string | null>(null);
  // The change waiting for the two factors.
  let pending = $state<{ action: () => Promise<void>; done: Key } | null>(null);
  let password = $state("");
  let totp = $state("");

  let resource = $state({ name: "", host: "", port: 22, group: "", ssh_host_key: "" });
  let account = $state({ resource: "", account: "" });
  let groupName = $state("");
  let member = $state({ group: "", target: "" });

  // Every account of the inventory, for the members.
  let accounts = $derived(
    (view?.resources ?? []).flatMap((r) =>
      r.accounts.map((a) => ({ resource: r.name, account: a, key: `${a}@${r.name}` })),
    ),
  );

  async function load() {
    loading = true;
    try {
      view = await inventory();
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(load);

  async function run(action: () => Promise<void>, message: Key): Promise<boolean> {
    busy = true;
    error = null;
    done = null;
    try {
      await action();
      done = t(message);
      await load();
      return true;
    } catch (e) {
      if (e instanceof ApiError && e.code === "WEB-E007") {
        pending = { action, done: message };
        await tick();
        document.getElementById("reauth-password")?.focus();
        return false;
      }
      error = onFailure(e);
      return false;
    } finally {
      busy = false;
    }
  }

  async function confirm(event: SubmitEvent) {
    event.preventDefault();
    if (pending === null || busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      await reauthenticate(password, totp.trim());
    } catch (e) {
      error = onFailure(e);
      busy = false;
      return;
    } finally {
      password = "";
      totp = "";
    }
    const { action, done: message } = pending;
    pending = null;
    busy = false;
    await run(action, message);
    await tick();
    document.getElementById("admin-result")?.focus();
  }

  function cancel() {
    pending = null;
    password = "";
    totp = "";
  }

  async function addResource(event: SubmitEvent) {
    event.preventDefault();
    const r = { ...resource, name: resource.name.trim(), host: resource.host.trim(), rdp: null };
    if (await run(() => admin.addResource(r), "admin.done.resource")) {
      resource = { name: "", host: "", port: 22, group: resource.group, ssh_host_key: "" };
    }
  }

  async function addAccount(event: SubmitEvent) {
    event.preventDefault();
    const a = { resource: account.resource, account: account.account.trim() };
    if (await run(() => admin.addAccount(a), "admin.done.account")) {
      account = { resource: account.resource, account: "" };
    }
  }

  async function addGroup(event: SubmitEvent) {
    event.preventDefault();
    const name = groupName.trim();
    if (await run(() => admin.addAccountGroup(name), "admin.done.group")) {
      groupName = "";
    }
  }

  async function addMember(event: SubmitEvent) {
    event.preventDefault();
    const target = accounts.find((a) => a.key === member.target);
    if (target === undefined) {
      return;
    }
    const m: AccountGroupMember = { group: member.group, resource: target.resource, account: target.account };
    await run(() => admin.addMember(m), "admin.done.member");
  }

  async function removeMember(m: AccountGroupMember) {
    await run(() => admin.removeMember(m), "admin.done.removed");
    await tick();
    document.getElementById("admin-result")?.focus();
  }
</script>

<section class="page admin" aria-labelledby="titre-admin">
  <h1 id="titre-admin" tabindex="-1">{t("admin.title")}</h1>
  <p>{t("admin.intro")}</p>

  <p id="admin-result" class="status" role="status" tabindex="-1">{done ?? ""}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}

  {#if pending}
    <form class="card reauth" aria-labelledby="titre-reauth" onsubmit={confirm}>
      <h2 id="titre-reauth">{t("admin.reauth.title")}</h2>
      <p>{t("admin.reauth.intro")}</p>
      <div class="field">
        <label for="reauth-password">{t("login.password")}</label>
        <input
          id="reauth-password"
          type="password"
          autocomplete="current-password"
          required
          maxlength="1024"
          bind:value={password}
        />
      </div>
      <div class="field">
        <label for="reauth-totp">{t("login.totp")}</label>
        <input
          id="reauth-totp"
          autocomplete="one-time-code"
          inputmode="numeric"
          pattern="[0-9]{'{'}6{'}'}"
          required
          maxlength="6"
          bind:value={totp}
          aria-describedby="reauth-totp-aide"
        />
        <p id="reauth-totp-aide" class="hint">{t("login.totpHint")}</p>
      </div>
      <div class="actions">
        <button type="submit" class="inline" disabled={busy}>{t("admin.reauth.submit")}</button>
        <button type="button" class="secondary inline" onclick={cancel} disabled={busy}>
          {t("factor.cancel")}
        </button>
      </div>
    </form>
  {/if}

  {#if view === null}
    <p class="status">{loading ? t("admin.loading") : ""}</p>
  {:else}
    {#if view.truncated}
      <p class="hint">{t("admin.truncated")}</p>
    {/if}
    <h2>{t("admin.resources")}</h2>
    {#if view.resources.length === 0}
      <p class="empty">{t("admin.noResource")}</p>
    {:else}
      <div class="table-wrap">
        <table>
          <caption>{t("admin.resources")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("catalog.resource")}</th>
              <th scope="col">{t("admin.address")}</th>
              <th scope="col">{t("admin.gatewayGroup")}</th>
              <th scope="col">{t("admin.hostKey")}</th>
              <th scope="col">{t("admin.accounts")}</th>
            </tr>
          </thead>
          <tbody>
            {#each view.resources as r (r.name)}
              <tr>
                <th scope="row" class="mono">{r.name}</th>
                <td class="mono">{r.host}:{r.port}</td>
                <td class="mono">{r.group}</td>
                <td>{r.host_key_pinned ? t("admin.pinned") : t("admin.notPinned")}</td>
                <td class="mono">{r.accounts.join(", ")}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <h2>{t("admin.groups")}</h2>
    {#if view.account_groups.length === 0}
      <p class="empty">{t("admin.noGroup")}</p>
    {:else}
      <div class="table-wrap">
        <table>
          <caption>{t("admin.groups")}</caption>
          <thead>
            <tr>
              <th scope="col">{t("admin.group")}</th>
              <th scope="col">{t("admin.members")}</th>
            </tr>
          </thead>
          <tbody>
            {#each view.account_groups as g (g.name)}
              <tr>
                <th scope="row" class="mono">{g.name}</th>
                <td>
                  {#if g.members.length === 0}
                    <span class="muted">{t("admin.noMember")}</span>
                  {:else}
                    <ul class="members">
                      {#each g.members as m (`${m.account}@${m.resource}`)}
                        <li>
                          <span class="mono">{m.account}@{m.resource}</span>
                          <button
                            type="button"
                            class="secondary small"
                            disabled={busy}
                            aria-label={t("admin.removeLabel", {
                              account: m.account,
                              resource: m.resource,
                              group: g.name,
                            })}
                            onclick={() => removeMember({ group: g.name, ...m })}>{t("admin.remove")}</button
                          >
                        </li>
                      {/each}
                    </ul>
                  {/if}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {/if}

    <h2>{t("admin.changes")}</h2>
    <div class="forms">
      <form class="card" aria-labelledby="titre-add-resource" onsubmit={addResource}>
        <h3 id="titre-add-resource">{t("admin.addResource")}</h3>
        <div class="field">
          <label for="resource-name">{t("admin.name")}</label>
          <input
            id="resource-name"
            required
            maxlength="63"
            autocapitalize="none"
            spellcheck="false"
            bind:value={resource.name}
            aria-describedby="resource-name-aide"
          />
          <p id="resource-name-aide" class="hint">{t("admin.nameHint")}</p>
        </div>
        <div class="field">
          <label for="resource-host">{t("admin.host")}</label>
          <input
            id="resource-host"
            required
            maxlength="253"
            autocapitalize="none"
            spellcheck="false"
            bind:value={resource.host}
          />
        </div>
        <div class="field">
          <label for="resource-port">{t("admin.port")}</label>
          <input id="resource-port" type="number" required min="1" max="65535" bind:value={resource.port} />
        </div>
        <div class="field">
          <label for="resource-group">{t("admin.gatewayGroup")}</label>
          <select id="resource-group" required bind:value={resource.group}>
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
            required
            maxlength="1024"
            rows="3"
            spellcheck="false"
            bind:value={resource.ssh_host_key}
            aria-describedby="resource-key-aide"
          ></textarea>
          <p id="resource-key-aide" class="hint">{t("admin.hostKeyHint")}</p>
        </div>
        <button type="submit" disabled={busy}>{t("admin.add")}</button>
      </form>

      <form class="card" aria-labelledby="titre-add-account" onsubmit={addAccount}>
        <h3 id="titre-add-account">{t("admin.addAccount")}</h3>
        <div class="field">
          <label for="account-resource">{t("catalog.resource")}</label>
          <select id="account-resource" required bind:value={account.resource}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each view.resources as r (r.name)}
              <option value={r.name}>{r.name}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="account-name">{t("catalog.account")}</label>
          <input
            id="account-name"
            required
            maxlength="256"
            autocapitalize="none"
            spellcheck="false"
            bind:value={account.account}
          />
        </div>
        <button type="submit" disabled={busy}>{t("admin.add")}</button>
      </form>

      <form class="card" aria-labelledby="titre-add-group" onsubmit={addGroup}>
        <h3 id="titre-add-group">{t("admin.addGroup")}</h3>
        <div class="field">
          <label for="group-name">{t("admin.name")}</label>
          <input
            id="group-name"
            required
            maxlength="63"
            autocapitalize="none"
            spellcheck="false"
            bind:value={groupName}
            aria-describedby="group-name-aide"
          />
          <p id="group-name-aide" class="hint">{t("admin.groupHint")}</p>
        </div>
        <button type="submit" disabled={busy}>{t("admin.create")}</button>
      </form>

      <form class="card" aria-labelledby="titre-add-member" onsubmit={addMember}>
        <h3 id="titre-add-member">{t("admin.addMember")}</h3>
        <div class="field">
          <label for="member-group">{t("admin.group")}</label>
          <select id="member-group" required bind:value={member.group}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each view.account_groups as g (g.name)}
              <option value={g.name}>{g.name}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="member-account">{t("catalog.account")}</label>
          <select id="member-account" required bind:value={member.target}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each accounts as a (a.key)}
              <option value={a.key}>{a.key}</option>
            {/each}
          </select>
        </div>
        <button type="submit" disabled={busy}>{t("admin.add")}</button>
      </form>
    </div>
  {/if}
  <button type="button" class="secondary inline" onclick={load} disabled={loading}>
    {t("catalog.refresh")}
  </button>
</section>

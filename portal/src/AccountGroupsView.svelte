<script lang="ts">
  // The groups of accounts (ADR-0020), for who may see the machines: a right is given
  // to the whole group. The core audits every change.
  import { onMount, tick } from "svelte";
  import { may } from "./admin-nav";
  import { admin, inventory } from "./api";
  import type { AccountGroupMember, InventoryView, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const keeps = $derived(may(session, "machines.accounts"));
  const changes = new Changes((e) => onFailure(e));

  let view = $state.raw<InventoryView | null>(null);
  let error = $state<string | null>(null);
  /** The last change belongs to the panel, not to the list. */
  let inPanel = $state(false);
  let selected = $state<string | null>(null);
  let groupName = $state("");
  let member = $state("");

  let group = $derived(view?.account_groups.find((g) => g.name === selected) ?? null);
  // Every account of the inventory out of the group, for its members.
  let others = $derived(
    (view?.resources ?? [])
      .flatMap((r) => r.accounts.map((a) => ({ resource: r.name, account: a, key: `${a}@${r.name}` })))
      .filter((a) => !(group?.members ?? []).some((m) => m.resource === a.resource && m.account === a.account)),
  );

  onMount(async () => {
    try {
      view = await inventory();
    } catch (e) {
      error = onFailure(e);
    }
  });

  async function run(panel: boolean, change: () => Promise<void>, message: Key) {
    inPanel = panel;
    await changes.run(async () => {
      await change();
      view = await inventory();
      changes.done = t(message);
      await tick();
      document.getElementById("admin-result")?.focus();
    });
  }
  async function choose(name: string) {
    selected = name;
    member = "";
    changes.error = null;
    await tick();
    document.getElementById("titre-panel")?.focus();
  }
  function addGroup(event: SubmitEvent) {
    event.preventDefault();
    const name = groupName.trim();
    void run(
      false,
      async () => {
        await admin.addAccountGroup(name);
        groupName = "";
        selected = name;
      },
      "admin.done.group",
    );
  }
  function addMember(event: SubmitEvent) {
    event.preventDefault();
    const target = others.find((a) => a.key === member);
    if (target !== undefined && group !== null) {
      const m: AccountGroupMember = { group: group.name, resource: target.resource, account: target.account };
      void run(
        true,
        async () => {
          await admin.addMember(m);
          member = "";
        },
        "admin.done.member",
      );
    }
  }
</script>

<div class="admin">
  <section class="admin-list" aria-labelledby="titre-groups">
    <a class="back" href="#admin"><Icon name="back" />{t("admin.resources")}</a>
    <h1 id="titre-groups" tabindex="-1">{t("admin.groups")}</h1>
    <p id="admin-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
    {#if error}<ErrorNote code={error} />{/if}
    {#if !inPanel}<ChangeNotes {changes} {session} {onFailure} />{/if}
    {#if view === null}
      <p class="muted">{error === null ? t("admin.loading") : ""}</p>
    {:else}
      {#if view.truncated}<p class="hint">{t("admin.truncated")}</p>{/if}
      {#if view.account_groups.length === 0}
        <p class="lead">{t("admin.noGroup")}</p>
      {:else}
        <ul class="lines">
          {#each view.account_groups as g (g.name)}
            <li>
              <button type="button" class="line line-go" aria-pressed={g.name === selected} onclick={() => void choose(g.name)}>
                <span class="line-text mono">{g.name}</span>
                <span class="muted">{t("admin.memberCount", { count: g.members.length })}</span>
              </button>
            </li>
          {/each}
        </ul>
      {/if}
      {#if keeps}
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
            aria-invalid={inPanel ? undefined : changes.wrong("name")}
            aria-describedby="group-name-aide"
          />
          <p id="group-name-aide" class="hint">{t("admin.groupHint")}</p>
        </div>
        <button type="submit" class="secondary" disabled={changes.busy}><Icon name="plus" />{t("admin.create")}</button>
      </form>
      {/if}
    {/if}
  </section>

  {#if group !== null}
    {@const g = group}
    <section class="card panel" aria-labelledby="titre-panel">
      <h2 id="titre-panel" class="mono" tabindex="-1">{g.name}</h2>
      {#if inPanel}<ChangeNotes {changes} {session} {onFailure} />{/if}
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
                disabled={changes.busy || !keeps}
                aria-label={t("admin.removeLabel", { account: m.account, resource: m.resource, group: g.name })}
                onclick={() => void run(true, () => admin.removeMember({ group: g.name, ...m }), "admin.done.removed")}
                >{t("admin.remove")}</button
              >
            </li>
          {/each}
        </ul>
      {/if}
      {#if keeps}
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
        <button type="submit" disabled={changes.busy}><Icon name="plus" />{t("admin.addMemberAction")}</button>
      </form>
      {/if}
    </section>
  {/if}
</div>

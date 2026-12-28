<script lang="ts">
  // The groups of accounts (ADR-0020), for who may see the machines: a right is given
  // to the whole group. The core audits every change.
  import { onMount, tick } from "svelte";
  import { may } from "./admin-nav";
  import { admin, destinations } from "./api";
  import type { AccountGroup, AccountGroupMember, AccountRef, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import type { Choice } from "./choices";
  import Finder from "./Finder.svelte";
  import ListPages from "./ListPages.svelte";
  import { Listing } from "./listing.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const keeps = $derived(may(session, "machines.accounts"));
  const changes = new Changes((e) => onFailure(e));

  const groups = new Listing<AccountGroup>(
    async (part) => {
      const found = await admin.accountGroups(part);
      return { items: found.groups, total: found.total };
    },
    (e) => onFailure(e),
  );
  let group = $state.raw<AccountGroup | null>(null);
  const members = new Listing<AccountRef & { display_name?: string }>(
    async (part) => {
      const found = await admin.accountGroup(group?.id ?? "", part);
      group = found.group;
      return { items: found.members, total: found.total };
    },
    (e) => onFailure(e),
  );
  /** The last change belongs to the panel, not to the list. */
  let inPanel = $state(false);
  let groupName = $state("");
  type Account = Choice & { ref: AccountRef };
  let member = $state.raw<Account | null>(null);

  /** The accounts of the destinations that answer to the search. */
  async function findAccounts(search: string) {
    const { destinations: found, total } = await destinations.list({ search, limit: 40 });
    const choices = found.flatMap((d) =>
      d.accounts.map(
        (a): Account => ({
          id: `${a.name}@${d.name}`,
          name: d.settings.display_name ?? d.name,
          hint: `${a.name}@${d.name}`,
          icon: "server",
          ref: { resource: d.name, account: a.name },
        }),
      ),
    );
    return { choices, more: total > found.length };
  }

  onMount(() => {
    void groups.load();
    return () => {
      groups.stop();
      members.stop();
    };
  });

  async function run(panel: boolean, change: () => Promise<void>, message: Key) {
    inPanel = panel;
    await changes.run(async () => {
      await change();
      await Promise.all([groups.load(), group === null ? undefined : members.load()]);
      changes.done = t(message);
      await tick();
      document.getElementById("admin-result")?.focus();
    });
  }
  async function choose(one: AccountGroup) {
    group = one;
    members.search = "";
    member = null;
    changes.error = null;
    await members.restart();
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
        const made = await admin.accountGroups({ search: name });
        group = made.groups.find((g) => g.name === name) ?? null;
      },
      "admin.done.group",
    );
  }
  function addMember(event: SubmitEvent) {
    event.preventDefault();
    if (member !== null && group !== null) {
      const m: AccountGroupMember = { group: group.name, ...member.ref };
      void run(
        true,
        async () => {
          await admin.addMember(m);
          member = null;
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
    {#if groups.error}<ErrorNote code={groups.error} />{/if}
    {#if !inPanel}<ChangeNotes {changes} {session} {onFailure} />{/if}
    {#if groups.total > groups.size || groups.search !== ""}
      <div class="search">
        <label class="visually-hidden" for="account-groups-search">{t("teams.search")}</label>
        <Icon name="search" />
        <input
          id="account-groups-search"
          type="search"
          maxlength="64"
          autocomplete="off"
          placeholder={t("teams.search")}
          bind:value={groups.search}
          oninput={() => groups.typed()}
        />
      </div>
    {/if}
    {#if groups.items === null}
      <p class="muted">{groups.error === null ? t("admin.loading") : ""}</p>
    {:else}
      {#if groups.items.length === 0}
        <p class="lead">{t(groups.search.trim() === "" ? "admin.noGroup" : "admin.noMatch")}</p>
      {:else}
        <ul class="lines">
          {#each groups.items as g (g.id)}
            <li>
              <button type="button" class="line line-go" aria-pressed={g.id === group?.id} onclick={() => void choose(g)}>
                <span class="line-text mono">{g.name}</span>
                <span class="muted">{counted("admin.memberCount", g.members)}</span>
              </button>
            </li>
          {/each}
        </ul>
        <ListPages list={groups} label={t("teams.pages")} />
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
      {#if members.error}<ErrorNote code={members.error} />{/if}
      {#if g.members > members.size}
        <div class="field">
          <label for="group-accounts-search">{t("admin.memberSearch")}</label>
          <input
            id="group-accounts-search"
            type="search"
            maxlength="64"
            autocomplete="off"
            bind:value={members.search}
            oninput={() => members.typed()}
          />
        </div>
      {/if}
      {#if (members.items ?? []).length === 0}
        <p>{t(members.search.trim() === "" ? "admin.noMember" : "admin.noMatch")}</p>
      {:else}
        <ul class="rows">
          {#each members.items ?? [] as m (`${m.account}@${m.resource}`)}
            <li>
              <span class="row-text mono">{m.account}@{m.resource}</span>
              <button
                type="button"
                class="secondary"
                disabled={changes.busy || !keeps}
                aria-label={t("admin.removeLabel", { account: m.account, resource: m.resource, group: g.name })}
                onclick={() => void run(true, () => admin.removeMember({ group: g.name, resource: m.resource, account: m.account }), "admin.done.removed")}
                >{t("admin.remove")}</button
              >
            </li>
          {/each}
        </ul>
        <ListPages list={members} label={t("admin.memberPages")} />
      {/if}
      {#if keeps}
      <form aria-label={t("admin.addMember")} onsubmit={addMember}>
        {#key g.id}
          <Finder
            label={t("admin.addMember")}
            placeholder={t("destinations.search")}
            find={findAccounts}
            chosen={member}
            onChange={(m) => (member = m)}
            {onFailure}
          />
        {/key}
        <button type="submit" disabled={changes.busy || member === null}><Icon name="plus" />{t("admin.addMemberAction")}</button>
      </form>
      {/if}
    </section>
  {/if}
</div>

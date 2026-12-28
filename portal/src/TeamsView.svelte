<script lang="ts">
  // The groups of people (ADR-0052): those created here change here, those
  // of a source follow their source.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { people } from "./api";
  import type { PersonItem, SessionInfo, UserGroupItem, UserGroupMember } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import ListPages from "./ListPages.svelte";
  import { Listing, PAUSE } from "./listing.svelte";
  import { counted, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { initialsOf } from "./people";

  interface Props {
    /** The group shown, from the address. */
    id: string;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onFailure }: Props = $props();
  const changing = $derived(may(session, "groups.change"));
  const changes = new Changes((e) => onFailure(e));

  const groups = new Listing<UserGroupItem>(
    async (part) => {
      const found = await people.groups(part);
      return { items: found.groups, total: found.total };
    },
    (e) => onFailure(e),
  );
  /** The group shown, and a page of its members. */
  let shown = $state.raw<UserGroupItem | null>(null);
  const members = new Listing<UserGroupMember>(
    async (part) => {
      const found = await people.group(id, part);
      shown = found.group;
      return { items: found.members, total: found.total };
    },
    (e) => onFailure(e),
  );
  let error = $state<string | null>(null);
  let creating = $state(false);
  let name = $state("");
  let search = $state("");
  let found = $state.raw<PersonItem[]>([]);
  let timer: number | undefined;

  const load = () => Promise.all([groups.load(), id === "" ? undefined : members.load()]);
  onMount(() => {
    void load();
    return () => {
      window.clearTimeout(timer);
      groups.stop();
      members.stop();
    };
  });

  async function run(change: () => Promise<void>, message: Key) {
    await changes.run(async () => {
      await change();
      await load();
      changes.done = t(message);
      await tick();
      document.getElementById("teams-result")?.focus();
    });
  }

  async function startCreating() {
    creating = true;
    await tick();
    document.getElementById("team-name")?.focus();
  }

  function create(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async () => {
      const { id: made } = await people.addGroup(name.trim());
      window.location.hash = `#teams/${made}`;
    });
  }

  function typed() {
    window.clearTimeout(timer);
    timer = window.setTimeout(async () => {
      const text = search.trim();
      if (text === "") {
        found = [];
        return;
      }
      try {
        const answer = await people.list(text, "all", 0, 50);
        if (text === search.trim()) {
          const inside = shown?.display_name ?? "";
          found = answer.people.filter((p) => p.state === "active" && !p.groups.includes(inside)).slice(0, 8);
        }
      } catch (e) {
        error = onFailure(e);
      }
    }, PAUSE);
  }
</script>

<div class="admin">
  <section class="admin-list" aria-labelledby="titre-teams">
    <a class="back" href="#people"><Icon name="back" />{t("title.people")}</a>
    <div class="heading">
      <h1 id="titre-teams" tabindex="-1">{t("title.teams")}</h1>
      {#if !creating}
        <button type="button" hidden={!changing} onclick={() => void startCreating()}><Icon name="plus" />{t("teams.new")}</button>
      {/if}
    </div>
    <p id="teams-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
    {#if creating}
      <form class="card" aria-label={t("teams.new")} onsubmit={create}>
        <div class="field">
          <label for="team-name">{t("teams.name")}</label>
          <input
            id="team-name"
            required
            maxlength="64"
            autocomplete="off"
            bind:value={name}
            aria-invalid={changes.wrong("display_name")}
            aria-describedby="team-name-aide"
          />
          <p id="team-name-aide" class="hint">{t("teams.nameHint")}</p>
        </div>
        <div class="actions">
          <button type="submit" disabled={changes.busy}>{t("admin.create")}</button>
          <button type="button" class="link" onclick={() => (creating = false)}>{t("common.cancel")}</button>
        </div>
      </form>
    {/if}
    {#if error}<ErrorNote code={error} />{/if}
    <ChangeNotes {changes} {session} {onFailure} />
    {#if groups.error}<ErrorNote code={groups.error} />{/if}
    {#if groups.total > groups.size || groups.search !== ""}
      <div class="search">
        <label class="visually-hidden" for="teams-search">{t("teams.search")}</label>
        <Icon name="search" />
        <input
          id="teams-search"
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
      <p class="muted">{groups.error === null ? t("app.loading") : ""}</p>
    {:else if groups.items.length === 0}
      <p class="lead">{t(groups.search.trim() === "" ? "teams.none" : "admin.noMatch")}</p>
    {:else}
          <ul class="lines">
            {#each groups.items as g (g.id)}
              <li>
                <a class="line line-go" href={`#teams/${g.id}`} aria-current={g.id === id ? "true" : undefined}>
                  <span class="line-text"><span class="line-name">{g.display_name}</span></span>
                  <span class="muted">{counted("teams.people", g.members)}, {counted("teams.accesses", g.accesses)}</span>
                  <span class="muted">{t(g.local ? "teams.local" : "teams.source")}</span>
                </a>
              </li>
            {/each}
          </ul>
      <ListPages list={groups} label={t("teams.pages")} />
    {/if}
  </section>

  {#if members.error}<ErrorNote code={members.error} />{/if}
  {#if shown !== null}
    {@const g = shown}
    <section class="card panel" aria-labelledby="titre-panel">
      <div>
        <h2 id="titre-panel" tabindex="-1">{g.display_name}</h2>
        <p class="mono muted">{g.name}</p>
      </div>
      {#if may(session, "accesses.give")}<a class="button secondary" href={`#rights/new:group:${g.id}`}><Icon name="plus" />{t("rights.giveGroup")}</a>{/if}
      {#if !g.local}<p class="muted">{t("teams.sourceIntro")}</p>{/if}
      {#if g.members > members.size}
        <div class="field">
          <label for="members-search">{t("teams.memberSearch")}</label>
          <input
            id="members-search"
            type="search"
            maxlength="64"
            autocomplete="off"
            bind:value={members.search}
            oninput={() => members.typed()}
          />
        </div>
      {/if}
      {#if (members.items ?? []).length === 0}
        <p>{t(members.search.trim() === "" ? "teams.empty" : "admin.noMatch")}</p>
      {:else}
            <ul class="rows">
              {#each members.items ?? [] as m (m.id)}
                <li>
                  <span class={`face small ${m.state === "disabled" ? "off" : ""}`} aria-hidden="true">{initialsOf(m.display_name)}</span>
                  <a class="row-text" href={`#people/${m.id}`}>{m.display_name}</a>
                  {#if m.state === "disabled"}<span class="chip">{t("people.disabled")}</span>{/if}
                  {#if m.source === undefined && changing}
                    <button
                      type="button"
                      class="secondary"
                      disabled={changes.busy}
                      aria-label={t("teams.removeLabel", { name: m.display_name, group: g.display_name })}
                      onclick={() => void run(() => people.removeMember(g.id, m.id), "teams.removed")}>{t("admin.remove")}</button
                    >
                  {/if}
                </li>
              {/each}
            </ul>
        <ListPages list={members} label={t("teams.memberPages")} />
      {/if}
      {#if g.local && changing}
        <div class="field">
          <label for="team-add">{t("teams.add")}</label>
          <input
            id="team-add"
            type="search"
            maxlength="64"
            autocomplete="off"
            placeholder={t("teams.addHint")}
            bind:value={search}
            oninput={typed}
          />
        </div>
        {#if found.length > 0}
          <ul class="rows">
            {#each found as p (p.id)}
              <li>
                <span class="row-text">{p.display_name} <span class="mono muted">{p.name}</span></span>
                <button
                  type="button"
                  class="secondary"
                  disabled={changes.busy}
                  aria-label={t("teams.addLabel", { name: p.display_name, group: g.display_name })}
                  onclick={() => {
                    search = "";
                    found = [];
                    void run(() => people.addMember(g.id, p.id), "teams.added");
                  }}>{t("teams.addAction")}</button
                >
              </li>
            {/each}
          </ul>
        {/if}
      {/if}
    </section>
  {/if}
</div>

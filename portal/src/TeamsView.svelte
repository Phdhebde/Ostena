<script lang="ts">
  // The groups of people (ADR-0052): those created here change here, those
  // of a source follow their source.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { people } from "./api";
  import type { PersonItem, SessionInfo, UserGroupDetail, UserGroupItem } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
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

  let groups = $state.raw<UserGroupItem[] | null>(null);
  let detail = $state.raw<UserGroupDetail | null>(null);
  let error = $state<string | null>(null);
  let creating = $state(false);
  let name = $state("");
  let search = $state("");
  let found = $state.raw<PersonItem[]>([]);
  let timer: number | undefined;

  async function load() {
    try {
      const [all, one] = await Promise.all([people.groups(), id === "" ? null : people.group(id)]);
      groups = all.groups;
      detail = one;
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    void load();
    return () => window.clearTimeout(timer);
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
          const inside = new Set(detail?.members.map((m) => m.id));
          found = answer.people.filter((p) => p.state === "active" && !inside.has(p.id)).slice(0, 8);
        }
      } catch (e) {
        error = onFailure(e);
      }
    }, 250);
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
    {#if groups === null}
      <p class="muted">{error === null ? t("app.loading") : ""}</p>
    {:else if groups.length === 0}
      <p class="lead">{t("teams.none")}</p>
    {:else}
      <Paged items={groups} label={t("teams.pages")}>
        {#snippet children(part)}
          <ul class="lines">
            {#each part as g (g.id)}
              <li>
                <a class="line line-go" href={`#teams/${g.id}`} aria-current={g.id === id ? "true" : undefined}>
                  <span class="line-text"><span class="line-name">{g.display_name}</span></span>
                  <span class="muted">{counted("teams.people", g.members)}, {counted("teams.accesses", g.accesses)}</span>
                  <span class="muted">{t(g.local ? "teams.local" : "teams.source")}</span>
                </a>
              </li>
            {/each}
          </ul>
        {/snippet}
      </Paged>
    {/if}
  </section>

  {#if detail !== null}
    {@const g = detail.group}
    <section class="card panel" aria-labelledby="titre-panel">
      <div>
        <h2 id="titre-panel" tabindex="-1">{g.display_name}</h2>
        <p class="mono muted">{g.name}</p>
      </div>
      {#if may(session, "accesses.give")}<a class="button secondary" href={`#rights/new:group:${g.id}`}><Icon name="plus" />{t("rights.giveGroup")}</a>{/if}
      {#if !g.local}<p class="muted">{t("teams.sourceIntro")}</p>{/if}
      {#if detail.members.length === 0}
        <p>{t("teams.empty")}</p>
      {:else}
        <Paged items={detail.members} label={t("teams.memberPages")}>
          {#snippet children(part)}
            <ul class="rows">
              {#each part as m (m.id)}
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
          {/snippet}
        </Paged>
        {#if detail.truncated}<p class="hint">{t("teams.truncated")}</p>{/if}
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

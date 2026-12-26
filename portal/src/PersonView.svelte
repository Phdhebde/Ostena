<script lang="ts">
  // The page of a person (ADR-0052): where they may go, what they
  // administer, their groups, how they sign in; a new link, disable, enable.
  import { onMount, tick } from "svelte";
  import { currentSession, people } from "./api";
  import type { AdminRole, InvitationLink, PersonDetail, SessionInfo, UserGroupItem } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import LinkReady from "./LinkReady.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatDate, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { ROLES, initialsOf } from "./people";
  import { endOf } from "./rights-words";

  interface Props {
    id: string;
    session: SessionInfo;
    /** The roles of the session changed. */
    onSession: (s: SessionInfo) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onSession, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let detail = $state.raw<PersonDetail | null>(null);
  let groups = $state.raw<UserGroupItem[]>([]);
  let error = $state<string | null>(null);
  let invited = $state.raw<InvitationLink | null>(null);
  let joining = $state("");
  let reason = $state("");
  let disabling = $state(false);
  let dialog = $state<HTMLDialogElement | null>(null);
  /** Which card a change belongs to: its refusal is shown there. */
  let place = $state<"head" | "roles" | "groups" | "login">("head");

  let person = $derived(detail?.person ?? null);
  let others = $derived(groups.filter((g) => g.local && !(detail?.groups ?? []).some((own) => own.id === g.id)));

  async function load() {
    try {
      const read = await people.page(id);
      await keepTitle("titre-people", () => {
        detail = read;
      });
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(async () => {
    await load();
    groups = (await people.groups().catch(() => null))?.groups ?? [];
  });

  /** A change, then the page as it is now; `message` is announced. */
  async function run(at: typeof place, change: (despite: boolean) => Promise<void>, message: Key) {
    place = at;
    await changes.run(async (despite) => {
      await change(despite);
      await load();
      changes.done = t(message);
      await tick();
      document.getElementById("people-result")?.focus();
    });
  }

  function setRole(event: Event & { currentTarget: HTMLInputElement }, role: AdminRole) {
    const granted = event.currentTarget.checked;
    // The box shows what the core holds, not what is asked.
    event.currentTarget.checked = !granted;
    void run(
      "roles",
      async (d) => {
        await people.setRole(id, role, granted, d);
        // One's own: the pages it opens or closes follow at once.
        const own = id === session.user ? await currentSession() : null;
        if (own !== null) {
          onSession(own);
        }
      },
      granted ? "people.roleGiven" : "people.roleTaken",
    );
  }

  function link(at: typeof place, ask: () => Promise<InvitationLink>) {
    place = at;
    void changes.run(async () => {
      invited = await ask();
    });
  }

  async function askDisable() {
    reason = "";
    disabling = true;
    await tick();
    dialog?.showModal();
  }
  function disable(event: SubmitEvent) {
    event.preventDefault();
    const why = reason.trim();
    dialog?.close();
    void run("head", (d) => people.disable(id, why, d), "people.disabledDone");
  }
</script>

{#snippet notes(at: typeof place)}
  {#if place === at}<ChangeNotes {changes} {session} {onFailure} />{/if}
{/snippet}

{#if invited !== null && person !== null}
  <LinkReady
    name={person.display_name}
    {invited}
    onDone={() => {
      invited = null;
      void load().then(() => document.getElementById("titre-people")?.focus());
    }}
  />
{:else}
  <section class="stack" aria-labelledby="titre-people">
    <a class="back" href="#people"><Icon name="back" />{t("title.people")}</a>
    {#if detail === null || person === null}
      <h1 id="titre-people" tabindex="-1">{t("title.people")}</h1>
      {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("app.loading")}</p>{/if}
    {:else}
      {@const d = detail}
      {@const p = person}
      {@const active = p.state === "active"}
      <div class="heading">
        <div class="who">
          <span class={`face big ${active ? "" : "off"}`} aria-hidden="true">{initialsOf(p.display_name)}</span>
          <div>
            <h1 id="titre-people" tabindex="-1">{p.display_name}</h1>
            <p class="muted">
              <span class="mono">{p.name}</span>
              {#if !active}
                <span class="chip">{t("people.disabled")}</span>
              {:else if p.invited_until !== undefined}
                <span class="chip wait"><Icon name="clock" />{t("people.invitedUntil", { when: formatWhen(p.invited_until) })}</span>
              {/if}
            </p>
          </div>
        </div>
        <div class="actions">
          {#if session.roles.includes("audit")}
            <a class="button secondary" href={`#audit/${encodeURIComponent(p.name)}`}>{t("people.sessions")}</a>
            <a class="button secondary" href={`#journal/${encodeURIComponent(p.name)}`}>{t("journal.history")}</a>
          {/if}
          {#if active}
            <button type="button" class="secondary" disabled={changes.busy} onclick={() => void askDisable()}
              >{t("people.disable")}</button
            >
          {:else if p.source === undefined}
            <button type="button" disabled={changes.busy} onclick={() => link("head", () => people.enable(id))}
              >{t("people.enable")}</button
            >
          {/if}
        </div>
      </div>
      <p id="people-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
      {@render notes("head")}
      {#if !active}
        <p class="card soft">
          {d.disabled_at === undefined ? t("people.isDisabled") : t("people.disabledSince", { when: formatDate(d.disabled_at) })}
          {d.disabled_reason === undefined ? "" : t("people.because", { reason: d.disabled_reason })}
          {t(p.source === undefined ? "people.canEnable" : "people.sourceEnables", { source: p.source ?? "" })}
        </p>
      {/if}

      <div class="person-page">
        <div class="stack">
          <section class="card" aria-labelledby="titre-acces">
            <div class="heading">
              <h2 id="titre-acces">{t("people.where", { name: p.display_name })}</h2>
              {#if active}
                <a class="button secondary" href={`#rights/new:user:${id}`}><Icon name="plus" />{t("rights.give")}</a>
              {/if}
            </div>
            {#if d.accesses.length === 0}
              <p class="muted">{t("people.nowhere")}</p>
            {:else}
              <ul class="rows">
                {#each d.accesses as a (`${a.account}@${a.resource}`)}
                  <li>
                    <span class="row-text">
                      <strong>{a.display_name ?? a.resource}</strong><br />
                      <span class="muted"><span class="mono">{a.account}</span>, {a.protocols.map((x) => t(`protocol.${x}` as Key)).join(", ")}</span>
                    </span>
                    <span class="muted">{endOf(a.valid_until)}</span>
                    {#if a.on_request}<span class="chip wait">{t("people.onRequest")}</span>{/if}
                    {#if active}
                      <a
                        class="button secondary"
                        href={`#rights/check:${id}:${a.resource}`}
                        aria-label={t("rights.whyLabel", { target: a.display_name ?? a.resource })}>{t("rights.why")}</a
                      >
                    {/if}
                  </li>
                {/each}
              </ul>
            {/if}
          </section>

          <section class="card" aria-labelledby="titre-role">
            <h2 id="titre-role">{t("people.role")}</h2>
            <p class="muted">{t("people.roleIntro")}</p>
            <div class="roles">
              {#each ROLES as r (r)}
                <label>
                  <input
                    type="checkbox"
                    checked={p.roles.includes(r)}
                    disabled={changes.busy || !active}
                    onchange={(e) => setRole(e, r)}
                  /><span>{t(`role.${r}` as Key)}</span>
                </label>
              {/each}
            </div>
            {@render notes("roles")}
          </section>
        </div>

        <div class="stack">
          <section class="card" aria-labelledby="titre-ses-groupes">
            <h2 id="titre-ses-groupes">{t("people.groups")}</h2>
            {#if d.groups.length === 0}<p class="muted">{t("people.inNoGroup")}</p>{/if}
            <ul class="rows">
              {#each d.groups as g (g.id)}
                <li>
                  <a class="row-text" href={`#teams/${g.id}`}>{g.display_name}</a>
                  {#if g.source === undefined}
                    <button
                      type="button"
                      class="secondary"
                      disabled={changes.busy}
                      aria-label={t("teams.removeLabel", { name: p.display_name, group: g.display_name })}
                      onclick={() => void run("groups", () => people.removeMember(g.id, id), "teams.removed")}
                      >{t("admin.remove")}</button
                    >
                  {:else}
                    <span class="muted">{t("people.from", { source: g.source })}</span>
                  {/if}
                </li>
              {/each}
            </ul>
            {#if others.length > 0}
              <form
                onsubmit={(e) => {
                  e.preventDefault();
                  const group = joining;
                  joining = "";
                  void run("groups", () => people.addMember(group, id), "teams.added");
                }}
              >
                <div class="field">
                  <label for="person-join">{t("people.join")}</label>
                  <select id="person-join" required bind:value={joining}>
                    <option value="" disabled>{t("admin.choose")}</option>
                    {#each others as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
                  </select>
                </div>
                <button type="submit" class="secondary" disabled={changes.busy}><Icon name="plus" />{t("people.joinAction")}</button>
              </form>
            {/if}
            {@render notes("groups")}
          </section>

          <section class="card" aria-labelledby="titre-sa-connexion">
            <h2 id="titre-sa-connexion">{t("people.signIn")}</h2>
            {#if p.source !== undefined}
              <p>{t("people.bySource", { source: p.source })}</p>
            {/if}
            <dl class="facts">
              {#if p.source === undefined}
                <dt>{t("login.password")}</dt>
                <dd>
                  {d.sign_in.password_set_at === undefined
                    ? t("people.notChosen")
                    : t("people.chosen", { when: formatDate(d.sign_in.password_set_at) })}
                </dd>
              {/if}
              <dt>{t("people.code")}</dt>
              <dd>{t(d.sign_in.totp ? "people.codeApp" : "people.codeNone")}</dd>
              <dt>{t("people.keys")}</dt>
              <dd>{d.sign_in.security_keys === 0 ? t("people.keysNone") : d.sign_in.security_keys}</dd>
              <dt>{t("people.lastLogin")}</dt>
              <dd>{p.last_login_at === undefined ? t("people.never") : formatWhen(p.last_login_at)}</dd>
              <dt>{t("people.openLogins")}</dt>
              <dd>{d.open_logins}</dd>
              {#if d.sign_in.locked_until !== undefined}
                <dt>{t("people.locked")}</dt>
                <dd>{t("people.lockedUntil", { when: formatWhen(d.sign_in.locked_until) })}</dd>
              {/if}
            </dl>
            {#if active && p.source === undefined}
              <button type="button" class="secondary" disabled={changes.busy} onclick={() => link("login", () => people.renew(id))}
                >{t("people.newLink")}</button
              >
              <p class="hint">{t("people.newLinkHint")}</p>
            {/if}
            {@render notes("login")}
          </section>
        </div>
      </div>
    {/if}
  </section>
{/if}

{#if disabling && detail !== null}
  {@const d = detail}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-desactiver" onclose={() => (disabling = false)}>
    <form onsubmit={disable}>
      <h2 id="titre-desactiver">{t("people.disableTitle", { name: d.person.display_name })}</h2>
      <p>
        {t(d.own ? "people.disableOwn" : "people.disableIntro")}
        {d.open_logins > 0 ? counted("people.disableOpen", d.open_logins) : ""}
      </p>
      <p>{t("people.disableKept")}</p>
      <div class="field">
        <label for="disable-reason">{t("people.why")}</label>
        <input id="disable-reason" maxlength="256" autocomplete="off" bind:value={reason} aria-describedby="disable-reason-aide" />
        <p id="disable-reason-aide" class="hint">{t("people.whyHint")}</p>
      </div>
      <button type="submit" class="wide">{t("people.disable")}</button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}

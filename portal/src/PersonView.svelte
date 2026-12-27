<script lang="ts">
  // The page of a person (ADR-0052, ADR-0056), one question per tab: what
  // they may open, what they administer, their groups and how they sign in,
  // what they did; a new link, disable, enable.
  import { onMount, tick } from "svelte";
  import { currentSession, people } from "./api";
  import type { AdminRole, InvitationLink, PersonDetail, SessionInfo, UserGroupItem } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import LinkReady from "./LinkReady.svelte";
  import Paged from "./Paged.svelte";
  import PersonActivity from "./PersonActivity.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatDate, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { ABILITIES, ROLES, initialsOf } from "./people";
  import { endOf } from "./rights-words";

  interface Props {
    id: string;
    /** The tab to open: `roles`, `login`, `activity`; the accesses otherwise. */
    part: string;
    session: SessionInfo;
    /** The roles of the session changed. */
    onSession: (s: SessionInfo) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, part, session, onSession, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let detail = $state.raw<PersonDetail | null>(null);
  let groups = $state.raw<UserGroupItem[]>([]);
  let error = $state<string | null>(null);
  let invited = $state.raw<InvitationLink | null>(null);
  let joining = $state("");
  let reason = $state("");
  let disabling = $state(false);
  let dialog = $state<HTMLDialogElement | null>(null);
  /** What they did is for who reads the journal. */
  type Tab = "access" | "roles" | "login" | "activity";
  const TABS = $derived<readonly Tab[]>(["access", "roles", "login", ...(session.roles.includes("audit") ? (["activity"] as const) : [])]);
  // svelte-ignore state_referenced_locally
  let tab = $state<Tab>(TABS.find((x) => x === part) ?? "access");
  /** Which part a change belongs to: its refusal is shown there. */
  let place = $state<"head" | "roles" | "groups">("head");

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

  function setRole(role: AdminRole, granted: boolean) {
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

  function show(which: Tab) {
    tab = which;
    changes.done = "";
  }
  /** The arrows go from a tab to the next one, as in every list of tabs. */
  function arrow(event: KeyboardEvent, from: Tab) {
    const at = TABS.indexOf(from);
    const to =
      event.key === "ArrowRight"
        ? TABS[(at + 1) % TABS.length]
        : event.key === "ArrowLeft"
          ? TABS.at(at - 1)
          : event.key === "Home"
            ? TABS[0]
            : event.key === "End"
              ? TABS.at(-1)
              : undefined;
    if (to !== undefined) {
      event.preventDefault();
      show(to);
      document.getElementById(`tab-${to}`)?.focus();
    }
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
              {#if p.groups.length > 0}<span>{p.groups.join(", ")}</span>{/if}
              {#if !active}
                <span class="chip"><Icon name="pause" />{t("people.disabled")}</span>
              {:else if p.invited_until !== undefined}
                <span class="chip wait"><Icon name="clock" />{t("people.invitedUntil", { when: formatWhen(p.invited_until) })}</span>
              {:else if p.last_login_at !== undefined}
                <span>{t("people.seen", { when: formatWhen(p.last_login_at) })}</span>
              {/if}
            </p>
          </div>
        </div>
        <div class="actions">
          {#if active}
            {#if p.source === undefined}
              <button type="button" class="secondary" disabled={changes.busy} onclick={() => link("head", () => people.renew(id))}
                ><Icon name="key" />{t("people.newLink")}</button
              >
            {/if}
            <button type="button" class="secondary risky" disabled={changes.busy} onclick={() => void askDisable()}
              >{t("people.disable")}</button
            >
          {:else if p.source === undefined}
            <button type="button" disabled={changes.busy} onclick={() => link("head", () => people.enable(id))}
              >{t("people.enable")}</button
            >
          {/if}
        </div>
      </div>
      <p id="people-result" class={changes.done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{changes.done}</p>
      {@render notes("head")}
      {#if !active}
        <p class="card soft">
          {d.disabled_at === undefined ? t("people.isDisabled") : t("people.disabledSince", { when: formatDate(d.disabled_at) })}
          {d.disabled_reason === undefined ? "" : t("people.because", { reason: d.disabled_reason })}
          {t(p.source === undefined ? "people.canEnable" : "people.sourceEnables", { source: p.source ?? "" })}
        </p>
      {/if}

      <div class="tabs" role="tablist" aria-label={t("people.parts", { name: p.display_name })}>
        {#each TABS as x (x)}
          {@const count = x === "access" ? d.accesses.length : x === "roles" ? p.roles.length : null}
          <button
            type="button"
            role="tab"
            id={`tab-${x}`}
            aria-controls="person-part"
            aria-selected={x === tab}
            tabindex={x === tab ? 0 : -1}
            onclick={() => show(x)}
            onkeydown={(e) => arrow(e, x)}
            >{t(`people.tab.${x}`)}{#if count !== null}<span class="tab-count">{count}</span>{/if}</button
          >
        {/each}
      </div>

      <div id="person-part" class="stack" role="tabpanel" aria-labelledby={`tab-${tab}`}>
        {#if tab === "access"}
          <div class="heading">
            <p class="lead">
              {d.accesses.length === 0
                ? t("people.opensNothing", { name: p.display_name })
                : t("people.opens", { name: p.display_name, what: counted("people.destinations", p.destinations) })}
            </p>
            {#if active}
              <a class="button" href={`#rights/new:user:${id}`}><Icon name="plus" />{t("rights.give")}</a>
            {/if}
          </div>
          {#if d.accesses.length > 0}
            <Paged items={d.accesses} label={t("people.accessPages")}>
              {#snippet children(part)}
                <div class="card list-card">
                  <table class="list-table">
                    <thead>
                      <tr>
                        <th scope="col">{t("people.column.where")}</th>
                        <th scope="col" class="wide-only">{t("people.column.account")}</th>
                        <th scope="col">{t("people.column.until")}</th>
                        <th scope="col"><span class="visually-hidden">{t("rights.why")}</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {#each part as a (`${a.account}@${a.resource}`)}
                        <tr>
                          <th scope="row"><strong>{a.display_name ?? a.resource}</strong></th>
                          <td class="wide-only">
                            <span class="mono">{a.account}</span>
                            <span class="muted">{a.protocols.map((x) => t(`protocol.${x}` as Key)).join(", ")}</span>
                          </td>
                          <td>
                            {endOf(a.valid_until)}
                            {#if a.on_request}<span class="chip wait"><Icon name="inbox" />{t("people.onRequest")}</span>{/if}
                          </td>
                          <td class="last">
                            {#if active}
                              <a
                                class="button secondary"
                                href={`#rights/check:${id}:${a.resource}`}
                                aria-label={t("rights.whyLabel", { target: a.display_name ?? a.resource })}>{t("rights.why")}</a
                              >
                            {/if}
                          </td>
                        </tr>
                      {/each}
                    </tbody>
                  </table>
                </div>
              {/snippet}
            </Paged>
          {/if}
        {:else if tab === "roles"}
          <p class="lead">{t(p.roles.length === 0 ? "people.administersNothing" : "people.administers", { name: p.display_name })}</p>
          {@render notes("roles")}
          <ul class="role-cards">
            {#each ROLES as r (r)}
              {@const held = p.roles.includes(r)}
              <li class={`card ${held ? "held" : ""}`}>
                <h2>{t(`role.${r}.name`)}{#if held}<span class="chip good"><Icon name="check" />{t("people.roleHeld")}</span>{/if}</h2>
                <ul class="can">
                  {#each ABILITIES[r] as can (can)}
                    <li><Icon name={held ? "check" : "minus"} />{t(`can.${can}`)}</li>
                  {/each}
                </ul>
                <button
                  type="button"
                  class={held ? "secondary risky" : "secondary"}
                  disabled={changes.busy || !active}
                  aria-label={t(held ? "people.roleTakeLabel" : "people.roleGiveLabel", { role: t(`role.${r}.name`), name: p.display_name })}
                  onclick={() => setRole(r, !held)}>{t(held ? "admin.remove" : "people.roleGive")}</button
                >
              </li>
            {/each}
          </ul>
        {:else if tab === "login"}
          <div class="person-page">
            <section class="card" aria-labelledby="titre-ses-groupes">
              <h2 id="titre-ses-groupes">{t("people.groups")}</h2>
              <p class="muted">{t("people.groupHint")}</p>
              {#if d.groups.length === 0}<p>{t("people.inNoGroup")}</p>{/if}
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
              {#if active && p.source === undefined}<p class="hint">{t("people.newLinkHint")}</p>{/if}
            </section>
          </div>
        {:else}
          <PersonActivity person={p} {onFailure} />
        {/if}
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

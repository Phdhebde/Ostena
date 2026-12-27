<script lang="ts">
  // Someone new (ADR-0052): a name, a login name, a group, a role if any. No
  // password: the person chooses theirs, by the link this page gives.
  import { onMount } from "svelte";
  import { may } from "./admin-nav";
  import { PRESET_NAMES, contained, choiceOf, grantsOf, whole, withPreset } from "./administration";
  import type { Held } from "./administration";
  import { people } from "./api";
  import type { InvitationLink, SessionInfo, UserGroupItem } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import Icon from "./Icon.svelte";
  import LinkReady from "./LinkReady.svelte";
  import { t } from "./i18n.svelte";
  import { loginOf } from "./people";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let display = $state("");
  let login = $state("");
  /** The login name follows the name until it is typed. */
  let typed = $state(false);
  let group = $state("");
  let held = $state.raw<Held>(new Set());
  const joins = $derived(may(session, "groups.change"));
  /** Who invites for a group only: the person joins it. */
  const scope = $derived(session.limited?.includes("people.invite") === true ? (session.scopes ?? []).join(", ") : null);
  let groups = $state.raw<UserGroupItem[]>([]);
  let invited = $state.raw<InvitationLink | null>(null);

  onMount(async () => {
    // Without them, the person joins a group later.
    if (!joins) {
      return;
    }
    groups = (await people.groups().catch(() => null))?.groups.filter((g) => g.local) ?? [];
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    const person = {
      name: login.trim(),
      display_name: display.trim(),
      groups: group === "" ? [] : [group],
      administration: grantsOf({ ...choiceOf([]), held: new Set(held) }),
    };
    void changes.run(async (despite) => {
      invited = await people.invite(person, despite);
    });
  }
</script>

{#if invited !== null}
  {@const id = invited.id}
  <LinkReady name={display.trim()} {invited} onDone={() => (window.location.hash = `#people/${id}`)} />
{:else}
  <section class="narrow" aria-labelledby="titre-people">
    <a class="back" href="#people"><Icon name="back" />{t("title.people")}</a>
    <h1 id="titre-people" tabindex="-1">{t("people.inviteTitle")}</h1>
    <p class="lead">{t("people.inviteIntro")}</p>
    <form onsubmit={submit}>
      <div class="field">
        <label for="person-display">{t("people.name")}</label>
        <input
          id="person-display"
          required
          maxlength="128"
          autocomplete="off"
          bind:value={display}
          oninput={() => {
            if (!typed) {
              login = loginOf(display);
            }
          }}
          aria-invalid={changes.wrong("display_name")}
        />
      </div>
      <div class="field">
        <label for="person-login">{t("people.login")}</label>
        <input
          id="person-login"
          class="mono"
          required
          maxlength="64"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          bind:value={login}
          oninput={() => (typed = login !== "")}
          aria-invalid={changes.wrong("name")}
          aria-describedby="person-login-aide"
        />
        <p id="person-login-aide" class="hint">{t("people.loginHint")}</p>
      </div>
      {#if joins}
        <div class="field">
          <label for="person-group">{t("people.group")}</label>
          <select id="person-group" bind:value={group} aria-describedby="person-group-aide">
            <option value="">{t("people.noGroup")}</option>
            {#each groups as g (g.id)}<option value={g.id}>{g.display_name}</option>{/each}
          </select>
          <p id="person-group-aide" class="hint">{t("people.groupHint")}</p>
        </div>
      {:else if scope !== null}
        <p class="hint">{t("people.joinsScope", { group: scope })}</p>
      {/if}
      {#if may(session, "roles.give")}
        <fieldset class="roles">
          <legend>{t("people.roleOptional")}</legend>
          <p class="hint">{t("people.roleHint")}</p>
          {#each PRESET_NAMES as p (p)}
            <label
              ><input
                type="checkbox"
                checked={whole(held, p)}
                disabled={contained(held, p)}
                onchange={(e) => (held = withPreset(held, p, e.currentTarget.checked))}
              /><span><strong>{t(`preset.${p}`)}</strong><br />{t(`preset.${p}.why`)}</span></label
            >
          {/each}
        </fieldset>
      {/if}
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy}>{t("people.create")}</button>
        <a class="button link" href="#people">{t("common.cancel")}</a>
      </div>
    </form>
  </section>
{/if}

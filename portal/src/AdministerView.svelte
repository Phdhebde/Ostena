<script lang="ts">
  // What a person may manage (ADR-0057): a ready-made role in one click, or
  // action by action; on what; until when. One page says all of it.
  import { onMount } from "svelte";
  import { currentSession, people } from "./api";
  import type { AdminRole, Permission, PersonDetail, ScopeChoices, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import {
    AREAS,
    PRESET_NAMES,
    besides,
    boundless,
    changed,
    choiceOf,
    contained,
    freed,
    grantsOf,
    limitable,
    limited,
    presetsOf,
    scopeOf,
    whole,
    withPreset,
  } from "./administration";
  import type { Choice, Held, Preset, ScopeKind } from "./administration";
  import { actionsOf, listed, permissionName } from "./administration-words";
  import { keepTitle } from "./focus";
  import { formatDate, formatWhen, t } from "./i18n.svelte";
  import { dateField, endOfDay } from "./rights";

  interface Props {
    id: string;
    /** The ready-made role to start from. */
    preset: Preset | null;
    session: SessionInfo;
    onSession: (s: SessionInfo) => void;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { id, preset, session, onSession, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  const ROLES: readonly AdminRole[] = ["admin", "policy", "audit", "supervisor"];
  const KINDS: readonly ScopeKind[] = ["people", "machines"];
  const DAY = 86_400;

  let detail = $state.raw<PersonDetail | null>(null);
  let groups = $state.raw<ScopeChoices>({ people: [], machines: [] });
  let error = $state<string | null>(null);
  let choice = $state.raw<Choice>(choiceOf([]));
  /** The roles held, whole or in part, when the page opened. */
  let had = $state.raw<AdminRole[]>([]);
  let fine = $state(false);
  /** What the page changed by itself, told where it happened. */
  let told = $state("");

  type Until = "keep" | "none" | "hour" | "0" | "7" | "30" | "90" | "date";
  const UNTILS: readonly Until[] = ["none", "hour", "0", "7", "30", "90", "date"];
  let until = $state<Until>("none");
  let date = $state("");
  const now = Math.floor(Date.now() / 1000);

  onMount(async () => {
    try {
      const [read, scopes] = await Promise.all([people.page(id), people.scopes()]);
      groups = scopes;
      const held = read.person.administration ?? [];
      had = held.map((g) => g.role);
      const before = choiceOf(held);
      choice = preset === null ? before : freed({ ...before, held: withPreset(before.held, preset, true) }).choice;
      fine = besides(choice.held).length > 0;
      until = held.some((g) => g.valid_until !== undefined) ? "keep" : "none";
      await keepTitle("titre-administrators", () => {
        detail = read;
      });
    } catch (e) {
      error = onFailure(e);
    }
  });

  function hold(next: Held) {
    const { choice: free, kinds } = freed({ ...choice, held: new Set(next) });
    choice = free;
    told = kinds.length === 0 ? "" : t("administer.freed");
  }
  function limit(kind: ScopeKind, group: string) {
    const { choice: next, gone } = limited(choice, kind, group);
    choice = next;
    told = gone.length === 0 ? "" : t("administer.gone", { what: listed(gone.map(permissionName)) });
  }

  const end = $derived.by(() => {
    switch (until) {
      case "keep":
      case "none":
        return undefined;
      case "hour":
        return now + 3600;
      case "0":
        return endOfDay(dateField(now));
      case "date":
        return date === "" ? undefined : endOfDay(date);
      default:
        return now + Number(until) * DAY;
    }
  });
  /** The soonest end there is; a role added meanwhile takes it. */
  const kept = $derived(Math.min(...Object.values(choice.until)));
  const wanted = $derived.by<Choice>(() => {
    const last = until === "keep" ? kept : end;
    const added = ROLES.filter((r) => until !== "keep" || !had.includes(r));
    return {
      ...choice,
      until: { ...(until === "keep" ? choice.until : {}), ...(last === undefined ? {} : Object.fromEntries(added.map((r) => [r, last]))) },
    };
  });
  const ready = $derived(presetsOf(choice.held));
  const name = $derived(detail?.person.display_name ?? "");
  /** Notes on what gives more than it says. */
  const NOTES: readonly Permission[] = ["roles.give", "groups.change", "machines.accounts"];
  const notes = $derived(ready.includes("full") ? [] : NOTES.filter((p) => choice.held.has(p)));
  const places = $derived(
    KINDS.flatMap((kind) => {
      const group = groups[kind].find((g) => g.id === scopeOf(choice, kind));
      return group === undefined ? [] : [t(`administer.only.${kind}`, { group: group.name })];
    }),
  );

  function save(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async (despite) => {
      await people.administer(id, grantsOf(wanted), despite);
      const own = id === session.user ? await currentSession() : null;
      onSaid(t(choice.held.size === 0 ? "administer.taken" : "administer.saved", { name }));
      window.location.hash = own === null || own.permissions.includes("roles.give") ? "#administrators" : "#home";
      if (own !== null) {
        onSession(own);
      }
    });
  }
</script>

<section class="stack" aria-labelledby="titre-administrators">
  <a class="back" href="#administrators"><Icon name="back" />{t("title.administrators")}</a>
  {#if detail === null}
    <h1 id="titre-administrators" tabindex="-1">{t("title.administrators")}</h1>
    {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    <div class="titled">
      <h1 id="titre-administrators" tabindex="-1">{t("administer.title", { name })}</h1>
      <p class="muted">{t("administer.hint")}</p>
    </div>
    <form class="stack administer" onsubmit={save}>
      <fieldset class="presets">
        <legend class="visually-hidden">{t("administer.ready")}</legend>
        {#each PRESET_NAMES as p (p)}
          <label class="card preset">
            <input type="checkbox" checked={whole(choice.held, p)} disabled={contained(choice.held, p)} onchange={(e) => hold(withPreset(choice.held, p, e.currentTarget.checked))} />
            <span><strong>{t(`preset.${p}`)}</strong><span class="muted">{t(`preset.${p}.why`)}</span></span>
          </label>
        {/each}
      </fieldset>

      <details class="fine" bind:open={fine}>
        <summary>{t("administer.fine")}</summary>
        <div class="areas">
          {#each AREAS as { area, permissions } (area)}
            <fieldset class="card area">
              <legend>{t(`area.${area}`)}</legend>
              {#each permissions as p (p)}
                <label>
                  <input type="checkbox" checked={choice.held.has(p)} onchange={(e) => hold(changed(choice.held, [p], e.currentTarget.checked))} />
                  <span>{permissionName(p)}</span>
                </label>
              {/each}
            </fieldset>
          {/each}
        </div>
      </details>

      <div class="card">
        <h2>{t("administer.on")}</h2>
        <div class="on-what">
          {#each KINDS as kind (kind)}
            {@const at = scopeOf(choice, kind)}
            {#if limitable(choice.held, kind)}
              <div class="field">
                <label for={`scope-${kind}`}>{t(`administer.scope.${kind}`)}</label>
                <select
                  id={`scope-${kind}`}
                  value={at ?? "-"}
                  aria-describedby={boundless(choice.held, kind).length > 0 ? `scope-${kind}-aide` : undefined}
                  onchange={(e) => limit(kind, e.currentTarget.value)}
                >
                  {#if at === null}<option value="-" disabled>{t("administer.scope.several")}</option>{/if}
                  <option value="">{t(`administer.scope.${kind}.all`)}</option>
                  {#each groups[kind] as g (g.id)}<option value={g.id}>{t("administer.scope.group", { group: g.name })}</option>{/each}
                </select>
                {#if boundless(choice.held, kind).length > 0}
                  <p id={`scope-${kind}-aide`} class="hint">{t("administer.scope.hint")}</p>
                {/if}
              </div>
            {/if}
          {/each}
          <div class="field">
            <label for="administer-until">{t("rights.until")}</label>
            <select id="administer-until" bind:value={until} aria-invalid={changes.wrong("valid_until")}>
              {#if Number.isFinite(kept)}<option value="keep">{t("administer.until.keep", { when: formatWhen(kept) })}</option>{/if}
              {#each UNTILS as u (u)}<option value={u}>{t(`administer.until.${u}`)}</option>{/each}
            </select>
          </div>
          {#if until === "date"}
            <div class="field">
              <label for="administer-date">{t("rights.lastDay")}</label>
              <input id="administer-date" type="date" required min={dateField(now)} bind:value={date} />
            </div>
          {/if}
        </div>
      </div>

      <div class="card soft recap" role="status">
        <p>
          {choice.held.size === 0
            ? t("administer.nothing", { name })
            : t(ready.includes("full") ? "administer.canAll" : "administer.can", { name, what: actionsOf(choice.held) })}
          {places.join(" ")}
          {end === undefined ? "" : t("administer.canUntil", { when: until === "hour" ? formatWhen(end) : formatDate(end) })}
        </p>
        {#if told !== ""}<p>{told}</p>{/if}
        {#each notes as p (p)}<p class="muted">{t(`note.${p}` as "note.roles.give")}</p>{/each}
      </div>
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy}>{t("administer.save")}</button>
        <a class="button link" href="#administrators">{t("common.cancel")}</a>
      </div>
    </form>
  {/if}
</section>

<script lang="ts">
  // Giving an access is one sentence (ADR-0052, section 5): who, where, with
  // which account, how, when, until when. What is advised against is told
  // next to it, and never stops anyone.
  import { onMount, tick } from "svelte";
  import { rights } from "./api";
  import type { NewRight, RightChoices, RightItem, ScheduleItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { keepTitle } from "./focus";
  import { formatDate, formatDuration, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import {
    DAYS,
    PROTOCOLS,
    dateField,
    endOfDay,
    fineFunctions,
    holds,
    mainToggles,
    meaningful,
    protocolsOf,
    toggled,
    ways,
    windowOf,
  } from "./rights";
  import type { Day, Page } from "./rights";
  import { accountOf, hoursOf, placeOf, wayOf } from "./rights-words";

  interface Props {
    asked: Extract<Page, { kind: "new" | "edit" }>;
    session: SessionInfo;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { asked, session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  const DAY = 86_400;
  const HOURS = [3_600, 7_200, 14_400, 28_800, 43_200];
  const today = Math.floor(Date.now() / 1000);

  let choices = $state.raw<RightChoices | null>(null);
  let schedules = $state.raw<ScheduleItem[]>([]);
  let old = $state.raw<RightItem | null>(null);
  let gone = $state(false);
  let error = $state<string | null>(null);

  /** `user:<id>` or `group:<id>`. */
  let who = $state("");
  let allow = $state(true);
  /** `on:<destination>` or `group:<id>`. */
  let where = $state("");
  let account = $state("");
  let way = $state("");
  let when = $state("");
  let days = $state<Day[]>(["mon", "tue", "wed", "thu", "fri"]);
  let from = $state("08:00");
  let to = $state("19:00");
  let until = $state("90");
  let date = $state(dateField(today + 90 * DAY));
  let functions = $state<string[]>(["clipboard-to-target", "clipboard-from-target"]);
  let onRequest = $state(false);
  let longest = $state(28_800);
  let dialog = $state<HTMLDialogElement | null>(null);
  let taking = $state(false);

  /** The destinations, each once. */
  let places = $derived.by(() => {
    const all = new Map<string, string>();
    for (const a of choices?.accounts ?? []) {
      all.set(a.resource, a.display_name ?? a.resource);
    }
    return [...all];
  });
  let accounts = $derived((choices?.accounts ?? []).filter((a) => where === `on:${a.resource}`));
  let one = $derived(accounts.find((a) => a.id === account));
  let set = $derived(choices?.account_groups.find((g) => where === `group:${g.id}`));
  let offered = $derived(ways(set === undefined ? (one?.protocols ?? []) : PROTOCOLS, old?.protocols));
  let protocols = $derived(protocolsOf(way));
  let held = $derived(meaningful(functions, protocols));
  let name = $derived(
    [...(choices?.people ?? []).map((p) => [`user:${p.id}`, p.display_name]), ...(choices?.groups ?? []).map((g) => [`group:${g.id}`, g.display_name])].find(
      ([key]) => key === who,
    )?.[1] ?? "",
  );
  let privileged = $derived(one?.privileged ?? set?.privileged ?? false);
  let editable = $derived(old === null || old.effect !== "deny_functions");

  /** The account and the way that go with the place. */
  function settle() {
    if (!accounts.some((a) => a.id === account)) {
      account = accounts[0]?.id ?? "";
    }
    if (!offered.includes(way)) {
      way = offered[0] ?? "";
    }
  }

  onMount(async () => {
    try {
      const [all, hours, list] = await Promise.all([
        rights.choices(),
        rights.schedules(),
        asked.kind === "edit" ? rights.list() : null,
      ]);
      await keepTitle("titre-rights", () => {
        schedules = hours;
        choices = all;
        if (asked.kind === "edit") {
          const id = asked.id;
          old = list?.rights.find((r) => r.id === id) ?? null;
          gone = old === null;
          if (old !== null) {
            fill(old);
          }
        } else {
          who = asked.subject === undefined ? "" : `${asked.subject.kind}:${asked.subject.id}`;
          where = asked.resource === undefined ? "" : `on:${asked.resource}`;
        }
      });
      settle();
    } catch (e) {
      error = onFailure(e);
    }
  });

  function fill(r: RightItem) {
    who = `${r.subject.kind}:${r.subject.id}`;
    where = r.target.kind === "group" ? `group:${r.target.id}` : `on:${r.target.name}`;
    account = r.target.kind === "group" ? "" : r.target.id;
    way = PROTOCOLS.filter((p) => r.protocols.includes(p)).join("+");
    allow = r.effect === "allow";
    when = r.schedule ?? "";
    functions = r.functions;
    onRequest = r.on_request;
    longest = r.max_session_secs ?? longest;
    until = r.valid_until === undefined ? "none" : "date";
    date = dateField(r.valid_until ?? today + 90 * DAY);
  }

  /** The end chosen; for the date the right already has, its own second. */
  function end(): number | undefined {
    if (until === "none") {
      return undefined;
    }
    if (until === "date") {
      return old?.valid_until !== undefined && dateField(old.valid_until) === date ? old.valid_until : endOfDay(date);
    }
    return Math.floor(Date.now() / 1000) + Number(until) * DAY;
  }

  async function hoursChosen(): Promise<string> {
    if (when !== "other") {
      return when;
    }
    const chosen = windowOf(days, from, to);
    if (!schedules.some((s) => s.name === chosen.name)) {
      await rights.addSchedule({
        name: chosen.name,
        time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
        target_zone: false,
        slots: [chosen.slot],
      });
      schedules = await rights.schedules();
    }
    return chosen.name;
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async () => {
      const [kind, id = ""] = who.split(":");
      const right: NewRight = {
        ...(kind === "user" ? { user: id } : { user_group: id }),
        ...(set === undefined ? { account } : { account_group: set.id }),
        protocols,
        effect: allow ? "allow" : "deny",
      };
      const last = end();
      if (last !== undefined) {
        right.valid_until = last;
      }
      if (allow) {
        right.functions = held;
        right.max_session_secs = longest;
        if (onRequest) {
          right.on_request = true;
        } else {
          const hours = await hoursChosen();
          if (hours !== "") {
            right.schedule = hours;
          }
        }
      }
      if (old !== null) {
        right.replaces = old.id;
      }
      await rights.give(right);
      leave(t(old !== null ? "rights.changed" : allow ? "rights.given" : "rights.forbidden", { name }));
    });
  }

  function leave(text: string) {
    onSaid(text);
    window.location.hash = "#rights";
  }

  async function askTake() {
    taking = true;
    await tick();
    dialog?.showModal();
  }
  function take() {
    dialog?.close();
    const right = old;
    if (right !== null) {
      void changes.run(async () => {
        await rights.takeBack(right.id);
        leave(t("rights.taken", { name: right.subject.display_name }));
      });
    }
  }
</script>

{#snippet toggle(word: string, on: boolean, hint: string, change: (on: boolean) => void)}
  <label class="review-right">
    <input type="checkbox" checked={on} onchange={(e) => change(e.currentTarget.checked)} />
    <span class="review-text"><strong>{word}</strong>{#if hint !== ""}<span class="muted">{hint}</span>{/if}</span>
  </label>
{/snippet}

{#snippet advice(title: Key, text: Key, params: Record<string, string>)}
  <div class="advice" role="status">
    <Icon name="help" />
    <div><p><strong>{t(title, params)}</strong></p><p>{t(text, params)}</p></div>
  </div>
{/snippet}

<section class="give" aria-labelledby="titre-rights">
  <a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>
  <h1 id="titre-rights" tabindex="-1">{t(asked.kind === "edit" ? "rights.editTitle" : "rights.give")}</h1>
  {#if error}<ErrorNote code={error} />{/if}
  {#if choices === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if gone}
    <p class="lead">{t("rights.gone")}</p>
  {:else if !editable && old !== null}
    <p class="lead">{old.subject.display_name}, {placeOf(old)}, {accountOf(old)}</p>
    <p>{t("rights.lessWhat", { what: old.functions.map((f) => t(`function.${f}` as Key)).join(", ") })}</p>
    <ChangeNotes {changes} {session} {onFailure} />
    <div class="actions">
      <button type="button" class="secondary" disabled={changes.busy} onclick={() => void askTake()}>{t("rights.take")}</button>
    </div>
  {:else if places.length === 0 && choices.account_groups.length === 0}
    <p class="lead">{t("rights.nowhere")}</p>
  {:else}
    <form onsubmit={submit}>
      <p class="sentence">
        <select aria-label={t("rights.who")} required bind:value={who}>
          <option value="" disabled>{t("rights.someone")}</option>
          <optgroup label={t("title.people")}>
            {#each choices.people as p (p.id)}<option value={`user:${p.id}`}>{p.display_name}</option>{/each}
          </optgroup>
          {#if choices.groups.length > 0}
            <optgroup label={t("title.teams")}>
              {#each choices.groups as g (g.id)}<option value={`group:${g.id}`}>{g.display_name}</option>{/each}
            </optgroup>
          {/if}
        </select>
        <select aria-label={t("rights.effect")} bind:value={allow}>
          <option value={true}>{t("rights.may")}</option>
          <option value={false}>{t("rights.mayNot")}</option>
        </select>
        {t("rights.goTo")}
        <select aria-label={t("rights.where")} required bind:value={where} onchange={settle}>
          <option value="" disabled>{t("rights.somewhere")}</option>
          {#if places.length > 0}
            <optgroup label={t("admin.resources")}>
              {#each places as [resource, label] (resource)}<option value={`on:${resource}`}>{label}</option>{/each}
            </optgroup>
          {/if}
          {#if choices.account_groups.length > 0}
            <optgroup label={t("admin.groups")}>
              {#each choices.account_groups as g (g.id)}<option value={`group:${g.id}`}>{g.name}</option>{/each}
            </optgroup>
          {/if}
        </select>
        {#if accounts.length > 0}
          {t("rights.with")}
          <select aria-label={t("rights.account")} bind:value={account} onchange={settle}>
            {#each accounts as a (a.id)}<option value={a.id}>{a.account}</option>{/each}
          </select>
        {/if}
        {#if offered.length > 0}
          {t("rights.by")}
          <select aria-label={t("rights.how")} bind:value={way}>
            {#each offered as w (w)}<option value={w}>{wayOf(w)}</option>{/each}
          </select>
        {/if}
        {#if allow}
          <select aria-label={t("rights.when")} disabled={onRequest} bind:value={when}>
            <option value="">{t(onRequest ? "rights.whenAgreed" : "rights.anytime")}</option>
            {#each schedules as s (s.name)}<option value={s.name}>{hoursOf(s.name, schedules)}</option>{/each}
            <option value="other">{t("rights.otherHours")}</option>
          </select>
        {/if}
        <select aria-label={t("rights.until")} bind:value={until}>
          {#each ["30", "90", "365"] as n (n)}
            <option value={n}>{t("rights.untilDay", { when: formatDate(today + Number(n) * DAY) })}</option>
          {/each}
          <option value="date">{t("rights.untilDate")}</option>
          <option value="none">{t("rights.noEnd")}</option>
        </select>
      </p>

      {#if until === "date"}
        <div class="field">
          <label for="right-date">{t("rights.lastDay")}</label>
          <input
            id="right-date"
            type="date"
            required
            min={dateField(today)}
            max={dateField(today + 365 * DAY)}
            bind:value={date}
            aria-invalid={changes.wrong("valid_until")}
          />
        </div>
      {/if}
      {#if allow && !onRequest && when === "other"}
        <fieldset class="hours">
          <legend>{t("rights.hours")}</legend>
          <div class="days">
            {#each DAYS as d (d)}
              <label><input type="checkbox" value={d} bind:group={days} /><span>{t(`hours.${d}` as Key)}</span></label>
            {/each}
          </div>
          <div class="pair-times">
            <div class="field"><label for="right-from">{t("hours.from")}</label><input id="right-from" type="time" required bind:value={from} /></div>
            <div class="field"><label for="right-to">{t("hours.to")}</label><input id="right-to" type="time" required min={from} bind:value={to} /></div>
          </div>
        </fieldset>
      {/if}

      {#if allow && protocols.length > 0}
        <fieldset class="card during">
          <legend>{t("rights.during")}</legend>
          {#each mainToggles(protocols) as m (m.word)}
            {@render toggle(t(`rights.do.${m.word}` as Key), holds(held, m.functions), t(`rights.do.${m.word}.hint` as Key), (on) => {
              functions = toggled(functions, m.functions, on);
            })}
          {/each}
          {@render toggle(t("rights.ask"), onRequest, t("rights.askHint"), (on) => {
            onRequest = on;
            when = on ? "" : when;
          })}
          <details>
            <summary>{t("rights.more")}</summary>
            {#each fineFunctions(protocols) as f (f)}
              {@render toggle(t(`function.${f}` as Key), held.includes(f), "", (on) => {
                functions = toggled(functions, [f], on);
              })}
            {/each}
            <div class="field">
              <label for="right-longest">{t("rights.longest")}</label>
              <select id="right-longest" bind:value={longest}>
                {#each [...new Set([...HOURS, longest])].sort((a, b) => a - b) as s (s)}<option value={s}>{formatDuration(s)}</option>{/each}
              </select>
            </div>
          </details>
        </fieldset>
        {#if privileged && !onRequest}
          {@render advice("rights.privileged", "rights.privilegedWhy", { account: one?.account ?? set?.name ?? "" })}
        {/if}
        {#if until === "none"}{@render advice("rights.endlessAdvice", "rights.endlessWhy", {})}{/if}
      {/if}

      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy || (when === "other" && !onRequest && allow && days.length === 0)}
          >{t(old !== null ? "rights.save" : allow ? "rights.giveIt" : "rights.forbid")}</button
        >
        <a class="button secondary" href="#rights">{t("common.cancel")}</a>
        {#if old !== null}
          <button type="button" class="link" disabled={changes.busy} onclick={() => void askTake()}>{t("rights.take")}</button>
        {/if}
      </div>
      <p class="hint">{t(old !== null ? "rights.saveHint" : allow ? "rights.giveHint" : "rights.forbidHint")}</p>
    </form>
  {/if}
</section>

{#if taking && old !== null}
  {@const r = old}
  <dialog class="confirm" bind:this={dialog} aria-labelledby="titre-retirer" onclose={() => (taking = false)}>
    <h2 id="titre-retirer">{t("rights.takeTitle")}</h2>
    <p>{t(r.effect === "allow" ? "rights.takeIntro" : "rights.liftIntro", { name: r.subject.display_name, target: placeOf(r) })}</p>
    <button type="button" class="wide" onclick={take}>{t("rights.take")}</button>
    <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}

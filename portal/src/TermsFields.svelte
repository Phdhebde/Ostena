<script lang="ts">
  // The terms of an access, for one or for many (ADR-0056, section 8): each
  // is a line that says what it is, and opens to change it, one at a time.
  // The finer ones are behind one more line, which says them too. What is
  // advised against is told next to it, and never stops anyone.
  import { untrack } from "svelte";
  import type { Protocol } from "./api";
  import Icon from "./Icon.svelte";
  import { formatDuration, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { DAYS, PROTOCOLS, dateField, fineFunctions, functionsOf, levelOf, levelsFor, mainToggles, meaningful, toggled } from "./rights";
  import { hoursOf } from "./rights-words";
  import { OTHER_NETWORK } from "./terms.svelte";
  import type { Terms, Until } from "./terms.svelte";
  import { capital, changedLines, snapshotOf } from "./terms-words";
  import type { Line, Snapshot } from "./terms-words";

  interface Props {
    terms: Terms;
    /** What the destinations answer. */
    offered: readonly Protocol[];
    /** The very privileged accounts among them. */
    privileged: readonly string[];
    /** The end is refused. */
    wrongEnd: "true" | undefined;
    /** What was in place, when an access changes. */
    before?: Snapshot;
    /** Something was chosen without a field. */
    onTouch?: () => void;
  }
  let { terms, offered, privileged, wrongEnd, before, onTouch }: Props = $props();
  const uid = $props.id();

  const DAY = 86_400;
  const HOURS = [3_600, 7_200, 14_400, 28_800, 43_200];
  const UNTILS: readonly Until[] = ["0", "30", "90", "none", "date"];
  const today = Math.floor(Date.now() / 1000);

  const protocols = $derived(terms.protocolsOf(offered));
  const held = $derived(meaningful(terms.functions, protocols));
  const level = $derived(terms.oneByOne ? undefined : levelOf(held, protocols));
  /** Every function that means something here, one by one. */
  const every = $derived([...new Set([...mainToggles(protocols).flatMap((m) => m.functions), ...fineFunctions(protocols)])]);
  const chosenNetwork = $derived(terms.networks.find((n) => n.name === terms.network));

  const now = $derived(snapshotOf(terms, offered));
  const changed = $derived(before === undefined ? [] : changedLines(before, now, terms));

  /** What forbids says so first; otherwise it is a finer matter. It stays
   *  where it is while it changes: so does the keyboard. */
  const forbade = untrack(() => !terms.allow);
  const main = $derived<Line[]>([
    ...(forbade ? (["effect"] as const) : []),
    ...(terms.allow ? (["when", "until"] as const) : (["until"] as const)),
    ...(terms.allow && protocols.length > 0 ? (["during"] as const) : []),
  ]);
  const finer = $derived<Line[]>([
    ...(terms.allow ? (["where", "longest"] as const) : []),
    ...(offered.length > 1 ? (["ways"] as const) : []),
    ...(forbade ? [] : (["effect"] as const)),
  ]);
  /** The finer ones, said while they are closed. */
  const finerWords = $derived(
    [
      ...(terms.allow ? [now.where.words, t("terms.atMost", { duration: now.longest.words })] : [now.effect.words]),
      ...(protocols.length < offered.length ? [now.ways.words] : []),
    ].join(" · "),
  );

  let open = $state<Line | null>(null);
  let more = $state(false);
  const toggle = (line: Line) => (open = open === line ? null : line);
  $effect(() => {
    if (wrongEnd === "true") {
      open = "until";
    }
  });

  const LABELS: Readonly<Record<Line, Key>> = {
    effect: "terms.effect",
    when: "rights.when",
    until: "rights.until",
    during: "rights.during",
    where: "terms.where",
    longest: "rights.longest",
    ways: "terms.ways",
  };
</script>

{#snippet option(group: string, value: string, label: string, checked: boolean, choose: () => void)}
  <label class="option">
    <input type="radio" name={`${uid}-${group}`} {value} {checked} onchange={choose} />
    <span>{label}</span>
  </label>
{/snippet}

{#snippet lineOf(line: Line)}
  {@const isOpen = open === line}
  <div class="term" class:open={isOpen}>
    <button
      type="button"
      class="term-head"
      id={`${uid}-${line}`}
      aria-expanded={isOpen}
      aria-controls={isOpen ? `${uid}-${line}-edit` : undefined}
      onclick={() => toggle(line)}
    >
      <span class="term-name">{t(LABELS[line])}</span>
      <span class="term-value" class:missing={terms.unfinished.includes(line)}>
        {#if before !== undefined && changed.includes(line)}
          <del><span class="visually-hidden">{t("terms.before")}{" "}</span>{before[line].words}</del>
          <span class="visually-hidden">{t("terms.after")}{" "}</span>
        {/if}
        <strong>{now[line].words}</strong>
      </span>
      <Icon name="chevron" />
    </button>
    {#if isOpen}
      <div class="term-edit" id={`${uid}-${line}-edit`} role="group" aria-labelledby={`${uid}-${line}`}>
        {#if line === "effect"}
          {@render effect()}
        {:else if line === "when"}
          {@render when()}
        {:else if line === "until"}
          {@render until()}
        {:else if line === "during"}
          {@render during()}
        {:else if line === "where"}
          {@render where()}
        {:else if line === "longest"}
          <div class="options">
            {#each [...new Set([...HOURS, terms.longest])].sort((a, b) => a - b) as s (s)}
              {@render option("longest", String(s), formatDuration(s), terms.longest === s, () => (terms.longest = s))}
            {/each}
          </div>
        {:else}
          {@render ways()}
        {/if}
      </div>
    {/if}
  </div>
{/snippet}

{#snippet effect()}
  <div class="options">
    {@render option("effect", "allow", t("terms.allow"), terms.allow, () => (terms.allow = true))}
    {@render option("effect", "deny", t("terms.deny"), !terms.allow, () => (terms.allow = false))}
  </div>
  {#if !terms.allow}<p class="hint">{t("rights.forbidHint")}</p>{/if}
{/snippet}

{#snippet ways()}
  <div class="options">
    {#each PROTOCOLS.filter((p) => offered.includes(p)) as p (p)}
      <label class="option">
        <input
          type="checkbox"
          checked={!terms.without.includes(p)}
          onchange={(e) => (terms.without = e.currentTarget.checked ? terms.without.filter((x) => x !== p) : [...terms.without, p])}
        />
        <span>{capital(t(`way.${p}` as Key))}</span>
      </label>
    {/each}
  </div>
{/snippet}

{#snippet when()}
  <div class="options">
    {@render option("when", "", t("terms.anytime"), !terms.onRequest && terms.when === "", () => {
      terms.when = "";
      terms.onRequest = false;
    })}
    {#each terms.schedules as s (s.name)}
      {@render option("when", s.name, capital(hoursOf(s.name, terms.schedules)), !terms.onRequest && terms.when === s.name, () => {
        terms.when = s.name;
        terms.onRequest = false;
      })}
    {/each}
    {@render option("when", "other", t("terms.otherHours"), !terms.onRequest && terms.when === "other", () => {
      terms.when = "other";
      terms.onRequest = false;
    })}
    {@render option("when", "ask", t("terms.ask"), terms.onRequest, () => {
      terms.onRequest = true;
      terms.when = "";
    })}
  </div>
  {#if terms.onRequest}<p class="hint">{t("rights.askHint")}</p>{/if}
  {#if !terms.onRequest && terms.when === "other"}
    <fieldset class="hours">
      <legend>{t("rights.hours")}</legend>
      <div class="days">
        {#each DAYS as d (d)}
          <label><input type="checkbox" value={d} bind:group={terms.days} /><span>{t(`hours.${d}` as Key)}</span></label>
        {/each}
      </div>
      <div class="pair-times">
        <div class="field"><label for={`${uid}-from`}>{t("hours.from")}</label><input id={`${uid}-from`} type="time" required bind:value={terms.from} /></div>
        <div class="field">
          <label for={`${uid}-to`}>{t("hours.to")}</label>
          <input id={`${uid}-to`} type="time" required min={terms.from} bind:value={terms.to} />
        </div>
      </div>
    </fieldset>
  {/if}
{/snippet}

{#snippet where()}
  <div class="options">
    {@render option("network", "", t("terms.anywhere"), terms.network === "", () => (terms.network = ""))}
    {#each terms.networks as n (n.name)}
      {@render option("network", n.name, n.name, terms.network === n.name, () => (terms.network = n.name))}
    {/each}
    {@render option("network", OTHER_NETWORK, t("terms.otherNetwork"), terms.network === OTHER_NETWORK, () => (terms.network = OTHER_NETWORK))}
  </div>
  {#if terms.network === OTHER_NETWORK}
    <div class="field">
      <label for={`${uid}-network`}>{t("terms.networkName")}</label>
      <input id={`${uid}-network`} type="text" required maxlength="63" autocomplete="off" bind:value={terms.networkName} />
    </div>
    <div class="field">
      <label for={`${uid}-addresses`}>{t("terms.addresses")}</label>
      <textarea
        id={`${uid}-addresses`}
        rows="2"
        required
        spellcheck="false"
        autocapitalize="none"
        placeholder="10.2.0.0/16"
        aria-describedby={`${uid}-addresses-hint`}
        bind:value={terms.addresses}
      ></textarea>
    </div>
    <p class="hint" id={`${uid}-addresses-hint`}>
      {terms.typed.wrong.length > 0 ? t("terms.wrongAddresses", { what: terms.typed.wrong.join(", ") }) : t("terms.networkHint")}
    </p>
  {:else if chosenNetwork !== undefined}
    <p class="hint">{t("terms.onlyFrom", { what: chosenNetwork.prefixes.join(", ") })}</p>
  {/if}
{/snippet}

{#snippet until()}
  <div class="options">
    {#each UNTILS as u (u)}
      {@render option("until", u, t(`terms.until.${u}` as Key), terms.until === u, () => (terms.until = u))}
    {/each}
  </div>
  {#if terms.until === "date"}
    <div class="field">
      <label for={`${uid}-date`}>{t("rights.lastDay")}</label>
      <input
        id={`${uid}-date`}
        type="date"
        required
        min={dateField(today)}
        max={dateField(today + 365 * DAY)}
        bind:value={terms.date}
        aria-invalid={wrongEnd}
      />
    </div>
  {:else if terms.until === "none"}
    <p class="hint">{t("rights.endlessWhy")}</p>
  {/if}
{/snippet}

{#snippet during()}
  <div class="options">
    {#each levelsFor(protocols) as l (l)}
      {@render option("level", l, t(`terms.level.${l}`), level === l, () => {
        terms.oneByOne = false;
        terms.functions = functionsOf(l);
      })}
    {/each}
    {@render option("level", "own", t("terms.oneByOne"), level === undefined, () => (terms.oneByOne = true))}
  </div>
  {#if level === undefined}
    <div class="fine-all">
      {#each every as f (f)}
        <label class="fine-one">
          <input type="checkbox" checked={held.includes(f)} onchange={(e) => (terms.functions = toggled(held, [f], e.currentTarget.checked))} />
          <span>{t(`function.${f}` as Key)}</span>
        </label>
      {/each}
    </div>
  {:else}
    <p class="hint">
      {held.length === 0 ? t("terms.nothingMore") : t("terms.alsoMay", { what: held.map((f) => t(`function.${f}` as Key)).join(", ") })}
    </p>
  {/if}
{/snippet}

<div class="term-list">
  {#each main as line (line)}{@render lineOf(line)}{/each}
</div>
{#if terms.allow && privileged.length > 0 && !terms.onRequest}
  <div class="advice" role="status">
    <Icon name="help" />
    <div>
      <p><strong>{t("rights.privileged", { account: privileged.join(", ") })}</strong></p>
      {#if before === undefined}<p>{t("rights.privilegedWhy")}</p>{/if}
      <div>
        <button
          type="button"
          class="secondary"
          onclick={() => {
            terms.onRequest = true;
            terms.when = "";
            open = "when";
            onTouch?.();
            document.getElementById(`${uid}-when`)?.focus();
          }}>{t("terms.askInstead")}</button
        >
      </div>
    </div>
  </div>
{/if}
{#if finer.length > 0}
  <div class="term-more" class:open={more}>
    <button type="button" class="term-head" aria-expanded={more} aria-controls={more ? `${uid}-more` : undefined} onclick={() => (more = !more)}>
      <span class="term-name">{t("terms.more")}</span>
      {#if !more}
        <span class="term-value">
          {finerWords}
          {#if finer.some((line) => changed.includes(line))}<span class="chip wait">{t("terms.changed")}</span>{/if}
        </span>
      {/if}
      <Icon name="chevron" />
    </button>
    {#if more}
      <div class="term-list" id={`${uid}-more`}>
        {#each finer as line (line)}{@render lineOf(line)}{/each}
      </div>
    {/if}
  </div>
{/if}

<script lang="ts">
  // The terms of an access, for one or for many (ADR-0056, section 8). What
  // is advised against is told next to it, and never stops anyone.
  import type { Protocol } from "./api";
  import Icon from "./Icon.svelte";
  import { formatDate, formatDuration, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { DAYS, PROTOCOLS, dateField, fineFunctions, functionsOf, levelOf, levelsFor, mainToggles, meaningful, toggled } from "./rights";
  import { hoursOf } from "./rights-words";
  import { OTHER_NETWORK } from "./terms.svelte";
  import type { Terms, Until } from "./terms.svelte";

  interface Props {
    terms: Terms;
    /** What the destinations answer. */
    offered: readonly Protocol[];
    /** The very privileged accounts among them. */
    privileged: readonly string[];
    /** The end is refused. */
    wrongEnd: "true" | undefined;
  }
  let { terms, offered, privileged, wrongEnd }: Props = $props();
  const uid = $props.id();

  const DAY = 86_400;
  const HOURS = [3_600, 7_200, 14_400, 28_800, 43_200];
  const UNTILS: readonly Until[] = ["0", "30", "90", "none", "date"];
  const today = Math.floor(Date.now() / 1000);

  /** These words are written for the middle of a sentence. */
  function capital(words: string): string {
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  const protocols = $derived(terms.protocolsOf(offered));
  const held = $derived(meaningful(terms.functions, protocols));
  const level = $derived(levelOf(held, protocols));
  /** Every function that means something here, one by one. */
  const every = $derived([...new Set([...mainToggles(protocols).flatMap((m) => m.functions), ...fineFunctions(protocols)])]);
  const chosenNetwork = $derived(terms.networks.find((n) => n.name === terms.network));
  const lastDay = $derived(terms.until === "none" || terms.until === "date" || terms.until === "0" ? null : today + Number(terms.until) * DAY);
</script>

{#snippet option(group: string, value: string, label: string, checked: boolean, choose: () => void)}
  <label class="option">
    <input type="radio" name={`${uid}-${group}`} {value} {checked} onchange={choose} />
    <span>{label}</span>
  </label>
{/snippet}

<fieldset class="options">
  <legend>{t("terms.effect")}</legend>
  {@render option("effect", "allow", t("terms.allow"), terms.allow, () => (terms.allow = true))}
  {@render option("effect", "deny", t("terms.deny"), !terms.allow, () => (terms.allow = false))}
</fieldset>
{#if !terms.allow}<p class="hint">{t("rights.forbidHint")}</p>{/if}

{#if offered.length > 1}
  <fieldset class="options">
    <legend>{t("terms.ways")}</legend>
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
  </fieldset>
{/if}

{#if terms.allow}
  <fieldset class="options">
    <legend>{t("rights.when")}</legend>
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
  </fieldset>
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
  <fieldset class="options">
    <legend>{t("terms.where")}</legend>
    {@render option("network", "", t("terms.anywhere"), terms.network === "", () => (terms.network = ""))}
    {#each terms.networks as n (n.name)}
      {@render option("network", n.name, n.name, terms.network === n.name, () => (terms.network = n.name))}
    {/each}
    {@render option("network", OTHER_NETWORK, t("terms.otherNetwork"), terms.network === OTHER_NETWORK, () => (terms.network = OTHER_NETWORK))}
  </fieldset>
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
{/if}

<fieldset class="options">
  <legend>{t("rights.until")}</legend>
  {#each UNTILS as u (u)}
    {@render option("until", u, t(`terms.until.${u}` as Key), terms.until === u, () => (terms.until = u))}
  {/each}
</fieldset>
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
{:else if lastDay !== null}
  <p class="hint">{t("rights.untilDay", { when: formatDate(lastDay) })}</p>
{:else if terms.until === "none"}
  <p class="hint">{t("rights.endlessWhy")}</p>
{/if}

{#if terms.allow && protocols.length > 0}
  {@const levels = levelsFor(protocols)}
  <fieldset class="options">
    <legend>{t("rights.during")}</legend>
    {#each levels as l (l)}
      {@render option("level", l, t(`terms.level.${l}`), level === l, () => (terms.functions = functionsOf(l)))}
    {/each}
  </fieldset>
  <p class="hint">
    {held.length === 0 ? t("terms.nothingMore") : t("terms.alsoMay", { what: held.map((f) => t(`function.${f}` as Key)).join(", ") })}
  </p>
  <details class="fine">
    <summary>{t("terms.fine")}</summary>
    {#each every as f (f)}
      <label class="fine-one">
        <input type="checkbox" checked={held.includes(f)} onchange={(e) => (terms.functions = toggled(held, [f], e.currentTarget.checked))} />
        <span>{t(`function.${f}` as Key)}</span>
      </label>
    {/each}
    <div class="field">
      <label for={`${uid}-longest`}>{t("rights.longest")}</label>
      <select id={`${uid}-longest`} bind:value={terms.longest}>
        {#each [...new Set([...HOURS, terms.longest])].sort((a, b) => a - b) as s (s)}<option value={s}>{formatDuration(s)}</option>{/each}
      </select>
    </div>
  </details>
  {#if privileged.length > 0 && !terms.onRequest}
    <div class="advice" role="status">
      <Icon name="help" />
      <div>
        <p><strong>{t("rights.privileged", { account: privileged.join(", ") })}</strong></p>
        <p>{t("rights.privilegedWhy")}</p>
      </div>
    </div>
  {/if}
{/if}

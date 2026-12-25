<script lang="ts">
  // A new access request (ADR-0031, § 8), written as a sentence: where,
  // when, how long and why. The core decides everything: an approval adds
  // a temporary rule, which the home page then shows.
  import { onMount, tick, untrack } from "svelte";
  import { REASON_MAX, REASON_MIN, catalog, createAccessRequest, ticketFormats } from "./api";
  import type { CatalogAccess, CatalogItem, NewAccessRequest, Protocol } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { offered } from "./emergencies";
  import { formatDuration, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { CHOICES, DURATIONS, functionsOf } from "./requests";
  import { nameOf, techOf } from "./targets";

  interface Wanted {
    resource: string;
    account: string;
    protocol: Protocol;
  }
  interface Props {
    /** The destination chosen on the home page, or null. */
    draft: Wanted | null;
    onFailure: (e: unknown) => string | null;
    onSent: () => void;
    /** Rather opened at once, in an emergency (ADR-0039). */
    onEmergency: (item: CatalogItem, access: CatalogAccess) => void;
  }
  let { draft, onFailure, onSent, onEmergency }: Props = $props();

  const PROTOCOLS: readonly Protocol[] = ["rdp", "ssh", "vnc", "web"];
  const OTHER = "other";
  // The view is made again for each draft (App.svelte): its first value.
  const given = untrack(() => draft);
  // Without account (ADR-0047), the rest is to be completed.
  const chosen = given !== null && given.account !== "" ? given : null;
  const keyOf = (w: Wanted) => `${w.protocol}:${techOf(w)}`;

  let places = $state<(Wanted & { name: string })[]>(chosen === null ? [] : [{ ...chosen, name: chosen.resource }]);
  let place = $state(chosen === null ? OTHER : keyOf(chosen));
  let urgent = $state<{ item: CatalogItem; access: CatalogAccess }[]>([]);
  let other = $state<Wanted>(given ?? { resource: "", account: "", protocol: "rdp" });
  let start = $state<"now" | "tonight" | "tomorrow" | "date">("now");
  let date = $state("");
  let duration = $state(3600);
  let reason = $state("");
  // The words chosen for any protocol: only those of the one asked are sent.
  let more = $state<string[]>([]);
  let formats = $state<string[]>([]);
  let ticket = $state("");
  let busy = $state(false);
  let error = $state<string | null>(null);
  let length = $derived(reason.trim().length);
  let wanted = $derived<Wanted>(places.find((p) => keyOf(p) === place) ?? other);
  let emergency = $derived(
    place === OTHER
      ? undefined
      : urgent.find((u) => keyOf({ ...u.item, protocol: u.access.protocol }) === keyOf(wanted)),
  );
  const tonight = new Date().getHours() < 22;

  onMount(async () => {
    // Without the formats, the core still says that a ticket is required.
    void ticketFormats().then(
      (list) => (formats = list),
      () => undefined,
    );
    try {
      // The destinations closed now: the ones there is a reason to ask for.
      const { items } = await catalog("");
      urgent = items.flatMap((item) => offered(item).map((access) => ({ item, access })));
      const closed = items.flatMap((i) =>
        i.accesses
          .filter((a) => a.window_closed === true)
          .map((a) => ({ resource: i.resource, account: i.account, protocol: a.protocol, name: nameOf(i) })),
      );
      const known = chosen === null || closed.some((c) => keyOf(c) === keyOf(chosen));
      places = known ? closed : [...places, ...closed];
      if (chosen === null && closed[0] !== undefined) {
        place = keyOf(closed[0]);
      }
    } catch (e) {
      error = onFailure(e);
    }
    if (chosen !== null) {
      await tick();
      document.getElementById("request-reason")?.focus();
    }
  });

  /** The start asked for, or null from the approval. */
  function startsAt(): number | null {
    const at = new Date();
    if (start === "tonight") {
      at.setHours(22, 0, 0, 0);
    } else if (start === "tomorrow") {
      at.setDate(at.getDate() + 1);
      at.setHours(8, 0, 0, 0);
    } else if (start === "date") {
      at.setTime(new Date(date).getTime());
    } else {
      return null;
    }
    return Number.isFinite(at.getTime()) ? Math.ceil(at.getTime() / 1000) : null;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    const request: NewAccessRequest = {
      resource: wanted.resource.trim(),
      account: wanted.account.trim(),
      protocol: wanted.protocol,
      duration_secs: duration,
      reason: reason.trim(),
    };
    const functions = functionsOf(wanted.protocol, more);
    if (functions.length > 0) {
      request.functions = functions;
    }
    if (ticket.trim() !== "") {
      request.ticket = ticket.trim();
    }
    const at = startsAt();
    if (at !== null) {
      request.starts_at = at;
    }
    try {
      await createAccessRequest(request);
      onSent();
    } catch (e) {
      error = onFailure(e);
      if (error === "APR-E013" || error === "APR-E014") {
        document.getElementById("request-ticket")?.focus();
      }
    } finally {
      busy = false;
    }
  }
</script>

<a class="back" href="#requests"><Icon name="back" />{t("title.requests")}</a>
<h1 id="titre-request" class="visually-hidden" tabindex="-1">{t("requests.new")}</h1>
<form class="wish" onsubmit={submit}>
  <p class="sentence">
    {t("wish.where")}
    <select aria-label={t("wish.place")} bind:value={place}>
      {#each places as p (keyOf(p))}
        <option value={keyOf(p)}>{p.name}</option>
      {/each}
      <option value={OTHER}>{t("wish.other")}</option>
    </select>
    <select aria-label={t("wish.start")} bind:value={start}>
      <option value="now">{t("wish.now")}</option>
      {#if tonight}<option value="tonight">{t("wish.tonight")}</option>{/if}
      <option value="tomorrow">{t("wish.tomorrow")}</option>
      <option value="date">{t("wish.date")}</option>
    </select>
    {t("wish.for")}
    <select aria-label={t("requests.duration")} bind:value={duration}>
      {#each DURATIONS as d (d)}
        <option value={d}>{formatDuration(d)}</option>
      {/each}
    </select>
    {t("wish.because")}
  </p>
  {#if place === OTHER}
    <div class="fields">
      <div class="field">
        <label for="request-resource">{t("requests.machine")}</label>
        <input
          id="request-resource"
          required
          maxlength="63"
          autocapitalize="none"
          spellcheck="false"
          bind:value={other.resource}
        />
      </div>
      <div class="field">
        <label for="request-account">{t("requests.account")}</label>
        <input
          id="request-account"
          required
          maxlength="64"
          autocapitalize="none"
          spellcheck="false"
          bind:value={other.account}
        />
      </div>
      <div class="field">
        <label for="request-protocol">{t("requests.kind")}</label>
        <select id="request-protocol" bind:value={other.protocol}>
          {#each PROTOCOLS as p (p)}
            <option value={p}>{t(`kind.${p}` as Key)}</option>
          {/each}
        </select>
      </div>
    </div>
  {/if}
  {#if emergency !== undefined}
    {@const e = emergency}
    <p>
      {t("emergency.cannotWait")}
      <button type="button" class="link" onclick={() => onEmergency(e.item, e.access)}
        >{t("emergency.openInstead", { duration: formatDuration(e.access.emergency_secs ?? 0) })}</button
      >
    </p>
  {/if}
  {#if start === "date"}
    <div class="field">
      <label for="request-start">{t("requests.start")}</label>
      <input
        id="request-start"
        type="datetime-local"
        required
        bind:value={date}
        aria-describedby="request-start-aide"
      />
      <p id="request-start-aide" class="hint">{t("requests.startHint")}</p>
    </div>
  {/if}
  <div class="field">
    <label class="visually-hidden" for="request-reason">{t("requests.reason")}</label>
    <textarea
      id="request-reason"
      class="large"
      required
      minlength={REASON_MIN}
      maxlength={REASON_MAX}
      rows="2"
      placeholder={t("wish.reasonHint")}
      bind:value={reason}
      aria-describedby="request-reason-aide"
    ></textarea>
    <p id="request-reason-aide" class="hint">
      {t("requests.reasonHint", { min: REASON_MIN, max: REASON_MAX, count: length })}
    </p>
  </div>
  {#if formats.length > 0}
    <div class="field">
      <label for="request-ticket">{t("requests.ticket")}</label>
      <input
        id="request-ticket"
        class="mono"
        maxlength="64"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        bind:value={ticket}
        aria-describedby="request-ticket-aide"
      />
      <p id="request-ticket-aide" class="hint">
        {t("requests.ticketHint")}
        {#each formats as f, i (i)}{i > 0 ? ", " : ""}<span class="mono">{f}</span>{/each}.
        {t("requests.ticketSigns")}
      </p>
    </div>
  {/if}
  <fieldset class="more">
    <legend>{t("requests.more")}</legend>
    {#each CHOICES[wanted.protocol] as c (c.word)}
      <label class="switch">
        <span>{t(c.word === "drive-redirection" ? "function.files" : (`function.${c.word}` as Key))}</span>
        <input type="checkbox" value={c.word} bind:group={more} />
      </label>
    {/each}
  </fieldset>
  {#if error}<ErrorNote code={error} />{/if}
  <div class="actions">
    <button type="submit" disabled={busy}>{t("requests.submit")}</button>
    {#if place !== OTHER}
      <span class="muted">
        {t("requests.through")} <span class="mono">{techOf(wanted)}</span>, {t(`protocol.${wanted.protocol}` as Key)}
      </span>
    {/if}
  </div>
</form>

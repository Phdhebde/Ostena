<script lang="ts">
  // Who had access to what on a past date (ADR-0060): the core rebuilds the
  // rules of that instant, and decides as it did then.
  import { tick, untrack } from "svelte";
  import { security } from "./api";
  import type { PastAccess, PastChoice, PastEntry, PastSide } from "./api";
  import type { Choice, Find } from "./choices";
  import ErrorNote from "./ErrorNote.svelte";
  import Finder from "./Finder.svelte";
  import { counted, formatDate, formatTime, t } from "./i18n.svelte";
  import Paged from "./Paged.svelte";
  import { wayOf } from "./rights-words";
  import { fieldOf } from "./security";
  import Segmented from "./Segmented.svelte";

  let { onFailure }: { onFailure: (e: unknown) => string | null } = $props();

  const MOST = 40;
  const MONTH_MS = 30 * 86_400_000;
  const LOOKS: readonly PastSide[] = ["places", "people"];
  let side = $state<PastSide>("places");
  let chosen = $state.raw<Choice | null>(null);
  let at = $state(untrack(() => fieldOf(new Date(Date.now() - MONTH_MS))));
  let busy = $state(false);
  let error = $state<string | null>(null);
  let answer = $state.raw<{ of: PastAccess; side: PastSide; name: string; at: number } | null>(null);

  const choiceOf = (c: PastChoice, of: PastSide): Choice => ({
    id: c.id,
    name: c.display_name,
    hint: c.disabled ? `${c.name}, ${t("past.off")}` : c.name,
    icon: of === "people" ? null : "server",
  });
  const finderOf =
    (of: PastSide): Find =>
    async (search) => {
      const found = await security.choices(of, { search, limit: MOST });
      return { choices: found.choices.map((c) => choiceOf(c, of)), more: found.truncated };
    };
  const findPlaces = finderOf("places");
  const findPeople = finderOf("people");

  const now = Math.floor(Date.now() / 1000);
  const whenOf = (unix: number) => t("past.moment", { day: formatDate(unix), time: formatTime(unix) });
  const headOf = (a: NonNullable<typeof answer>): string => {
    const names = { when: whenOf(a.at), name: a.name };
    const key = a.side === "places" ? "to" : "from";
    const count = new Set(a.of.entries.map((e) => (key === "to" ? e.person : `${e.account} ${e.place}`))).size;
    return count === 0 ? t(`past.${key}None`, names) : counted(`past.${key}`, count, names);
  };
  const howOf = (e: PastEntry): string =>
    e.emergency
      ? t("past.emergency")
      : e.approvers.length > 0
        ? t("past.approved", { names: e.approvers.join(", ") })
        : e.group === undefined
          ? t("past.own")
          : t("past.group", { name: e.group });
  const sinceOf = (e: PastEntry): string =>
    e.taken_back_at !== undefined
      ? t("past.takenBack", { when: formatDate(e.taken_back_at) })
      : e.until === undefined
        ? t("past.still")
        : t(e.until <= now ? "past.ended" : "past.ends", { when: formatDate(e.until) });

  async function ask(event: SubmitEvent) {
    event.preventDefault();
    const one = chosen;
    const instant = Math.floor(new Date(at).getTime() / 1000);
    if (one === null || busy || !Number.isFinite(instant)) {
      return;
    }
    busy = true;
    error = null;
    answer = null;
    try {
      const of = await security.past(instant, side === "places" ? { place: one.id } : { person: one.id });
      answer = { of, side, name: one.name, at: instant };
      await tick();
      document.getElementById("titre-alors")?.focus();
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }
</script>

<section class={`card past ${answer === null ? "no-print" : ""}`} aria-labelledby="titre-past">
  <div>
    <h2 id="titre-past">{t("past.title")}</h2>
    <p class="muted">{t("past.why")}</p>
  </div>
  <form class="no-print" onsubmit={ask}>
    <Segmented
      legend={t("past.about")}
      name="past-side"
      value={side}
      options={LOOKS.map((s) => ({ value: s, label: t(`past.${s}`) }))}
      onChange={(s) => {
        side = s;
        chosen = null;
        answer = null;
      }}
    />
    <div class="past-ask">
      {#key side}
        <Finder
          label={t(side === "places" ? "past.place" : "past.person")}
          placeholder={t(side === "places" ? "past.placeSearch" : "past.personSearch")}
          find={side === "places" ? findPlaces : findPeople}
          {chosen}
          onChange={(c) => (chosen = c)}
          {onFailure}
        />
      {/key}
      <div class="field">
        <label for="past-at">{t("past.when")}</label>
        <input id="past-at" type="datetime-local" required max={fieldOf(new Date())} bind:value={at} />
      </div>
      <button type="submit" disabled={busy || chosen === null}>{t("past.ask")}</button>
    </div>
  </form>
  {#if error}<ErrorNote code={error} />{/if}
  {#if answer !== null}
    {@const { of } = answer}
    <div class="past-answer">
      {#if !of.known}
        <h3 id="titre-alors" tabindex="-1">{t("past.unknown", { when: formatDate(of.known_since) })}</h3>
      {:else}
        <h3 id="titre-alors" tabindex="-1">{headOf(answer)}</h3>
        {#if of.place === "absent"}<p>{t("past.placeAbsent")}</p>{:else if of.place === "disabled"}<p>{t("past.placeDisabled")}</p>{/if}
        {#if of.person === "absent"}<p>{t("past.personAbsent")}</p>{:else if of.person === "disabled"}<p>{t("past.personDisabled")}</p>{/if}
        {#if of.erased_since !== undefined}<p>{t("past.erased")}</p>{/if}
        {#if of.entries.length > 0}
          <Paged items={of.entries} label={t("past.title")}>
            {#snippet children(part: readonly PastEntry[])}
              <table class="list-table">
                <thead>
                  <tr>
                    <th scope="col">{t(answer?.side === "people" ? "past.col.place" : "past.col.person")}</th>
                    <th scope="col">{t("past.col.account")}</th>
                    <th scope="col" class="wide-only">{t("past.col.how")}</th>
                    <th scope="col">{t("past.col.since")}</th>
                  </tr>
                </thead>
                <tbody>
                  {#each part as e, i (i)}
                    <tr>
                      <th scope="row"><strong>{answer?.side === "people" ? (e.place_name ?? e.place) : e.person_name}</strong></th>
                      <td>{e.account} <span class="muted">{e.protocols.map(wayOf).join(", ")}</span></td>
                      <td class="wide-only">{howOf(e)}</td>
                      <td>{sinceOf(e)}</td>
                    </tr>
                  {/each}
                </tbody>
              </table>
            {/snippet}
          </Paged>
        {/if}
        {#if of.truncated}<p class="hint">{t("past.more")}</p>{/if}
        <p class="hint">{t("past.hours")}</p>
      {/if}
    </div>
  {/if}
</section>

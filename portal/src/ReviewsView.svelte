<script lang="ts">
  // The rights to review, for the role policy (ADR-0040, section 10): who
  // still needs an access. The user's own rights are never here. A
  // confirmation asks for an authentication of less than five minutes; a
  // withdrawal does not, but it ends the open sessions: it is asked once
  // more. What nobody answers is suspended at the deadline.
  import { onMount, tick } from "svelte";
  import { SvelteSet } from "svelte/reactivity";
  import { REVIEW_RIGHTS_MAX, decideRights, needsFreshAuthentication, reviews, rightsToReview } from "./api";
  import type { ReviewItem, ReviewedRight, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Ring from "./Ring.svelte";
  import { keepTitle } from "./focus";
  import { formatDate, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { batches, byPerson, daysLeft, keyOf, refOf } from "./reviews";
  import { NO_END } from "./rights";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    /** Rights were decided on. */
    onChange: () => void;
  }
  let { session, onFailure, onChange }: Props = $props();

  let campaigns = $state<ReviewItem[] | null>(null);
  let current = $state<string | null>(null);
  let rights = $state<ReviewedRight[] | null>(null);
  let next = $state<string | null>(null);
  const chosen = new SvelteSet<string>();
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  // The confirmation waiting for a recent authentication.
  let pending = $state<ReviewedRight[] | null>(null);
  let withdrawing = $state<HTMLDialogElement | null>(null);

  let campaign = $derived(campaigns?.find((c) => c.id === current) ?? campaigns?.[0] ?? null);
  let people = $derived(byPerson(rights ?? []));
  let selection = $derived((rights ?? []).filter((r) => chosen.has(keyOf(r))));

  function scopeOf(c: ReviewItem): string {
    if (c.account_group !== null) {
      return t("reviews.scopeAccounts", { name: c.account_group });
    }
    return c.user_group === null ? t("reviews.scopeAll") : t("reviews.scopeUsers", { name: c.user_group });
  }

  /** What a right allows beyond the bare access, and its window. */
  function detailsOf(r: ReviewedRight): string {
    return [
      r.protocols.map((p) => t(`protocol.${p}` as Key)).join(", "),
      ...r.functions.map((f) => t(`function.${f}` as Key)),
      ...(r.schedule === null ? [] : [t("reviews.window", { name: r.schedule })]),
    ].join(" · ");
  }

  async function load() {
    try {
      const all = (await reviews()).filter((c) => c.undecided > 0);
      const first = all.find((c) => c.id === current) ?? all[0];
      const page = first === undefined ? null : await rightsToReview(first.id);
      await keepTitle("titre-reviews", () => {
        campaigns = all;
        current = first?.id ?? null;
        rights = page?.rights ?? [];
        next = page?.next ?? null;
        chosen.clear();
      });
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(load);

  async function choose(id: string) {
    current = id;
    done = "";
    error = null;
    await load();
  }

  async function more() {
    if (campaign === null || next === null || busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const page = await rightsToReview(campaign.id, next);
      rights = [...(rights ?? []), ...page.rights];
      next = page.next;
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  function toggle(keys: string[], on: boolean) {
    for (const key of keys) {
      if (on) {
        chosen.add(key);
      } else {
        chosen.delete(key);
      }
    }
  }

  async function decide(decision: "confirm" | "withdraw", what: ReviewedRight[]) {
    if (campaign === null || what.length === 0 || busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      for (const batch of batches(what, REVIEW_RIGHTS_MAX)) {
        await decideRights(campaign.id, decision, batch.map(refOf));
      }
      done = t(decision === "confirm" ? "reviews.confirmed" : "reviews.withdrawn", { count: what.length });
      await load();
      onChange();
      await tick();
      document.getElementById("titre-reviews")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = what;
        return;
      }
      const code = onFailure(e);
      // Someone else decided meanwhile, or the campaign ended: read again.
      await load();
      error = code;
    } finally {
      busy = false;
    }
  }

  async function authenticated() {
    const waiting = pending;
    pending = null;
    if (waiting !== null) {
      await decide("confirm", waiting);
    }
  }
</script>

<p id="reviews-result" class="visually-hidden" role="status">{done}</p>
{#if pending}
  <ReauthDialog {session} onDone={authenticated} onCancel={() => (pending = null)} {onFailure} />
{/if}

{#if campaigns === null}
  <h1 id="titre-reviews" tabindex="-1">{t("title.reviews")}</h1>
  {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("reviews.loading")}</p>{/if}
{:else if campaign === null}
  <div class="centre">
    <Ring kind="drawn" />
    <h1 id="titre-reviews" tabindex="-1">{t("reviews.empty")}</h1>
    <p class="lead">{done === "" ? t("reviews.emptyHint") : done}</p>
    {#if error}<ErrorNote code={error} />{/if}
    <a class="button secondary" href="#home">{t("passage.home")}</a>
  </div>
{:else}
  {@const c = campaign}
  {@const days = daysLeft(c.deadline_at, Date.now() / 1000)}
  {#if campaigns.length > 1}
    <div class="people" role="group" aria-label={t("reviews.campaigns")}>
      {#each campaigns as x (x.id)}
        <button type="button" class="person" aria-pressed={x.id === c.id} onclick={() => void choose(x.id)}>
          {scopeOf(x)}
        </button>
      {/each}
    </div>
  {/if}
  <h1 id="titre-reviews" tabindex="-1">{t("reviews.title")}</h1>
  <p class="lead">
    {scopeOf(c)}, {t("reviews.asOf", { when: formatDate(c.opened_at) })}
    {t("reviews.left", { count: c.undecided })}
  </p>
  <p>
    <span class={`chip ${days < 7 ? "bad" : "wait"}`}>{t("reviews.deadline", { when: formatWhen(c.deadline_at) })}</span>
  </p>
  <p>{t(c.postponed ? "reviews.lastCall" : "reviews.rule")}</p>
  {#if done !== ""}<p class="good" aria-hidden="true">{done}</p>{/if}
  {#if error}<ErrorNote code={error} />{/if}
  <div class="review-people">
    {#each people as p (p.id)}
      {@const keys = p.rights.map(keyOf)}
      <fieldset class="card review-person">
        <legend>{p.name} <span class="mono muted">{p.login}</span></legend>
        <ul class="rows">
          {#each p.rights as r (keyOf(r))}
            <li>
              <label class="review-right">
                <input
                  type="checkbox"
                  checked={chosen.has(keyOf(r))}
                  disabled={busy}
                  onchange={(e) => toggle([keyOf(r)], e.currentTarget.checked)}
                />
                <span class="review-text">
                  <span class="mono">{r.target_group ? t("reviews.group", { name: r.target }) : r.target}</span>
                  <span class="muted">{detailsOf(r)}</span>
                  <span class="muted">
                    {r.user_group === null ? t("reviews.direct") : t("reviews.through", { name: r.user_group })}
                    {r.valid_until >= NO_END ? `${t("rights.endless")}.` : t("reviews.until", { when: formatDate(r.valid_until) })}
                  </span>
                  <span class={r.dormant ? "review-unused" : "muted"}>
                    {r.last_used_at === null
                      ? t(r.dormant ? "reviews.unusedNever" : "reviews.neverUsed")
                      : t(r.dormant ? "reviews.unusedSince" : "reviews.lastUsed", { when: formatDate(r.last_used_at) })}
                  </span>
                </span>
              </label>
            </li>
          {/each}
        </ul>
        {#if p.rights.length > 1}
          {@const all = keys.every((k) => chosen.has(k))}
          <button
            type="button"
            class="link"
            disabled={busy}
            aria-label={t(all ? "reviews.noneOf" : "reviews.allOf", { name: p.name })}
            onclick={() => toggle(keys, !all)}>{t(all ? "reviews.none" : "reviews.all")}</button
          >
        {/if}
      </fieldset>
    {/each}
  </div>
  {#if next !== null}
    <button type="button" class="secondary" disabled={busy} onclick={() => void more()}>{t("reviews.more")}</button>
  {/if}
  <div class="card review-bar" role="group" aria-label={t("reviews.decision")}>
    <span role="status">{t("reviews.selected", { count: selection.length })}</span>
    <button type="button" disabled={busy || selection.length === 0} onclick={() => void decide("confirm", selection)}>
      {t("reviews.confirm")}
    </button>
    <button
      type="button"
      class="secondary"
      disabled={busy || selection.length === 0}
      onclick={() => withdrawing?.showModal()}>{t("reviews.withdraw")}</button
    >
  </div>
  <dialog class="confirm" bind:this={withdrawing} aria-labelledby="titre-withdraw">
    <h2 id="titre-withdraw">{t("reviews.withdrawTitle", { count: selection.length })}</h2>
    <p>{t("reviews.withdrawIntro")}</p>
    <button
      type="button"
      class="wide"
      onclick={() => {
        withdrawing?.close();
        void decide("withdraw", selection);
      }}>{t("reviews.withdraw")}</button
    >
    <button type="button" class="link wide" onclick={() => withdrawing?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}

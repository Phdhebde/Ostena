<script lang="ts">
  // The campaigns of review and the suspended rights, for the role admin
  // (ADR-0040, section 10): open a campaign, put its deadline off, stop it,
  // give a right back. An administrator decides on no right here: that is
  // the role policy. Every change asks for a recent authentication.
  import { onMount, tick } from "svelte";
  import { REVIEW_DAYS_MAX, REVIEW_DAYS_MIN, adminReviews, inventory } from "./api";
  import type { NewReview, ReviewItem, ReviewedRight, SessionInfo, SuspendedRight, SuspendedRights } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatDate, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { keyOf, progress, refOf } from "./reviews";

  interface Props {
    session: SessionInfo;
    /** The suspended rights, or the campaigns. */
    suspended: boolean;
    onFailure: (e: unknown) => string | null;
  }
  let { session, suspended, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let campaigns = $state<ReviewItem[] | null>(null);
  let rights = $state<SuspendedRights | null>(null);
  let groups = $state<string[]>([]);
  let error = $state<string | null>(null);
  let stopping = $state<ReviewItem | null>(null);
  let stopDialog = $state<HTMLDialogElement | null>(null);

  let days = $state(30);
  let scope = $state<"all" | "accounts" | "users">("all");
  let accountGroup = $state("");
  let userGroup = $state("");
  let reviewers = $state("");
  /** The last change is the opening of a review: its answer goes there. */
  let opening = $state(false);
  let title = $derived(suspended ? "titre-suspended" : "titre-campaigns");

  function scopeOf(c: ReviewItem): string {
    if (c.account_group !== null) {
      return t("reviews.scopeAccounts", { name: c.account_group });
    }
    return c.user_group === null ? t("reviews.scopeAll") : t("reviews.scopeUsers", { name: c.user_group });
  }

  async function load() {
    try {
      if (suspended) {
        rights = await adminReviews.suspended();
      } else {
        campaigns = await adminReviews.list();
      }
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(async () => {
    await load();
    if (!suspended) {
      // The groups offered; without them, everything is still possible.
      groups = (await inventory().catch(() => null))?.account_groups.map((g) => g.name) ?? [];
    }
  });

  async function run(action: (despite: boolean) => Promise<void>, message: Key) {
    await changes.run(async (despite) => {
      await action(despite);
      changes.done = t(message);
      await load();
      await tick();
      document.getElementById("reviews-admin-result")?.focus();
    });
  }

  function open(event: SubmitEvent) {
    event.preventDefault();
    opening = true;
    const review: NewReview = { duration_days: days };
    if (scope === "accounts") {
      review.account_group = accountGroup;
    } else if (scope === "users") {
      review.user_group = userGroup.trim();
    }
    const names = reviewers.split(/[\s,]+/).filter((n) => n !== "");
    if (names.length > 0) {
      review.reviewers = names;
    }
    void run((d) => adminReviews.open(d ? { ...review, despite_advice: true } : review), "campaigns.opened");
  }

  async function askStop(c: ReviewItem) {
    stopping = c;
    await tick();
    stopDialog?.showModal();
  }

  const ORIGINS: Record<SuspendedRight["origin"], Key> = {
    review: "suspended.review",
    expiry: "suspended.expiry",
    dormant: "suspended.dormantSince",
  };
  const targetOf = (r: ReviewedRight) => (r.target_group ? t("reviews.group", { name: r.target }) : r.target);
</script>

{#snippet holder(r: ReviewedRight)}
  <span class="line-text">
    <span class="line-name">{r.display_name}</span>
    <span class="mono muted">{targetOf(r)}</span>
    <span class="muted">
      {r.user_group === null ? t("reviews.direct") : t("reviews.through", { name: r.user_group })}
      {r.last_used_at === null ? t("reviews.neverUsed") : t("reviews.lastUsed", { when: formatDate(r.last_used_at) })}
    </span>
  </span>
{/snippet}

<div class="admin">
  <section class="admin-list" aria-labelledby={title}>
    {#if suspended}<a class="back" href="#rights"><Icon name="back" />{t("title.rights")}</a>{/if}
    <h1 id={title} tabindex="-1">{t(suspended ? "title.suspended" : "title.campaigns")}</h1>
    <p id="reviews-admin-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
    {#if error}<ErrorNote code={error} />{/if}
    {#if suspended || !opening}<ChangeNotes {changes} {session} {onFailure} />{/if}
    {#if suspended}
      <p class="lead">{t("suspended.intro")}</p>
      {#if rights === null}
        <p class="muted">{error === null ? t("reviews.loading") : ""}</p>
      {:else}
        <h2>{t("suspended.now", { count: rights.suspended_total })}</h2>
        {#if rights.suspended.length > 0}
          <ul class="lines">
            {#each rights.suspended as s (keyOf(s.right))}
              <li class="line">
                {@render holder(s.right)}
                <span class="muted">{t(ORIGINS[s.origin], { when: formatDate(s.suspended_at) })}</span>
                {#if s.right.user === session.username}
                  <span class="muted">{t("suspended.own")}</span>
                {:else}
                  <button
                    type="button"
                    class="secondary"
                    disabled={changes.busy}
                    aria-label={t("suspended.restoreLabel", { name: s.right.display_name, target: targetOf(s.right) })}
                    onclick={() => void run(() => adminReviews.restore(refOf(s.right)), "suspended.restored")}
                    >{t("suspended.restore")}</button
                  >
                {/if}
              </li>
            {/each}
          </ul>
        {/if}
        <h2>{t("suspended.dormant", { count: rights.dormant_total })}</h2>
        {#if rights.dormant.length > 0}
          <ul class="lines">
            {#each rights.dormant as d (keyOf(d.right))}
              <li class="line">
                {@render holder(d.right)}
                <span class="muted">
                  {d.suspended_from === null
                    ? t("suspended.flagged", { when: formatDate(d.flagged_at) })
                    : t("suspended.from", { when: formatDate(d.suspended_from) })}
                </span>
              </li>
            {/each}
          </ul>
        {/if}
        {#if rights.suspended.length < rights.suspended_total || rights.dormant.length < rights.dormant_total}
          <p class="hint">{t("suspended.truncated")}</p>
        {/if}
      {/if}
    {:else}
      <p class="lead">{t("campaigns.intro")}</p>
      {#if campaigns === null}
        <p class="muted">{error === null ? t("reviews.loading") : ""}</p>
      {:else if campaigns.length === 0}
        <p>{t("campaigns.empty")}</p>
      {:else}
        <ul class="lines">
          {#each campaigns as c (c.id)}
            <li class="line">
              <span class="line-text">
                <span class="line-name">{scopeOf(c)}</span>
                <span class="muted">
                  {t("campaigns.opening", { when: formatDate(c.opened_at) })}
                  {c.schedule === null ? "" : t("campaigns.schedule", { name: c.schedule })}
                  {c.self_review === true ? t("campaigns.selfReview") : ""}
                  {c.reviewers.length === 0 ? "" : t("campaigns.reviewersOf", { names: c.reviewers.join(", ") })}
                </span>
                <span>
                  {t("campaigns.counts", { confirmed: c.confirmed, withdrawn: c.withdrawn, expired: c.expired, rights: c.rights })}
                </span>
              </span>
              <span class={`chip ${c.state === "open" ? "wait" : ""}`}>
                {t(`campaignState.${c.state}` as Key)}{c.state === "open" ? `, ${progress(c)} %` : ""}
              </span>
              {#if c.state === "open"}
                <span class="muted">
                  {t(c.postponed ? "campaigns.postponed" : "campaigns.deadline", { when: formatWhen(c.deadline_at) })}
                </span>
                <span class="actions">
                  <button
                    type="button"
                    class="secondary"
                    disabled={changes.busy}
                    aria-label={t("campaigns.extendLabel", { scope: scopeOf(c) })}
                    onclick={() => {
                      opening = false;
                      void run(() => adminReviews.extend(c.id, 7), "campaigns.extended");
                    }}
                    >{t("campaigns.extend")}</button
                  >
                  <button
                    type="button"
                    class="secondary"
                    disabled={changes.busy}
                    aria-label={t("campaigns.cancelLabel", { scope: scopeOf(c) })}
                    onclick={() => void askStop(c)}>{t("campaigns.cancel")}</button
                  >
                </span>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  </section>

  {#if !suspended && campaigns !== null}
    <form class="card panel" aria-labelledby="titre-panel" onsubmit={open}>
      <h2 id="titre-panel" tabindex="-1">{t("campaigns.new")}</h2>
      <div class="field">
        <label for="campaign-scope">{t("campaigns.scope")}</label>
        <select id="campaign-scope" bind:value={scope}>
          <option value="all">{t("reviews.scopeAll")}</option>
          <option value="accounts" disabled={groups.length === 0}>{t("campaigns.accounts")}</option>
          <option value="users">{t("campaigns.users")}</option>
        </select>
      </div>
      {#if scope === "accounts"}
        <div class="field">
          <label for="campaign-accounts">{t("campaigns.accounts")}</label>
          <select id="campaign-accounts" class="mono" required bind:value={accountGroup}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each groups as g (g)}<option value={g}>{g}</option>{/each}
          </select>
        </div>
      {:else if scope === "users"}
        <div class="field">
          <label for="campaign-users">{t("campaigns.users")}</label>
          <input
            id="campaign-users"
            class="mono"
            required
            maxlength="63"
            autocapitalize="none"
            spellcheck="false"
            bind:value={userGroup}
          />
        </div>
      {/if}
      <div class="field">
        <label for="campaign-days">{t("campaigns.days")}</label>
        <input
          id="campaign-days"
          type="number"
          required
          min={REVIEW_DAYS_MIN}
          max={REVIEW_DAYS_MAX}
          bind:value={days}
          aria-describedby="campaign-days-aide"
        />
        <p id="campaign-days-aide" class="hint">{t("campaigns.daysHint", { min: REVIEW_DAYS_MIN, max: REVIEW_DAYS_MAX })}</p>
      </div>
      <div class="field">
        <label for="campaign-reviewers">{t("campaigns.reviewers")}</label>
        <input
          id="campaign-reviewers"
          class="mono"
          autocapitalize="none"
          spellcheck="false"
          bind:value={reviewers}
          aria-describedby="campaign-reviewers-aide"
        />
        <p id="campaign-reviewers-aide" class="hint">{t("campaigns.reviewersHint")}</p>
      </div>
      <p class="hint">{t("campaigns.second")}</p>
      {#if opening}<ChangeNotes {changes} {session} {onFailure} />{/if}
      <button type="submit" disabled={changes.busy}>{t("campaigns.open")}</button>
    </form>
  {/if}
</div>

{#if stopping !== null}
  {@const c = stopping}
  <dialog class="confirm" bind:this={stopDialog} aria-labelledby="titre-stop" onclose={() => (stopping = null)}>
    <h2 id="titre-stop">{t("campaigns.stopTitle")}</h2>
    <p>{t("campaigns.stopIntro", { count: c.undecided })}</p>
    <button
      type="button"
      class="wide"
      onclick={() => {
        stopDialog?.close();
        opening = false;
        void run(() => adminReviews.cancel(c.id), "campaigns.cancelled");
      }}>{t("campaigns.cancel")}</button
    >
    <button type="button" class="link wide" onclick={() => stopDialog?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}

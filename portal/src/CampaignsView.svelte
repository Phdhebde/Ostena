<script lang="ts">
  // The reviews of the accesses, for the role admin (ADR-0040, section 10;
  // ADR-0056, section 10): where each one stands, more time, stop it.
  import { onMount, tick } from "svelte";
  import { adminReviews } from "./api";
  import type { ReviewItem, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import Paged from "./Paged.svelte";
  import { counted, formatDate, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { progress } from "./reviews";
  import { scopeOf } from "./reviews-words";

  interface Props {
    session: SessionInfo;
    /** What was just done, on the page before. */
    said: string;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, said, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let campaigns = $state.raw<ReviewItem[] | null>(null);
  let error = $state<string | null>(null);
  let stopping = $state<ReviewItem | null>(null);
  let stopDialog = $state<HTMLDialogElement | null>(null);
  const current = $derived((campaigns ?? []).filter((c) => c.state === "open" || c.state === "expiring"));
  const over = $derived((campaigns ?? []).filter((c) => c.state === "closed" || c.state === "cancelled"));
  const told = $derived(changes.done === "" ? said : changes.done);

  async function load() {
    try {
      campaigns = await adminReviews.list();
    } catch (e) {
      error = onFailure(e);
    }
  }
  onMount(() => {
    void load();
    // Told once: not again when one comes back.
    return () => onSaid("");
  });

  async function run(action: () => Promise<void>, message: Key) {
    await changes.run(async () => {
      await action();
      changes.done = t(message);
      await load();
      await tick();
      document.getElementById("campaigns-result")?.focus();
    });
  }

  async function askStop(c: ReviewItem) {
    stopping = c;
    await tick();
    stopDialog?.showModal();
  }

  /** What was answered, in words; what is nil is not told. */
  function resultOf(c: ReviewItem): string {
    const parts = [
      ["campaigns.kept", c.confirmed],
      ["campaigns.taken", c.withdrawn],
      ["campaigns.paused", c.expired],
      ["campaigns.silent", c.kept],
      ...(c.state === "cancelled" ? [["campaigns.silent", c.undecided] as const] : []),
    ] as const;
    return parts
      .filter(([, n]) => n > 0)
      .map(([key, n]) => counted(key, n))
      .join(", ");
  }
  const whoOf = (c: ReviewItem) => (c.reviewers.length === 0 ? t("campaigns.everyReviewer") : c.reviewers.join(", "));
</script>

<section class="stack" aria-labelledby="titre-campaigns">
  <div class="heading">
    <div>
      <h1 id="titre-campaigns" tabindex="-1">{t("title.campaigns")}</h1>
      <p class="lead">{t("campaigns.intro")}</p>
    </div>
    <div class="actions">
      <a class="button secondary" href="#suspended">{t("title.suspended")}</a>
      <a class="button" href="#campaigns/new"><Icon name="plus" />{t("campaigns.start")}</a>
    </div>
  </div>
  <p id="campaigns-result" class={told === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{told}</p>
  {#if error}<ErrorNote code={error} />{/if}
  <ChangeNotes {changes} {session} {onFailure} />
  {#if campaigns === null}
    <p class="muted">{error === null ? t("app.loading") : ""}</p>
  {:else if campaigns.length === 0}
    <p>{t("campaigns.empty")}</p>
  {/if}
  {#each current as c (c.id)}
    {@const percent = progress(c)}
    <article class="card campaign" aria-label={scopeOf(c)}>
      <div class="heading">
        <h2>{scopeOf(c)}</h2>
        {#if c.state === "expiring"}<span class="chip wait">{t("campaignState.expiring")}</span>{/if}
      </div>
      <div>
        <label for={`progress-${c.id}`}>{t("campaigns.progress", { done: c.rights - c.undecided, rights: c.rights })}</label>
        <progress id={`progress-${c.id}`} value={percent} max="100"></progress>
      </div>
      <dl class="facts">
        <div>
          <dt>{t("campaigns.until")}</dt>
          <dd>{formatDate(c.deadline_at)}{c.postponed ? t("campaigns.postponed") : ""}</dd>
        </div>
        <div>
          <dt>{t("campaigns.who")}</dt>
          <dd>{whoOf(c)}{c.self_review === true ? t("campaigns.selfReview") : ""}</dd>
        </div>
        <div>
          <dt>{t("campaigns.silence")}</dt>
          <dd>{t(c.keep_unanswered === true ? "campaigns.keep" : "campaigns.pause")}</dd>
        </div>
        {#if resultOf(c) !== ""}
          <div>
            <dt>{t("campaigns.soFar")}</dt>
            <dd>{resultOf(c)}</dd>
          </div>
        {/if}
      </dl>
      {#if c.state === "open"}
        <div class="actions">
          <button
            type="button"
            class="secondary"
            disabled={changes.busy}
            aria-label={t("campaigns.extendLabel", { scope: scopeOf(c) })}
            onclick={() => void run(() => adminReviews.extend(c.id, 7), "campaigns.extended")}>{t("campaigns.extend")}</button
          >
          <button
            type="button"
            class="secondary risky"
            disabled={changes.busy}
            aria-label={t("campaigns.cancelLabel", { scope: scopeOf(c) })}
            onclick={() => void askStop(c)}>{t("campaigns.cancel")}</button
          >
        </div>
      {/if}
    </article>
  {/each}
  {#if over.length > 0}
    <h2>{t("campaigns.over")}</h2>
    <Paged items={over} label={t("campaigns.pages")}>
      {#snippet children(part)}
        <div class="card list-card">
          <table class="list-table">
            <thead>
              <tr>
                <th scope="col">{t("campaigns.scope")}</th>
                <th scope="col">{t("campaigns.ended")}</th>
                <th scope="col">{t("campaigns.result")}</th>
                <th scope="col" class="wide-only">{t("campaigns.who")}</th>
              </tr>
            </thead>
            <tbody>
              {#each part as c (c.id)}
                <tr>
                  <th scope="row"><strong>{scopeOf(c)}</strong></th>
                  <td>{c.closed_at === null ? "" : formatDate(c.closed_at)}{c.state === "cancelled" ? t("campaigns.stopped") : ""}</td>
                  <td>{resultOf(c)}</td>
                  <td class="wide-only muted">{whoOf(c)}</td>
                </tr>
              {/each}
            </tbody>
          </table>
        </div>
      {/snippet}
    </Paged>
  {/if}
</section>

{#if stopping !== null}
  {@const c = stopping}
  <dialog class="confirm" bind:this={stopDialog} aria-labelledby="titre-stop" onclose={() => (stopping = null)}>
    <h2 id="titre-stop">{t("campaigns.stopTitle")}</h2>
    <p>{t("campaigns.stopIntro")}</p>
    <button
      type="button"
      class="wide"
      onclick={() => {
        stopDialog?.close();
        void run(() => adminReviews.cancel(c.id), "campaigns.cancelled");
      }}>{t("campaigns.cancel")}</button
    >
    <button type="button" class="link wide" onclick={() => stopDialog?.close()}>{t("common.cancel")}</button>
  </dialog>
{/if}

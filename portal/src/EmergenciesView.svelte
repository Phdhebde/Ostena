<script lang="ts">
  // The emergency accesses of the others, for the role policy (ADR-0039,
  // section 11): each one is reviewed by someone who did not open it, once
  // it has ended. A review is never skipped: a late one stays here, and
  // the person cannot open another meanwhile. An end only takes away; a
  // review asks for an authentication of less than five minutes.
  import { onMount, tick } from "svelte";
  import {
    REASON_MAX,
    REASON_MIN,
    emergencyReviews,
    endEmergency,
    needsFreshAuthentication,
    reviewEmergency,
  } from "./api";
  import type { EmergencyItem, SessionInfo, Verdict } from "./api";
  import EmergencyFacts from "./EmergencyFacts.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Ring from "./Ring.svelte";
  import { reviewed, toReview } from "./emergencies";
  import { keepTitle } from "./focus";
  import { formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { nameOf } from "./targets";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    /** An access was ended or reviewed. */
    onChange: () => void;
  }
  let { session, onFailure, onChange }: Props = $props();

  let items = $state<EmergencyItem[] | null>(null);
  let notes = $state<Record<string, string>>({});
  let busy = $state(false);
  let error = $state<{ id: string | null; code: string } | null>(null);
  let done = $state("");
  // The review waiting for a recent authentication.
  let pending = $state<{ id: string; action: () => Promise<void>; message: Key } | null>(null);
  let waiting = $derived(toReview(items ?? []));
  let past = $derived(reviewed(items ?? []));

  function failed(id: string | null, e: unknown) {
    const code = onFailure(e);
    error = code === null ? null : { id, code };
  }

  async function load() {
    try {
      const next = await emergencyReviews();
      await keepTitle("titre-emergencies", () => {
        items = next;
      });
    } catch (e) {
      failed(null, e);
    }
  }

  onMount(load);

  async function run(id: string, action: () => Promise<void>, message: Key) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      await action();
      done = t(message);
      await load();
      onChange();
      await tick();
      document.getElementById("titre-emergencies")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { id, action, message };
        return;
      }
      failed(id, e);
    } finally {
      busy = false;
    }
  }

  function review(e: EmergencyItem, verdict: Verdict) {
    const note = (notes[e.id] ?? "").trim();
    if (note.length < REASON_MIN) {
      error = { id: e.id, code: "PORTAL-E007" };
      document.getElementById(`note-${e.id}`)?.focus();
      return;
    }
    void run(e.id, () => reviewEmergency(e.id, verdict, note), "emergency.reviewDone");
  }

  async function confirmed() {
    const next = pending;
    pending = null;
    if (next !== null) {
      await run(next.id, next.action, next.message);
    }
  }
</script>

{#if pending}
  <ReauthDialog {session} onDone={confirmed} onCancel={() => (pending = null)} {onFailure} />
{/if}

{#if items !== null && items.length === 0}
  <div class="centre">
    <Ring kind="drawn" />
    <h1 id="titre-emergencies" tabindex="-1">{t("emergency.none")}</h1>
    <p class="lead">{t("emergency.noneHint")}</p>
    <a class="button secondary" href="#home">{t("passage.home")}</a>
  </div>
{:else}
  <h1 id="titre-emergencies" tabindex="-1">{t("emergency.reviewTitle")}</h1>
  <p id="emergencies-result" class={done === "" ? "visually-hidden" : "muted"} role="status">{done}</p>
  {#if error !== null && error.id === null}<ErrorNote code={error.code} />{/if}
  {#if items === null}
    <p class="muted">{error === null ? t("emergency.loading") : ""}</p>
  {:else}
    <p class="lead">{waiting.length === 0 ? t("emergency.allReviewed") : t("emergency.reviewIntro")}</p>
    {#each waiting as e (e.id)}
      <section class="card soft" aria-labelledby={`urgence-${e.id}`}>
        <div class="heading">
          <h2 id={`urgence-${e.id}`}>{t("emergency.of", { name: e.user, target: nameOf(e) })}</h2>
          <span class={`chip ${e.overdue ? "bad" : "wait"}`}>
            {t(e.overdue ? "emergency.overdue" : (`emergencyState.${e.state}` as Key))}
          </span>
        </div>
        <EmergencyFacts item={e} />
        {#if e.state === "active"}
          <p class="muted">{t("emergency.endFirst")}</p>
          {#if error?.id === e.id}<ErrorNote code={error.code} />{/if}
          <div class="actions">
            <button
              type="button"
              class="secondary"
              disabled={busy}
              aria-label={t("emergency.endLabel", { name: e.user, target: nameOf(e) })}
              onclick={() => void run(e.id, () => endEmergency(e.id), "emergency.ended")}>{t("emergency.end")}</button
            >
          </div>
        {:else}
          <p class="muted">{t("emergency.due", { when: formatWhen(e.review_due_at) })} {t("emergency.recordings")}</p>
          <div class="field">
            <label for={`note-${e.id}`}>{t("emergency.note")}</label>
            <textarea
              id={`note-${e.id}`}
              rows="2"
              maxlength={REASON_MAX}
              bind:value={notes[e.id]}
              aria-describedby={`note-aide-${e.id}`}
            ></textarea>
            <p id={`note-aide-${e.id}`} class="hint">{t("emergency.noteHint", { min: REASON_MIN })}</p>
          </div>
          {#if error?.id === e.id}<ErrorNote code={error.code} />{/if}
          <div class="actions">
            <button
              type="button"
              disabled={busy}
              aria-label={t("emergency.justifiedLabel", { name: e.user, target: nameOf(e) })}
              onclick={() => review(e, "justified")}>{t("verdict.justified")}</button
            >
            <button
              type="button"
              class="secondary"
              disabled={busy}
              aria-label={t("emergency.notJustifiedLabel", { name: e.user, target: nameOf(e) })}
              onclick={() => review(e, "not_justified")}>{t("verdict.not_justified")}</button
            >
          </div>
        {/if}
      </section>
    {/each}
    {#if past.length > 0}
      <h2>{t("emergency.past")}</h2>
      <ul class="lines">
        {#each past as e (e.id)}
          <li class="line">
            <div class="line-text">
              <h3 class="line-name">{t("emergency.of", { name: e.user, target: nameOf(e) })}</h3>
              <EmergencyFacts item={e} />
            </div>
          </li>
        {/each}
      </ul>
    {/if}
  {/if}
{/if}

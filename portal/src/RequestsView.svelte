<script lang="ts">
  // The access requests of the user (ADR-0031, § 8) and their state: the
  // ones that wait first, then the decided ones.
  import { tick } from "svelte";
  import { accessRequests, cancelAccessRequest, emergencies, endEmergency } from "./api";
  import type { AccessRequestItem, EmergencyItem } from "./api";
  import EmergencyFacts from "./EmergencyFacts.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { askedOf, periodOf, progressOf } from "./requests";
  import { nameOf, techOf } from "./targets";

  interface Props {
    /** Changes when a request of the user was decided meanwhile. */
    decisions: number;
    onFailure: (e: unknown) => string | null;
    /** The requests changed (a cancellation). */
    onChange: () => void;
  }
  let { decisions, onFailure, onChange }: Props = $props();

  let requests = $state<AccessRequestItem[] | null>(null);
  /** Its emergency accesses (ADR-0039, section 11). */
  let urgent = $state<EmergencyItem[]>([]);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  let pending = $derived((requests ?? []).filter((r) => r.state === "pending"));
  let decided = $derived((requests ?? []).filter((r) => r.state !== "pending"));

  async function load(background = false) {
    try {
      // The requests alone count: the emergency accesses are shown if known.
      const [mine, opened] = await Promise.all([accessRequests(background), emergencies(background).catch(() => urgent)]);
      requests = mine;
      urgent = opened;
    } catch (e) {
      error = onFailure(e);
    }
  }

  // At the opening, then when a decision is announced: the page never says
  // « En attente » under the notice of the decision. This second reading is
  // not an activity of the session.
  let first = true;
  $effect(() => {
    void decisions;
    void load(!first);
    first = false;
  });

  const cancel = (r: AccessRequestItem) => change(() => cancelAccessRequest(r.id), "requests.cancelled");
  const end = (e: EmergencyItem) => change(() => endEmergency(e.id), "emergency.ended");

  async function change(action: () => Promise<void>, message: Key) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      await action();
      await load();
      onChange();
      done = t(message);
      await tick();
      document.getElementById("requests-result")?.focus();
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  const TONES = { pending: "wait", approved: "good", denied: "bad", expired: "", cancelled: "" } as const;
</script>

{#snippet state(r: AccessRequestItem)}
  <span class={`chip ${TONES[r.state]}`}>
    {#if r.state === "pending"}<Icon name="clock" />{:else if r.state === "approved"}<Icon name="check" />{:else if r.state === "denied"}<Icon
        name="close"
      />{/if}
    {t(`requestState.${r.state}` as Key)}
  </span>
{/snippet}

{#snippet more(r: AccessRequestItem)}
  {#if askedOf(r).length > 0}
    <p class="muted">{t("requests.with", { list: askedOf(r).join(", ") })}</p>
  {/if}
  {#if r.ticket !== undefined}
    <p class="muted">{t("requests.ticketOf")} <span class="mono">{r.ticket}</span></p>
  {/if}
{/snippet}

<div class="heading">
  <h1 id="titre-requests" tabindex="-1">{t("requests.title")}</h1>
  <a class="button" href="#request"><Icon name="plus" />{t("requests.new")}</a>
</div>
<p id="requests-result" class={done === "" ? "visually-hidden" : "muted"} role="status" tabindex="-1">{done}</p>
{#if error}<ErrorNote code={error} />{/if}

{#each urgent.filter((e) => e.state !== "reviewed") as e (e.id)}
  <section class="card soft" aria-labelledby={`urgence-${e.id}`}>
    <div class="heading">
      <h2 id={`urgence-${e.id}`}>{t("emergency.mine", { target: nameOf(e) })}</h2>
      <span class={`chip ${e.overdue ? "bad" : "wait"}`}>
        <Icon name="clock" />{t(e.overdue ? "emergency.overdue" : (`emergencyState.${e.state}` as Key))}
      </span>
    </div>
    <EmergencyFacts item={e} />
    <p class="muted">{t(e.overdue ? "emergency.mineLate" : "emergency.mineWaits")}</p>
    {#if e.state === "active"}
      <div class="actions">
        <button
          type="button"
          class="secondary"
          disabled={busy}
          aria-label={t("emergency.endMineLabel", { target: nameOf(e) })}
          onclick={() => end(e)}>{t("emergency.end")}</button
        >
      </div>
    {/if}
  </section>
{/each}
{#if requests === null}
  <p class="muted">{error === null ? t("requests.loading") : ""}</p>
{:else if requests.length === 0}
  {#if urgent.length === 0}<p class="lead">{t("requests.empty")}</p>{/if}
{:else}
  {#each pending as r (r.id)}
    <section class="card soft" aria-labelledby={`demande-${r.id}`}>
      <div class="heading">
        <h2 id={`demande-${r.id}`}>{nameOf(r)}, {periodOf(r)}</h2>
        {@render state(r)}
      </div>
      <p class="reason">« {r.reason} »</p>
      {@render more(r)}
      {#if progressOf(r) !== null}
        <p>{progressOf(r)}</p>
      {/if}
      <div class="actions">
        <button
          type="button"
          class="secondary"
          disabled={busy}
          aria-label={t("requests.cancelLabel", { target: nameOf(r) })}
          onclick={() => cancel(r)}>{t("requests.cancel")}</button
        >
        <span class="muted">
          {t("requests.life", { created: formatWhen(r.created_at), expires: formatWhen(r.expires_at) })}
          <span class="mono">{techOf(r)}</span>
        </span>
      </div>
    </section>
  {/each}
  {#if decided.length > 0}
    <ul class="lines">
      {#each decided as r (r.id)}
        <li class="line">
          <div class="line-text">
            <h2 class="line-name">{nameOf(r)}</h2>
            <p class="muted">
              {periodOf(r)}. {t(`protocol.${r.protocol}` as Key)}, <span class="mono">{techOf(r)}</span>
            </p>
            {@render more(r)}
            {#if r.state === "approved" && progressOf(r) !== null}
              <p class="muted">{progressOf(r)}</p>
            {/if}
            {#if r.decision_reason !== null}
              <p class="reason">
                {r.decided_by === null ? "" : t("requests.by", { name: r.decided_by })} « {r.decision_reason} »
              </p>
            {/if}
          </div>
          {@render state(r)}
        </li>
      {/each}
    </ul>
  {/if}
{/if}
{#if urgent.some((e) => e.state === "reviewed")}
  <section aria-labelledby="titre-urgences-revues">
    <h2 id="titre-urgences-revues">{t("emergency.past")}</h2>
    <ul class="lines">
      {#each urgent.filter((e) => e.state === "reviewed") as e (e.id)}
        <li class="line">
          <div class="line-text">
            <h3 class="line-name">{nameOf(e)}</h3>
            <EmergencyFacts item={e} />
          </div>
        </li>
      {/each}
    </ul>
  </section>
{/if}

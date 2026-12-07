<script lang="ts">
  // The pending access requests, for the role policy (ADR-0031, § 8): never
  // the user's own. An approval grants (a temporary rule): it asks for an
  // authentication of less than five minutes (Reauth), then is retried once.
  // A denial carries a reason. An approval never lifts a denial of the
  // policy (POL-E002): the core checks it again.
  import { onMount, tick } from "svelte";
  import { REASON_MAX, REASON_MIN, approvals, approveRequest, denyRequest, needsFreshAuthentication } from "./api";
  import type { AccessRequestItem, SessionInfo } from "./api";
  import Reauth from "./Reauth.svelte";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    /** The pending requests changed (a decision). */
    onChange: () => void;
  }
  let { session, onFailure, onChange }: Props = $props();

  let requests = $state<AccessRequestItem[] | null>(null);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<string | null>(null);
  // The comment or the reason of each request, by identifier.
  let reasons = $state<Record<string, string>>({});
  // The approval waiting for a recent authentication.
  let pending = $state<(() => Promise<void>) | null>(null);

  async function load() {
    loading = true;
    try {
      requests = await approvals();
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(load);

  async function run(action: () => Promise<void>, message: Key) {
    busy = true;
    error = null;
    done = null;
    try {
      await action();
      done = t(message);
      await load();
      onChange();
      await tick();
      document.getElementById("approvals-result")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = action;
        return;
      }
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  function reasonOf(r: AccessRequestItem): string {
    return (reasons[r.id] ?? "").trim();
  }

  function approve(r: AccessRequestItem) {
    const reason = reasonOf(r);
    void run(() => approveRequest(r.id, reason === "" ? null : reason), "approvals.approved");
  }

  function deny(r: AccessRequestItem) {
    const reason = reasonOf(r);
    if (reason.length < REASON_MIN) {
      error = "APR-E010";
      document.getElementById(`decision-${r.id}`)?.focus();
      return;
    }
    void run(() => denyRequest(r.id, reason), "approvals.denied");
  }

  async function confirmed() {
    const action = pending;
    pending = null;
    if (action !== null) {
      await run(action, "approvals.approved");
    }
  }

  function periodOf(r: AccessRequestItem): string {
    const from = r.starts_at === null ? t("requests.fromApproval") : formatDate(r.starts_at);
    const duration =
      r.duration_secs < 3600
        ? t("duration.minutes", { count: r.duration_secs / 60 })
        : t("duration.hours", { count: r.duration_secs / 3600 });
    return t("requests.asked", { from, duration });
  }
</script>

<section class="page" aria-labelledby="titre-approvals">
  <h1 id="titre-approvals" tabindex="-1">{t("approvals.title")}</h1>
  <p>{t("approvals.intro")}</p>

  <p id="approvals-result" class="status" role="status" tabindex="-1">{done ?? ""}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}

  {#if pending}
    <Reauth
      {session}
      onDone={confirmed}
      onCancel={() => {
        pending = null;
      }}
      {onFailure}
    />
  {/if}

  {#if requests === null}
    <p class="status">{loading ? t("approvals.loading") : ""}</p>
  {:else if requests.length === 0}
    <p class="empty">{t("approvals.empty")}</p>
  {:else}
    <ul class="approvals">
      {#each requests as r (r.id)}
        <li class="card" aria-labelledby={`demande-${r.id}`}>
          <h2 id={`demande-${r.id}`} class="mono">{r.account}@{r.resource}</h2>
          <dl>
            <dt>{t("approvals.requester")}</dt>
            <dd class="mono">{r.requester}</dd>
            <dt>{t("sessions.protocol")}</dt>
            <dd>{t(`protocol.${r.protocol}` as Key)}</dd>
            <dt>{t("requests.period")}</dt>
            <dd>{periodOf(r)}</dd>
            <dt>{t("approvals.basis")}</dt>
            <dd>{t(`basis.${r.basis}` as Key)}</dd>
            <dt>{t("requests.reason")}</dt>
            <dd class="reason">{r.reason}</dd>
            <dt>{t("approvals.expires")}</dt>
            <dd>{formatDate(r.expires_at)}</dd>
          </dl>
          <div class="field">
            <label for={`decision-${r.id}`}>{t("approvals.comment")}</label>
            <textarea
              id={`decision-${r.id}`}
              maxlength={REASON_MAX}
              rows="2"
              bind:value={reasons[r.id]}
              aria-describedby={`decision-${r.id}-aide`}
            ></textarea>
            <p id={`decision-${r.id}-aide`} class="hint">{t("approvals.commentHint", { min: REASON_MIN })}</p>
          </div>
          <button
            type="button"
            class="inline"
            disabled={busy}
            aria-label={t("approvals.approveLabel", { target: `${r.account}@${r.resource}`, name: r.requester })}
            onclick={() => approve(r)}>{t("approvals.approve")}</button
          >
          <button
            type="button"
            class="secondary inline"
            disabled={busy}
            aria-label={t("approvals.denyLabel", { target: `${r.account}@${r.resource}`, name: r.requester })}
            onclick={() => deny(r)}>{t("approvals.deny")}</button
          >
        </li>
      {/each}
    </ul>
  {/if}
  <button type="button" class="secondary inline" onclick={load} disabled={loading}>
    {t("catalog.refresh")}
  </button>
</section>

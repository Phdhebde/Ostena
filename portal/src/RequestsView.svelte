<script lang="ts">
  // The access requests of the user (ADR-0031, § 8): a reasoned request for
  // an account outside its window or outside the rights, and the state of
  // each one. The core decides everything: an approval adds a temporary
  // rule, which the catalogue then shows.
  import { onMount, tick, untrack } from "svelte";
  import {
    DURATION_MAX,
    DURATION_MIN,
    REASON_MAX,
    REASON_MIN,
    accessRequests,
    cancelAccessRequest,
    createAccessRequest,
  } from "./api";
  import type { AccessRequestItem, NewAccessRequest, Protocol } from "./api";
  import { formatDate, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    /** The account chosen in the catalogue, or null. */
    draft: { resource: string; account: string; protocol: Protocol } | null;
    onFailure: (e: unknown) => string | null;
    /** The requests changed (a new one, a cancellation). */
    onChange: () => void;
  }
  let { draft, onFailure, onChange }: Props = $props();

  const PROTOCOLS: readonly Protocol[] = ["ssh", "rdp", "vnc", "web"];
  // 15 min to 12 h, the bounds of the core.
  const DURATIONS = [900, 1800, 3600, 7200, 14_400, 28_800, 43_200].filter(
    (d) => d >= DURATION_MIN && d <= DURATION_MAX,
  );

  let requests = $state<AccessRequestItem[] | null>(null);
  let loading = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state<string | null>(null);
  // The view is made again for each draft (App.svelte): its first value.
  const chosen = untrack(() => draft);
  let form = $state({
    resource: chosen?.resource ?? "",
    account: chosen?.account ?? "",
    protocol: chosen?.protocol ?? ("ssh" as Protocol),
    duration: 3600,
    start: "",
    reason: "",
  });
  let reasonLength = $derived(form.reason.trim().length);

  async function load() {
    loading = true;
    try {
      requests = await accessRequests();
    } catch (e) {
      error = onFailure(e);
    } finally {
      loading = false;
    }
  }

  onMount(async () => {
    await load();
    if (chosen !== null) {
      document.getElementById("request-reason")?.focus();
    }
  });

  async function announce(message: Key) {
    done = t(message);
    await tick();
    document.getElementById("requests-result")?.focus();
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    done = null;
    const request: NewAccessRequest = {
      resource: form.resource.trim(),
      account: form.account.trim(),
      protocol: form.protocol,
      duration_secs: form.duration,
      reason: form.reason.trim(),
    };
    if (form.start !== "") {
      const start = new Date(form.start).getTime();
      if (Number.isFinite(start)) {
        request.starts_at = Math.ceil(start / 1000);
      }
    }
    try {
      await createAccessRequest(request);
      form.reason = "";
      form.start = "";
      await load();
      onChange();
      await announce("requests.sent");
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  async function cancel(r: AccessRequestItem) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    done = null;
    try {
      await cancelAccessRequest(r.id);
      await load();
      onChange();
      await announce("requests.cancelled");
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  function durationLabel(secs: number): string {
    return secs < 3600
      ? t("duration.minutes", { count: secs / 60 })
      : t("duration.hours", { count: secs / 3600 });
  }

  function rangeOf(r: AccessRequestItem): string {
    if (r.valid_from !== null && r.valid_until !== null) {
      return t("requests.range", { from: formatDate(r.valid_from), until: formatDate(r.valid_until) });
    }
    const from = r.starts_at === null ? t("requests.fromApproval") : formatDate(r.starts_at);
    return t("requests.asked", { from, duration: durationLabel(r.duration_secs) });
  }
</script>

<section class="page" aria-labelledby="titre-requests">
  <h1 id="titre-requests" tabindex="-1">{t("requests.title")}</h1>
  <p>{t("requests.intro")}</p>

  <p id="requests-result" class="status" role="status" tabindex="-1">{done ?? ""}</p>
  {#if error}
    <p class="error" role="alert">{refusalMessage(error)} <span class="code">({error})</span></p>
  {/if}

  <form class="card" aria-labelledby="titre-new-request" onsubmit={submit}>
    <h2 id="titre-new-request">{t("requests.new")}</h2>
    <div class="field">
      <label for="request-resource">{t("catalog.resource")}</label>
      <input
        id="request-resource"
        required
        maxlength="63"
        autocapitalize="none"
        spellcheck="false"
        bind:value={form.resource}
      />
    </div>
    <div class="field">
      <label for="request-account">{t("catalog.account")}</label>
      <input
        id="request-account"
        required
        maxlength="64"
        autocapitalize="none"
        spellcheck="false"
        bind:value={form.account}
      />
    </div>
    <div class="field">
      <label for="request-protocol">{t("sessions.protocol")}</label>
      <select id="request-protocol" bind:value={form.protocol}>
        {#each PROTOCOLS as p (p)}
          <option value={p}>{t(`protocol.${p}` as Key)}</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="request-duration">{t("requests.duration")}</label>
      <select id="request-duration" bind:value={form.duration}>
        {#each DURATIONS as d (d)}
          <option value={d}>{durationLabel(d)}</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="request-start">{t("requests.start")}</label>
      <input
        id="request-start"
        type="datetime-local"
        bind:value={form.start}
        aria-describedby="request-start-aide"
      />
      <p id="request-start-aide" class="hint">{t("requests.startHint")}</p>
    </div>
    <div class="field">
      <label for="request-reason">{t("requests.reason")}</label>
      <textarea
        id="request-reason"
        required
        minlength={REASON_MIN}
        maxlength={REASON_MAX}
        rows="3"
        bind:value={form.reason}
        aria-describedby="request-reason-aide"
      ></textarea>
      <p id="request-reason-aide" class="hint">
        {t("requests.reasonHint", { min: REASON_MIN, max: REASON_MAX, count: reasonLength })}
      </p>
    </div>
    <button type="submit" disabled={busy}>{t("requests.submit")}</button>
  </form>

  <h2>{t("requests.mine")}</h2>
  {#if requests === null}
    <p class="status">{loading ? t("requests.loading") : ""}</p>
  {:else if requests.length === 0}
    <p class="empty">{t("requests.empty")}</p>
  {:else}
    <div class="table-wrap">
      <table>
        <caption>{t("requests.mine")}</caption>
        <thead>
          <tr>
            <th scope="col">{t("requests.created")}</th>
            <th scope="col">{t("sessions.target")}</th>
            <th scope="col">{t("sessions.protocol")}</th>
            <th scope="col">{t("requests.period")}</th>
            <th scope="col">{t("requests.reason")}</th>
            <th scope="col">{t("requests.state")}</th>
            <th scope="col">{t("requests.action")}</th>
          </tr>
        </thead>
        <tbody>
          {#each requests as r (r.id)}
            <tr>
              <td>{formatDate(r.created_at)}</td>
              <th scope="row" class="mono">{r.account}@{r.resource}</th>
              <td>{t(`protocol.${r.protocol}` as Key)}</td>
              <td>{rangeOf(r)}</td>
              <td class="reason">{r.reason}</td>
              <td>
                {t(`requestState.${r.state}` as Key)}
                {#if r.decided_by !== null}
                  <span class="muted">{t("requests.by", { name: r.decided_by })}</span>
                {/if}
                {#if r.decision_reason !== null}
                  <span class="reason">« {r.decision_reason} »</span>
                {/if}
              </td>
              <td>
                {#if r.state === "pending"}
                  <button
                    type="button"
                    class="secondary small"
                    disabled={busy}
                    aria-label={t("requests.cancelLabel", { target: `${r.account}@${r.resource}` })}
                    onclick={() => cancel(r)}>{t("requests.cancel")}</button
                  >
                {/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
  <button type="button" class="secondary inline" onclick={load} disabled={loading}>
    {t("catalog.refresh")}
  </button>
</section>

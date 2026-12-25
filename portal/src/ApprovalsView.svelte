<script lang="ts">
  // The pending access requests, for the role policy (ADR-0031, § 8): never
  // the user's own, one at a time. An approval grants (a temporary rule):
  // it asks for an authentication of less than five minutes (Reauth), then
  // is retried once. Some requests need two approvals by different people
  // (ADR-0039): the first one leaves the request to the others, and this
  // page no longer lists it. A denial carries a reason. An approval never lifts a
  // denial of the policy (POL-E002): the core checks it again.
  import { onMount, tick } from "svelte";
  import { REASON_MAX, REASON_MIN, approvals, approveRequest, denyRequest, needsFreshAuthentication } from "./api";
  import type { AccessRequestItem, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import Ring from "./Ring.svelte";
  import { keepTitle } from "./focus";
  import { around, formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { askedOf, progressOf } from "./requests";
  import { nameOf, techOf } from "./targets";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
    /** The pending requests changed (a decision). */
    onChange: () => void;
  }
  let { session, onFailure, onChange }: Props = $props();

  let requests = $state<AccessRequestItem[] | null>(null);
  let current = $state<string | null>(null);
  let busy = $state(false);
  let error = $state<string | null>(null);
  let done = $state("");
  let comment = $state("");
  // The approval waiting for a recent authentication.
  let pending = $state<{ action: () => Promise<void>; message: Key } | null>(null);
  let r = $derived(requests?.find((x) => x.id === current) ?? requests?.[0] ?? null);
  let sentence = $derived(
    r === null
      ? null
      : around("approvals.sentence", { name: r.requester, duration: formatDuration(r.duration_secs) }),
  );

  /** The next 24 hours, and the access in them, in percent. */
  let strip = $derived.by(() => {
    if (r === null) {
      return null;
    }
    const now = Date.now() / 1000;
    const from = (Math.max(0, (r.starts_at ?? now) - now) / 86_400) * 100;
    if (from >= 100) {
      return null;
    }
    const start = r.starts_at ?? now;
    return {
      from,
      width: Math.min(100 - from, (r.duration_secs / 86_400) * 100),
      label:
        r.starts_at === null
          ? t("requests.asked", { from: t("requests.fromApproval"), duration: formatDuration(r.duration_secs) })
          : t("requests.range", { from: formatWhen(start), until: formatWhen(start + r.duration_secs) }),
    };
  });

  async function load() {
    try {
      const next = await approvals();
      await keepTitle("titre-approvals", () => {
        requests = next;
      });
    } catch (e) {
      error = onFailure(e);
    }
  }

  onMount(load);

  async function run(action: () => Promise<void>, message: Key) {
    busy = true;
    error = null;
    try {
      await action();
      done = t(message);
      comment = "";
      current = null;
      await load();
      onChange();
      await tick();
      document.getElementById("titre-approvals")?.focus();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { action, message };
        return;
      }
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  function approve(r: AccessRequestItem) {
    const reason = comment.trim();
    const last = r.approvals.length + 1 >= r.approvals_required;
    void run(
      () => approveRequest(r.id, reason === "" ? null : reason),
      last ? "approvals.approved" : "approvals.added",
    );
  }

  function deny(id: string) {
    const reason = comment.trim();
    if (reason.length < REASON_MIN) {
      error = "APR-E010";
      document.getElementById("decision")?.focus();
      return;
    }
    void run(() => denyRequest(id, reason), "approvals.denied");
  }

  async function confirmed() {
    const waiting = pending;
    pending = null;
    if (waiting !== null) {
      await run(waiting.action, waiting.message);
    }
  }

  function choose(id: string) {
    current = id;
    comment = "";
    error = null;
  }
</script>

<p id="approvals-result" class="visually-hidden" role="status">{done}</p>
{#if pending}
  <ReauthDialog {session} onDone={confirmed} onCancel={() => (pending = null)} {onFailure} />
{/if}

{#if requests === null || r === null || sentence === null}
  {#if requests === null}
    <h1 id="titre-approvals" tabindex="-1">{t("title.approvals")}</h1>
    {#if error}<ErrorNote code={error} />{:else}<p class="muted">{t("approvals.loading")}</p>{/if}
  {:else}
    <div class="centre">
      <Ring kind="drawn" />
      <h1 id="titre-approvals" tabindex="-1">{t("approvals.empty")}</h1>
      <p class="lead">{done === "" ? t("approvals.emptyHint") : done}</p>
      <a class="button secondary" href="#home">{t("passage.home")}</a>
    </div>
  {/if}
{:else}
  {#if requests.length > 1}
    <div class="people" role="group" aria-label={t("approvals.people")}>
      {#each requests as x (x.id)}
        <button
          type="button"
          class="person"
          aria-label={`${x.requester}, ${nameOf(x)}`}
          aria-pressed={x.id === r.id}
          onclick={() => choose(x.id)}>{x.requester}</button
        >
      {/each}
    </div>
  {/if}
  <h1 id="titre-approvals" tabindex="-1">{sentence[0]}<span class="accent">{nameOf(r)}</span>{sentence[1]}</h1>
  <p class="lead reason">« {r.reason} »</p>
  {#if askedOf(r).length > 0}
    <p>{t("requests.with", { list: askedOf(r).join(", ") })}</p>
  {/if}
  {#if r.ticket !== undefined}
    <p>{t("requests.ticketOf")} <span class="mono">{r.ticket}</span></p>
  {/if}
  {#if progressOf(r) !== null}
    <p id="approvals-progress">{progressOf(r)}</p>
  {/if}
  {#each r.approvals.filter((a) => a.reason !== null) as a (a.approver)}
    <p class="reason">{t("requests.by", { name: a.approver })} « {a.reason} »</p>
  {/each}
  <p class="muted">
    {t("requests.through")} <span class="mono">{techOf(r)}</span>, {t(`protocol.${r.protocol}` as Key)}.
    {t(`basis.${r.basis}` as Key)}
    {t("approvals.life", { created: formatWhen(r.created_at), expires: formatWhen(r.expires_at) })}
  </p>
  {#if strip !== null}
    <div class="strip" role="img" aria-label={strip.label}>
      <span class="strip-label">{strip.label}</span>
      <span class="strip-day"
        ><span class="strip-access" style:left={`${strip.from}%`} style:width={`${strip.width}%`}></span></span
      >
      <span class="strip-ends"><span>{t("approvals.now")}</span><span>{t("approvals.day")}</span></span>
    </div>
  {:else}
    <p>{t("approvals.starts", { when: formatWhen(r.starts_at ?? 0) })}</p>
  {/if}
  <div class="field">
    <label for="decision">{t("approvals.comment")}</label>
    <input id="decision" maxlength={REASON_MAX} bind:value={comment} aria-describedby="decision-aide" />
    <p id="decision-aide" class="hint">{t("approvals.commentHint", { min: REASON_MIN })}</p>
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  <div class="actions">
    <button
      type="button"
      class="tall"
      disabled={busy}
      aria-label={t("approvals.approveLabel", { target: nameOf(r), name: r.requester })}
      onclick={() => approve(r)}>{t("approvals.approve")}</button
    >
    <button
      type="button"
      class="secondary tall"
      disabled={busy}
      aria-label={t("approvals.denyLabel", { target: nameOf(r), name: r.requester })}
      onclick={() => deny(r.id)}>{t("approvals.deny")}</button
    >
    <span class="muted">{t("approvals.selfClosing")}</span>
  </div>
{/if}

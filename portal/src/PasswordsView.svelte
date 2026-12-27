<script lang="ts">
  // The passwords of the vault, seen by a person (ADR-0038, section 13):
  // ask for one with a reason, have it approved by someone else, see it
  // once. The holders of the role policy decide here on the requests of the
  // others. Asking, approving and showing need a recent authentication.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { REASON_MAX, REASON_MIN, needsFreshAuthentication, showPassword, vault } from "./api";
  import type { CheckoutItem, CheckoutState, RequestableList, SessionInfo } from "./api";
  import { endedOnes, openOnes } from "./checkouts";
  import ErrorNote from "./ErrorNote.svelte";
  import { keepTitle } from "./focus";
  import { formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import Icon from "./Icon.svelte";
  import PasswordDialog from "./PasswordDialog.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import { nameOf, techOf } from "./targets";

  interface Props {
    session: SessionInfo;
    /** Changes when a request of the user moved meanwhile. */
    decisions: number;
    onFailure: (e: unknown) => string | null;
    onChange: () => void;
  }
  let { session, decisions, onFailure, onChange }: Props = $props();

  const policy = $derived(may(session, "passwords.approve"));
  let enabled = $state(true);
  let mine = $state<CheckoutItem[] | null>(null);
  let others = $state<CheckoutItem[]>([]);
  let offered = $state<RequestableList | null>(null);
  let busy = $state(false);
  /** Where the last refusal belongs: a request, the form, or the page. */
  let error = $state<{ at: string; code: string } | null>(null);
  let done = $state("");
  let notes = $state<Record<string, string>>({});
  let chosen = $state("");
  let reason = $state("");
  let ticket = $state("");
  let pending = $state<{ at: string; action: () => Promise<void>; message: Key | null } | null>(null);
  /** On the page, and only there. */
  let shown = $state.raw<{ item: CheckoutItem; password: string; rotates_at: number } | null>(null);

  let open = $derived(openOnes(mine ?? []));
  let past = $derived(endedOnes(mine ?? []));
  let account = $derived(offered?.accounts.find((a) => techOf(a) === chosen) ?? null);
  let formats = $derived(offered?.ticket_formats ?? []);

  function failed(at: string, e: unknown) {
    const code = onFailure(e);
    error = code === null ? null : { at, code };
  }

  async function load(background = false) {
    try {
      const [own, theirs] = await Promise.all([
        vault.mine(background),
        policy ? vault.toApprove(background) : Promise.resolve(null),
      ]);
      await keepTitle("titre-passwords", () => {
        enabled = own.enabled;
        mine = own.checkouts;
        others = theirs?.checkouts ?? [];
      });
    } catch (e) {
      failed("", e);
    }
  }

  let first = true;
  $effect(() => {
    void decisions;
    void load(!first);
    first = false;
  });
  onMount(async () => {
    try {
      offered = await vault.requestable();
    } catch (e) {
      failed("", e);
    }
  });

  async function run(at: string, action: () => Promise<void>, message: Key | null) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    done = "";
    try {
      await action();
      await load();
      onChange();
      if (message !== null) {
        done = t(message);
        await tick();
        document.getElementById("passwords-result")?.focus();
      }
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        pending = { at, action, message };
        return;
      }
      failed(at, e);
    } finally {
      busy = false;
    }
  }

  async function confirmed() {
    const next = pending;
    pending = null;
    if (next !== null) {
      await run(next.at, next.action, next.message);
    }
  }

  function ask(event: SubmitEvent) {
    event.preventDefault();
    if (account === null) {
      return;
    }
    const text = reason.trim();
    if (text.length < REASON_MIN) {
      document.getElementById("password-reason")?.focus();
      return;
    }
    const request = {
      resource: account.resource,
      account: account.account,
      reason: text,
      ...(ticket.trim() === "" ? {} : { ticket: ticket.trim() }),
    };
    void run(
      "form",
      async () => {
        await vault.ask(request);
        reason = "";
        ticket = "";
        chosen = "";
      },
      "passwords.sent",
    );
  }

  const show = (c: CheckoutItem) =>
    run(
      c.id,
      async () => {
        shown = { item: c, ...(await showPassword(c.id)) };
      },
      null,
    );

  function decide(c: CheckoutItem, decision: "approve" | "deny") {
    const note = (notes[c.id] ?? "").trim();
    if (decision === "deny" && note.length < REASON_MIN) {
      error = { at: c.id, code: "CKO-E016" };
      document.getElementById(`note-${c.id}`)?.focus();
      return;
    }
    const last = c.approvals.length + 1 >= c.approvals_required;
    const message = decision === "deny" ? "passwords.denied" : last ? "passwords.approved" : "approvals.added";
    void run(c.id, () => vault.decide(c.id, decision, note === "" ? null : note), message);
  }

  async function hidden() {
    shown = null;
    await tick();
    document.getElementById("titre-passwords")?.focus();
  }

  const CHIPS: Record<CheckoutState, string> = {
    pending: "wait",
    approved: "good",
    denied: "bad",
    cancelled: "",
    expired: "",
    shown: "",
  };
</script>

{#snippet about(c: CheckoutItem)}
  <p class="reason">« {c.reason} »</p>
  {#if c.ticket !== undefined}
    <p class="muted">{t("requests.ticketOf")} <span class="mono">{c.ticket}</span></p>
  {/if}
  {#if c.approvals_required > 1}
    <p>
      {c.approvals.length === 0
        ? t("requests.progressNone", { given: 0, required: c.approvals_required })
        : t("requests.progress", {
            given: c.approvals.length,
            required: c.approvals_required,
            names: c.approvals.map((a) => a.approver).join(", "),
          })}
    </p>
  {/if}
{/snippet}

{#if pending}
  <ReauthDialog {session} onDone={confirmed} onCancel={() => (pending = null)} {onFailure} />
{/if}
{#if shown}
  <PasswordDialog
    name={nameOf(shown.item)}
    tech={techOf(shown.item)}
    password={shown.password}
    rotatesAt={shown.rotates_at}
    onClose={() => void hidden()}
  />
{/if}

<h1 id="titre-passwords" tabindex="-1">{t("passwords.title")}</h1>
<p id="passwords-result" class={done === "" ? "visually-hidden" : "muted"} role="status" tabindex="-1">{done}</p>
{#if error?.at === ""}<ErrorNote code={error.code} />{/if}

{#if mine === null}
  <p class="muted">{error === null ? t("passwords.loading") : ""}</p>
{:else if !enabled}
  <p class="lead">{t("passwords.off")}</p>
{:else}
  <p class="lead">{t("passwords.intro")}</p>

  {#each others as c (c.id)}
    <section class="card soft" aria-labelledby={`accord-${c.id}`}>
      <div class="heading">
        <h2 id={`accord-${c.id}`}>{t("passwords.wants", { name: c.requester, target: nameOf(c) })}</h2>
        <span class="chip wait"><Icon name="clock" />{t("title.approvals")}</span>
      </div>
      {@render about(c)}
      <p class="muted">
        <span class="mono">{techOf(c)}</span>. {t("passwords.meaning")}
      </p>
      <div class="field">
        <label for={`note-${c.id}`}>{t("approvals.comment")}</label>
        <input id={`note-${c.id}`} maxlength={REASON_MAX} bind:value={notes[c.id]} aria-describedby={`note-aide-${c.id}`} />
        <p id={`note-aide-${c.id}`} class="hint">{t("approvals.commentHint", { min: REASON_MIN })}</p>
      </div>
      {#if error?.at === c.id}<ErrorNote code={error.code} />{/if}
      <div class="actions">
        <button
          type="button"
          disabled={busy}
          aria-label={t("passwords.approveLabel", { target: nameOf(c), name: c.requester })}
          onclick={() => decide(c, "approve")}>{t("approvals.approve")}</button
        >
        <button
          type="button"
          class="secondary"
          disabled={busy}
          aria-label={t("passwords.denyLabel", { target: nameOf(c), name: c.requester })}
          onclick={() => decide(c, "deny")}>{t("approvals.deny")}</button
        >
      </div>
    </section>
  {/each}

  {#each open as c (c.id)}
    <section class="card soft" aria-labelledby={`mdp-${c.id}`}>
      <div class="heading">
        <h2 id={`mdp-${c.id}`}>{nameOf(c)}</h2>
        <span class={`chip ${CHIPS[c.state]}`}>
          <Icon name={c.state === "approved" ? "check" : "clock"} />{t(`checkoutState.${c.state}` as Key)}
        </span>
      </div>
      <p class="mono muted">{techOf(c)}</p>
      {@render about(c)}
      {#if c.state === "approved"}
        <p>{t("passwords.once", { when: formatWhen(c.expires_at) })}</p>
      {/if}
      {#if error?.at === c.id}<ErrorNote code={error.code} />{/if}
      <div class="actions">
        {#if c.state === "approved"}
          <button
            type="button"
            disabled={busy}
            aria-label={t("passwords.showLabel", { target: nameOf(c) })}
            onclick={() => void show(c)}>{t("passwords.show")}</button
          >
        {/if}
        <button
          type="button"
          class="secondary"
          disabled={busy}
          aria-label={t("requests.cancelLabel", { target: nameOf(c) })}
          onclick={() => void run(c.id, () => vault.cancel(c.id), "requests.cancelled")}>{t("requests.cancel")}</button
        >
        {#if c.state === "pending"}
          <span class="muted">
            {t("requests.life", { created: formatWhen(c.created_at), expires: formatWhen(c.expires_at) })}
          </span>
        {/if}
      </div>
    </section>
  {/each}

  <section aria-labelledby="titre-demander">
    <h2 id="titre-demander">{t("passwords.ask")}</h2>
    {#if offered === null}
      <p class="muted">{t("passwords.loading")}</p>
    {:else if !offered.available}
      <p>{t("passwords.vaultDown")}</p>
    {:else if offered.accounts.length === 0}
      <p>{t("passwords.none")}</p>
    {:else}
      <form class="password-form" onsubmit={ask}>
        <div class="field">
          <label for="password-account">{t("requests.account")}</label>
          <select id="password-account" required bind:value={chosen}>
            <option value="" disabled>{t("admin.choose")}</option>
            {#each offered.accounts as a (techOf(a))}
              <option value={techOf(a)}>{nameOf(a)}, {a.account}</option>
            {/each}
          </select>
        </div>
        <div class="field">
          <label for="password-reason">{t("requests.reason")}</label>
          <textarea
            id="password-reason"
            rows="3"
            required
            minlength={REASON_MIN}
            maxlength={REASON_MAX}
            bind:value={reason}
            aria-describedby="password-reason-aide"
          ></textarea>
          <p id="password-reason-aide" class="hint">
            {t("requests.reasonHint", { min: REASON_MIN, max: REASON_MAX, count: reason.trim().length })}
          </p>
        </div>
        {#if formats.length > 0}
          <div class="field">
            <label for="password-ticket">{t("requests.ticket")}</label>
            <input
              id="password-ticket"
              class="mono"
              maxlength="64"
              autocomplete="off"
              autocapitalize="none"
              spellcheck="false"
              required={account?.ticket_required ?? false}
              bind:value={ticket}
              aria-describedby="password-ticket-aide"
            />
            <p id="password-ticket-aide" class="hint">
              {t("requests.ticketHint")}
              {#each formats as f, i (i)}{i > 0 ? ", " : ""}<span class="mono">{f}</span>{/each}.
            </p>
          </div>
        {/if}
        {#if account !== null}
          <p id="password-cost">
            {t("passwords.cost", {
              count: account.approvals_required,
              duration: formatDuration(account.shown_for_mins * 60),
            })}
          </p>
        {/if}
        {#if error?.at === "form"}<ErrorNote code={error.code} />{/if}
        <button type="submit" disabled={busy}>{t("requests.submit")}</button>
      </form>
    {/if}
  </section>

  {#if past.length > 0}
    <section aria-labelledby="titre-mdp-passes">
      <h2 id="titre-mdp-passes">{t("passwords.past")}</h2>
      <ul class="lines">
        {#each past as c (c.id)}
          <li class="line">
            <div class="line-text">
              <h3 class="line-name">{nameOf(c)}</h3>
              <p class="muted"><span class="mono">{techOf(c)}</span>. {formatWhen(c.shown_at ?? c.created_at)}</p>
              {#if c.rotates_at !== undefined}
                <p class="muted">{t("passwords.changedAt", { when: formatWhen(c.rotates_at) })}</p>
              {/if}
              {#if c.denied_by !== undefined}
                <p class="reason">{t("requests.by", { name: c.denied_by })} « {c.denial_reason} »</p>
              {/if}
            </div>
            <span class={`chip ${CHIPS[c.state]}`}>{t(`checkoutState.${c.state}` as Key)}</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}
{/if}

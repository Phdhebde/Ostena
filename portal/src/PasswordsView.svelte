<script lang="ts">
  // The passwords of the vault, seen by a person (ADR-0038, section 13):
  // ask for one with a reason, have it approved by someone else, see it
  // once. The holders of the role policy decide here on the requests of the
  // others. Asking, approving and showing need a recent authentication.
  import { may } from "./admin-nav";
  import { onMount, tick } from "svelte";
  import { REASON_MAX, REASON_MIN, needsFreshAuthentication, showPassword, vault } from "./api";
  import type { CheckoutItem, CheckoutState, RequestableAccount, RequestableList, SessionInfo } from "./api";
  import { endedOnes, openOnes } from "./checkouts";
  import ErrorNote from "./ErrorNote.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import PasswordDialog from "./PasswordDialog.svelte";
  import ReauthDialog from "./ReauthDialog.svelte";
  import { nameOf, plain, techOf } from "./targets";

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
  /** The account being asked for, in its dialog. */
  let account = $state.raw<RequestableAccount | null>(null);
  let dialog = $state<HTMLDialogElement | null>(null);
  let query = $state("");
  let reason = $state("");
  let ticket = $state("");
  let pending = $state<{ at: string; action: () => Promise<void>; message: Key | null } | null>(null);
  /** On the page, and only there. */
  let shown = $state.raw<{ item: CheckoutItem; password: string; rotates_at: number } | null>(null);

  let open = $derived(openOnes(mine ?? []));
  let past = $derived(endedOnes(mine ?? []));
  /** One request at a time for an account: those already asked are above. */
  let askable = $derived((offered?.accounts ?? []).filter((a) => !open.some((c) => techOf(c) === techOf(a))));
  let listed = $derived(askable.filter((a) => plain(`${nameOf(a)} ${techOf(a)}`).includes(plain(query.trim()))));
  /** Beyond, a search helps. */
  const MANY = 8;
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

  async function choose(a: RequestableAccount) {
    account = a;
    error = null;
    await tick();
    dialog?.showModal();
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
        dialog?.close();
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
<p id="passwords-result" class={done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{done}</p>
{#if error?.at === ""}<ErrorNote code={error.code} />{/if}

{#if mine === null}
  <p class="muted">{error === null ? t("passwords.loading") : ""}</p>
{:else if !enabled}
  <p class="lead">{t("passwords.off")}</p>
{:else}
  <div class="aside-page">
    <div class="stack">
      {#each others as c (c.id)}
        <section class="card soft" aria-labelledby={`accord-${c.id}`}>
          <div class="heading">
            <h2 id={`accord-${c.id}`}>{t("passwords.wants", { name: c.requester, target: nameOf(c) })}</h2>
            <span class="chip wait"><Icon name="clock" />{t("passwords.others")}</span>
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

      {#if askable.length > MANY}
        <div class="search">
          <label class="visually-hidden" for="passwords-search">{t("passwords.search")}</label>
          <Icon name="search" />
          <input id="passwords-search" type="search" maxlength="64" placeholder={t("passwords.search")} bind:value={query} />
        </div>
      {/if}
      {#if offered === null && open.length === 0}
        <p class="muted">{error === null ? t("passwords.loading") : ""}</p>
      {:else if offered !== null && !offered.available}
        <div class="flash bad" role="alert"><p>{t("passwords.vaultDown")}</p></div>
      {:else if offered !== null && askable.length === 0 && open.length === 0}
        <p class="card">{t("passwords.none")}</p>
      {/if}
      {#if open.length > 0 || listed.length > 0}
        <ul class="card keys">
          {#each open as c (c.id)}
            <li>
              <span class="key-sign"><Icon name="key" /></span>
              <div class="key-name">
                <h2 class="line-name">{nameOf(c)}</h2>
                <p class="muted">{t("passwords.account", { account: c.account })}</p>
              </div>
              <div class="key-state">
                <p>
                  {c.state === "approved" ? t("passwords.accepted", { when: formatWhen(c.expires_at) }) : t("passwords.waiting")}
                </p>
                {#if c.approvals_required > 1 && c.state === "pending"}
                  <p class="muted">
                    {c.approvals.length === 0
                      ? t("requests.progressNone", { given: 0, required: c.approvals_required })
                      : t("requests.progress", {
                          given: c.approvals.length,
                          required: c.approvals_required,
                          names: c.approvals.map((a) => a.approver).join(", "),
                        })}
                  </p>
                {/if}
              </div>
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
                  class={c.state === "approved" ? "link" : "secondary"}
                  disabled={busy}
                  aria-label={t("requests.cancelLabel", { target: nameOf(c) })}
                  onclick={() => void run(c.id, () => vault.cancel(c.id), "requests.cancelled")}>{t("requests.cancel")}</button
                >
              </div>
              {#if error?.at === c.id}<ErrorNote code={error.code} />{/if}
            </li>
          {/each}
          {#each listed as a (techOf(a))}
            <li>
              <span class="key-sign"><Icon name="key" /></span>
              <div class="key-name">
                <h2 class="line-name">{nameOf(a)}</h2>
                <p class="muted">{t("passwords.account", { account: a.account })}</p>
              </div>
              <p class="key-state muted">{counted("passwords.needs", a.approvals_required)}</p>
              <div class="actions">
                <button
                  type="button"
                  class="secondary"
                  disabled={busy}
                  aria-label={t("passwords.askLabel", { target: nameOf(a) })}
                  onclick={() => void choose(a)}>{t("passwords.ask")}</button
                >
              </div>
            </li>
          {/each}
        </ul>
      {:else if query.trim() !== ""}
        <p class="lead">{t("passwords.noMatch")}</p>
      {/if}
    </div>

    <div class="stack">
      <aside class="band small" aria-labelledby="titre-plutot">
        <Ring kind="big" waves />
        <div class="band-words">
          <h2 id="titre-plutot">{t("passwords.rather")}</h2>
          <p class="lead">{t("passwords.ratherWhy")}</p>
          <a class="button" href="#/">{t("passwords.open")}</a>
        </div>
      </aside>
      {#if past.length > 0}
        <section class="card" aria-labelledby="titre-mdp-passes">
          <h2 id="titre-mdp-passes">{t("passwords.past")}</h2>
          <ul class="rows">
            {#each past.slice(0, 10) as c (c.id)}
              <li>
                <span class="row-text">
                  <strong>{t("passwords.on", { account: c.account, name: nameOf(c) })}</strong>
                  <span class="muted small">
                    {formatWhen(c.shown_at ?? c.created_at)}{#if c.rotates_at !== undefined}. {t("passwords.changedAt", {
                        when: formatWhen(c.rotates_at),
                      })}{/if}
                  </span>
                  {#if c.denied_by !== undefined}
                    <span class="muted small">{t("requests.by", { name: c.denied_by })} « {c.denial_reason} »</span>
                  {/if}
                </span>
                <span class={`chip ${CHIPS[c.state]}`}>{t(`checkoutState.${c.state}` as Key)}</span>
              </li>
            {/each}
          </ul>
        </section>
      {/if}
    </div>
  </div>
{/if}

{#if account !== null}
  {@const a = account}
  <dialog class="confirm wide-confirm" bind:this={dialog} aria-labelledby="titre-demander" onclose={() => (account = null)}>
    <form onsubmit={ask}>
      <h2 id="titre-demander">{t("passwords.askTitle", { target: nameOf(a) })}</h2>
      <p id="password-cost">
        {t("passwords.cost", { count: a.approvals_required, duration: formatDuration(a.shown_for_mins * 60) })}
      </p>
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
            required={a.ticket_required}
            bind:value={ticket}
            aria-describedby="password-ticket-aide"
          />
          <p id="password-ticket-aide" class="hint">
            {t("requests.ticketHint")}
            {#each formats as f, i (i)}{i > 0 ? ", " : ""}<span class="mono">{f}</span>{/each}.
          </p>
        </div>
      {/if}
      {#if error?.at === "form"}<ErrorNote code={error.code} />{/if}
      <button type="submit" class="wide" disabled={busy}>{t("requests.submit")}</button>
      <button type="button" class="link wide" onclick={() => dialog?.close()}>{t("common.cancel")}</button>
    </form>
  </dialog>
{/if}

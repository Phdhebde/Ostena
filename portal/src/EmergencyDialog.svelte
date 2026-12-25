<script lang="ts">
  // An emergency access (ADR-0039, section 11): a reason, a recent
  // authentication, and the access opens without approver. The page says
  // before what it costs: an alert, a recording, a review by someone else.
  // How long and what for is the rule's: nothing else to choose.
  import { onMount, tick } from "svelte";
  import { REASON_MAX, REASON_MIN, needsFreshAuthentication, openEmergency, ticketFormats } from "./api";
  import type { NewEmergency, Protocol, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Reauth from "./Reauth.svelte";
  import { formatDuration, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { techOf } from "./targets";

  export interface Urgent {
    resource: string;
    account: string;
    protocol: Protocol;
    name: string;
    seconds: number;
    /** The portal opens it itself once granted. */
    browser: boolean;
    isolated: boolean;
  }
  interface Props {
    target: Urgent;
    session: SessionInfo;
    onOpened: () => void;
    onClose: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { target, session, onOpened, onClose, onFailure }: Props = $props();

  let dialog: HTMLDialogElement;
  let reason = $state("");
  let ticket = $state("");
  let formats = $state<string[]>([]);
  let busy = $state(false);
  let error = $state<string | null>(null);
  // The opening waits for a recent authentication.
  let confirming = $state(false);
  let length = $derived(reason.trim().length);

  onMount(() => {
    dialog.showModal();
    document.getElementById("emergency-reason")?.focus();
    // Without the formats, the ticket is not offered: it is never required.
    void ticketFormats().then(
      (list) => (formats = list),
      () => undefined,
    );
  });

  async function send() {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    const request: NewEmergency = {
      resource: target.resource,
      account: target.account,
      protocol: target.protocol,
      reason: reason.trim(),
    };
    if (ticket.trim() !== "") {
      request.ticket = ticket.trim();
    }
    try {
      await openEmergency(request);
      dialog.close();
      onOpened();
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        confirming = true;
        return;
      }
      error = onFailure(e);
      if (error === "EMG-E009") {
        await tick();
        document.getElementById("emergency-ticket")?.focus();
      }
    } finally {
      busy = false;
    }
  }

  async function confirmed() {
    confirming = false;
    await send();
  }

  async function back() {
    confirming = false;
    await tick();
    document.getElementById("emergency-reason")?.focus();
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (length < REASON_MIN) {
      document.getElementById("emergency-reason")?.focus();
      return;
    }
    void send();
  }
</script>

<dialog
  class="confirm"
  bind:this={dialog}
  onclose={onClose}
  aria-labelledby={confirming ? "titre-reauth" : "titre-urgence"}
>
  {#if confirming}
    <Reauth {session} onDone={confirmed} onCancel={() => void back()} {onFailure} />
  {:else}
    <form onsubmit={submit}>
      <h2 id="titre-urgence">{t("emergency.title", { name: target.name })}</h2>
      <p class="muted">
        <span class="mono">{techOf(target)}</span>, {t(`protocol.${target.protocol}` as Key)}
      </p>
      <p id="emergency-cost">{t("emergency.cost", { duration: formatDuration(target.seconds) })}</p>
      <div class="field">
        <label for="emergency-reason">{t("requests.reason")}</label>
        <textarea
          id="emergency-reason"
          rows="3"
          required
          minlength={REASON_MIN}
          maxlength={REASON_MAX}
          bind:value={reason}
          aria-describedby="emergency-reason-aide"
        ></textarea>
        <p id="emergency-reason-aide" class="hint">
          {t("emergency.reasonHint", { min: REASON_MIN, max: REASON_MAX, count: length })}
        </p>
      </div>
      {#if formats.length > 0}
        <div class="field">
          <label for="emergency-ticket">{t("requests.ticket")}</label>
          <input
            id="emergency-ticket"
            class="mono"
            maxlength="64"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            bind:value={ticket}
            aria-describedby="emergency-ticket-aide"
          />
          <p id="emergency-ticket-aide" class="hint">
            {t("emergency.ticketHint")}
            {#each formats as f, i (i)}{i > 0 ? ", " : ""}<span class="mono">{f}</span>{/each}.
          </p>
        </div>
      {/if}
      {#if error}<ErrorNote code={error} />{/if}
      <button type="submit" class="wide" disabled={busy}>{t("emergency.submit")}</button>
      <button type="button" class="link wide" onclick={() => dialog.close()} disabled={busy}
        >{t("common.cancel")}</button
      >
    </form>
  {/if}
</dialog>

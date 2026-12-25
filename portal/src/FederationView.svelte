<script lang="ts">
  // An application that trusts Ostena asks who comes (ADR-0047). With one
  // account there is nothing to choose: the person goes on at once. The
  // core decides again when the account is given.
  import { onMount, tick } from "svelte";
  import { ApiError, answerFederation, declineFederation, federationRequest, needsFreshAuthentication } from "./api";
  import type { PendingFederation, SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import type { Asked } from "./federation";
  import { t } from "./i18n.svelte";
  import Reauth from "./Reauth.svelte";
  import { nameOf } from "./targets";

  interface Props {
    asked: Asked;
    session: SessionInfo;
    /** No account is open: the form to ask for one. */
    onRequest: (resource: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { asked, session, onRequest, onFailure }: Props = $props();

  let pending = $state<PendingFederation | null>(null);
  /** The account to enter with once the person has signed in again. */
  let waiting = $state<string | null>(null);
  let confirming = $state(false);
  let leaving = $state(false);
  let busy = $state(false);
  let error = $state<string | null>(null);

  onMount(async () => {
    if ("code" in asked) {
      error = asked.code;
      return;
    }
    try {
      const found = await federationRequest(asked.id);
      pending = found;
      confirming = found.reauthenticate;
      const [only, ...others] = found.accounts;
      if (only !== undefined && others.length === 0) {
        waiting = only.account;
        if (!confirming) {
          await enter(only.account);
        }
      }
    } catch (e) {
      error = onFailure(e);
    }
    await tick();
    document.getElementById("titre-federation")?.focus();
  });

  /** To the application, in this tab: it is where the person was going. */
  async function leave(answer: () => Promise<string>) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    try {
      const url = await answer();
      leaving = true;
      window.location.assign(url);
    } catch (e) {
      if (needsFreshAuthentication(e)) {
        confirming = true;
      } else {
        error = e instanceof ApiError && e.code === "FED-E003" ? e.code : onFailure(e);
        if (error === "FED-E003") {
          pending = null;
        }
      }
    } finally {
      busy = false;
    }
  }

  async function enter(account: string) {
    const id = "id" in asked ? asked.id : "";
    waiting = account;
    await leave(() => answerFederation(id, account));
  }

  async function decline() {
    const id = "id" in asked ? asked.id : "";
    await leave(() => declineFederation(id));
  }

  async function confirmed() {
    confirming = false;
    if (waiting !== null) {
      await enter(waiting);
    }
  }
</script>

{#if pending === null}
  <h1 id="titre-federation" tabindex="-1">{t(error === null ? "federation.reading" : "federation.refused")}</h1>
  {#if error !== null}
    <ErrorNote code={error} />
    <div class="actions"><a class="button" href="#home">{t("passage.home")}</a></div>
  {/if}
{:else if confirming && pending.accounts.length > 0}
  <h1 id="titre-federation" tabindex="-1">{t("federation.title", { name: nameOf(pending) })}</h1>
  <p class="lead">{t("federation.fresh")}</p>
  <Reauth {session} onDone={confirmed} onCancel={() => void decline()} {onFailure} />
{:else}
  {@const application = pending}
  <h1 id="titre-federation" tabindex="-1">{t("federation.title", { name: nameOf(application) })}</h1>
  {#if leaving || (busy && error === null)}
    <p class="lead" role="status">{t("federation.leaving")}</p>
  {:else if application.accounts.length === 0}
    <p class="lead">{t("federation.closed")}</p>
    {#if error}<ErrorNote code={error} />{/if}
    <div class="actions">
      <button type="button" onclick={() => onRequest(application.resource)}>{t("federation.request")}</button>
      <button type="button" class="secondary" onclick={decline}>{t("federation.back")}</button>
    </div>
  {:else}
    <p class="lead">{t("federation.choose")}</p>
    {#if error}<ErrorNote code={error} />{/if}
    <div class="actions">
      {#each application.accounts as { account } (account)}
        <button type="button" onclick={() => enter(account)}>{account}</button>
      {/each}
      <button type="button" class="secondary" onclick={decline}>{t("federation.back")}</button>
    </div>
  {/if}
{/if}

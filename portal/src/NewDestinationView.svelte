<script lang="ts">
  // A new destination (ADR-0054). It can be added without being tried, or
  // though the try failed: the machine may not be there yet.
  import { onMount } from "svelte";
  import { destinations } from "./api";
  import type { SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import DestinationForm from "./DestinationForm.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { emptyDraft, settingsOf } from "./destinations";
  import { nameOf } from "./gateways";
  import { t } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let gateways = $state.raw<string[] | null>(null);
  let error = $state<string | null>(null);
  let draft = $state(emptyDraft());
  let name = $state("");
  /** The name follows what is shown, until someone types it. */
  let named = $state(false);
  let accounts = $state("");
  const accountList = $derived([...new Set(accounts.split(/[,;\n]/).map((a) => a.trim()).filter((a) => a !== ""))]);

  onMount(async () => {
    try {
      const { groups } = await destinations.list({ limit: 1 });
      gateways = groups;
      if (groups.length === 1) {
        draft.group = groups[0] ?? "";
      }
    } catch (e) {
      error = onFailure(e);
    }
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async () => {
      const { id } = await destinations.add(name, settingsOf(draft), accountList);
      onSaid(t("admin.done.resource"));
      window.location.hash = `#admin/${id}`;
    });
  }
</script>

<section class="narrow" aria-labelledby="titre-admin">
  <a class="back" href="#admin"><Icon name="back" />{t("admin.resources")}</a>
  <h1 id="titre-admin" tabindex="-1">{t("admin.addResource")}</h1>
  <p class="lead">{t("destinations.newIntro")}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if gateways === null}
    {#if error === null}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    <form onsubmit={submit}>
      <div class="field">
        <label for="destination-label">{t("admin.display")}</label>
        <input
          id="destination-label"
          maxlength="64"
          autocomplete="off"
          bind:value={draft.label}
          oninput={() => {
            if (!named) {
              name = nameOf(draft.label);
            }
          }}
          aria-invalid={changes.wrong("display_name")}
          aria-describedby="destination-label-aide"
        />
        <p id="destination-label-aide" class="hint">{t("destinations.displayHint")}</p>
      </div>
      <div class="field">
        <label for="destination-name">{t("destinations.name")}</label>
        <input
          id="destination-name"
          class="mono"
          required
          maxlength="63"
          autocomplete="off"
          autocapitalize="none"
          spellcheck="false"
          bind:value={name}
          oninput={() => (named = name !== "")}
          onchange={() => (name = nameOf(name))}
          aria-invalid={changes.wrong("name")}
          aria-describedby="destination-name-aide"
        />
        <p id="destination-name-aide" class="hint">{t("destinations.nameHint")}</p>
      </div>
      <DestinationForm bind:draft {gateways} {changes} account={accountList[0]} {onFailure}>
        <div class="field">
          <label for="destination-accounts">{t("destinations.accounts")}</label>
          <textarea
            id="destination-accounts"
            class="mono"
            rows="2"
            autocapitalize="none"
            spellcheck="false"
            bind:value={accounts}
            aria-invalid={changes.wrong("accounts")}
            aria-describedby="destination-accounts-aide"
          ></textarea>
          <p id="destination-accounts-aide" class="hint">{t("destinations.accountsHint")}</p>
        </div>
      </DestinationForm>
      <ChangeNotes {changes} {session} {onFailure} />
      <div class="actions">
        <button type="submit" disabled={changes.busy || draft.serves.length === 0}>{t("destinations.create")}</button>
        <a class="button link" href="#admin">{t("common.cancel")}</a>
      </div>
    </form>
  {/if}
</section>

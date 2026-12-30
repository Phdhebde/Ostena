<script lang="ts">
  // The RDS farm behind a destination (ADR-0042, ADR-0068): the servers its
  // address may send a session to, each with its certificate.
  import { onMount, tick } from "svelte";
  import { destinations } from "./api";
  import type { DestinationSettings, Farm, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import { readable } from "./destinations";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    id: string;
    settings: DestinationSettings;
    changing: boolean;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { id, settings, changing, session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let farm = $state.raw<Farm | null>(null);
  let name = $state("");
  let pin = $state("");
  let info = $state("");
  /** Why the certificate of a server was not read. */
  let unread = $state("");

  async function load() {
    farm = await destinations.farm(id);
    info = farm.load_balance_info ?? "";
  }
  onMount(() => {
    load().catch((e: unknown) => (changes.error = onFailure(e)));
  });

  async function told(message: Key, about = "") {
    await load();
    changes.done = t(message, { name: about });
    await tick();
    document.getElementById("farm-result")?.focus();
  }

  /** What the server presents, or `null` and why. */
  async function presentedBy(server: string): Promise<string | null> {
    unread = "";
    const asked = { group: settings.group, protocol: "rdp" as const, host: server, port: settings.rdp?.port ?? 3389, tls_name: server };
    const machines = await destinations.test(asked);
    const seen = machines.find((m) => m.presented !== undefined)?.presented;
    if (seen === undefined) {
      const step = machines[0]?.step;
      unread = step === undefined ? t("test.nobody") : t(`test.step.${step}` as Key, { protocol: t("protocol.rdp"), account: "" });
    }
    return seen ?? null;
  }
  const readPin = () =>
    changes.run(async () => {
      const seen = await presentedBy(name.trim());
      if (seen !== null) {
        pin = seen;
        changes.done = t("farm.readDone");
      }
    });

  function add(event: SubmitEvent) {
    event.preventDefault();
    const server = name.trim();
    const known = pin.trim().toLowerCase();
    void changes.run(async () => {
      await destinations.setFarmMember(id, known === "" ? { name: server } : { name: server, certificate_sha256: known }, false);
      name = "";
      pin = "";
      await told("farm.added", server);
    });
  }
  const again = (server: string) =>
    changes.run(async () => {
      const seen = await presentedBy(server);
      if (seen === null) {
        return;
      }
      if (seen === farm?.members.find((m) => m.name === server)?.certificate_sha256) {
        changes.done = t("farm.same", { name: server });
        return;
      }
      await destinations.setFarmMember(id, { name: server, certificate_sha256: seen }, true);
      await told("farm.changed", server);
    });
  const remove = (server: string) =>
    changes.run(async () => {
      await destinations.removeFarmMember(id, server);
      await told("farm.removed", server);
    });
  function saveInfo(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async () => {
      await destinations.setFarmInfo(id, info.trim());
      await told("farm.infoSaved");
    });
  }
</script>

<section class="card" aria-labelledby="titre-ferme">
  <div>
    <h2 id="titre-ferme">{t("farm.title")}</h2>
    <p class="muted">{t("farm.intro")}</p>
  </div>
  {#if farm !== null}
    {#if farm.members.length === 0}
      <p>{t("farm.none")}</p>
    {:else}
      <ul class="lines">
        {#each farm.members as m (m.name)}
          <li class="farm-line">
            <span class="line-text">
              <span class="mono">{m.name}</span>
              <span class="muted small">
                {#if m.certificate_sha256 === undefined}{t("farm.unpinned")}{:else}{t("farm.pinned")} : <span class="mono breaks">{readable(m.certificate_sha256)}</span>{/if}
              </span>
            </span>
            {#if changing}
              <span class="actions">
                <button type="button" class="secondary" disabled={changes.busy} aria-label={t("farm.againLabel", { name: m.name })} onclick={() => void again(m.name)}
                  >{t("farm.again")}</button
                >
                <button type="button" class="link" disabled={changes.busy} aria-label={t("farm.removeLabel", { name: m.name })} onclick={() => void remove(m.name)}
                  >{t("farm.remove")}</button
                >
              </span>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
    {#if changing}
      <form class="stack" onsubmit={add}>
        <div class="field">
          <label for="farm-name">{t("farm.name")}</label>
          <input
            id="farm-name"
            class="mono"
            required
            maxlength="253"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            placeholder="rdsh1.exemple.fr"
            bind:value={name}
            aria-invalid={changes.wrong("farm.name")}
          />
        </div>
        <div class="field">
          <label for="farm-pin">{t("farm.pin")}</label>
          <input
            id="farm-pin"
            class="mono"
            maxlength="64"
            autocomplete="off"
            autocapitalize="none"
            spellcheck="false"
            bind:value={pin}
            aria-invalid={changes.wrong("farm.certificate_sha256")}
            aria-describedby="farm-pin-aide"
          />
          <p id="farm-pin-aide" class="hint">{t("farm.pinHint")}</p>
        </div>
        <div class="actions">
          <button type="button" class="secondary" disabled={changes.busy || name.trim() === ""} onclick={() => void readPin()}>{t("farm.read")}</button>
          <button type="submit" disabled={changes.busy}>{t("farm.add")}</button>
        </div>
      </form>
      {#if farm.members.length > 0}
        <form class="stack" onsubmit={saveInfo}>
          <div class="field">
            <label for="farm-info">{t("farm.info")}</label>
            <input
              id="farm-info"
              class="mono"
              maxlength="238"
              autocomplete="off"
              spellcheck="false"
              bind:value={info}
              aria-invalid={changes.wrong("farm.load_balance_info")}
              aria-describedby="farm-info-aide"
            />
            <p id="farm-info-aide" class="hint">{t("farm.infoHint")}</p>
          </div>
          <div class="actions"><button type="submit" class="secondary" disabled={changes.busy}>{t("farm.infoSave")}</button></div>
        </form>
      {/if}
    {/if}
  {/if}
  {#if unread !== ""}<p class="error" role="alert">{unread}</p>{/if}
  <ChangeNotes {changes} {session} {onFailure} />
  <p id="farm-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status" tabindex="-1">{changes.done}</p>
</section>

<script lang="ts">
  // Hands an account to the vault (ADR-0055, ADR-0059): the destination,
  // the account, then who keeps its password. The password is typed on the
  // vault, never here.
  import { onMount } from "svelte";
  import { destinations } from "./api";
  import type { Destination, DestinationAccount, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import type { Choice, Find } from "./choices";
  import CustodyDialog from "./CustodyDialog.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Finder from "./Finder.svelte";
  import Icon from "./Icon.svelte";
  import { t } from "./i18n.svelte";

  interface Props {
    /** The destination already chosen, by its name; empty for none. */
    resource: string;
    session: SessionInfo;
    onSaid: (text: string) => void;
    onFailure: (e: unknown) => string | null;
  }
  let { resource, session, onSaid, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  type Place = Choice & { destination: Destination };
  const MOST = 40;
  let chosen = $state.raw<Place | null>(null);
  let keeping = $state.raw<DestinationAccount | null>(null);
  let error = $state<string | null>(null);

  const placeOf = (d: Destination): Place => ({
    id: d.id,
    name: d.settings.display_name ?? d.name,
    hint: d.name,
    icon: "server",
    destination: d,
  });
  const find: Find<Place> = async (search) => {
    const { destinations: found, total } = await destinations.list({ search, limit: MOST }, "on");
    return { choices: found.map(placeOf), more: total > found.length };
  };
  onMount(async () => {
    if (resource === "") {
      return;
    }
    try {
      const wanted = decodeURIComponent(resource);
      const { destinations: found } = await destinations.list({ search: wanted.slice(0, 64), limit: MOST });
      const one = found.find((d) => d.name === wanted);
      chosen = one === undefined ? null : placeOf(one);
    } catch (e) {
      error = onFailure(e);
    }
  });

  function keep(d: Destination, a: DestinationAccount, custody: DestinationAccount["custody"]) {
    void changes.run(async () => {
      await destinations.setCustody(d.id, a.name, custody);
      onSaid(t(`custody.done.${custody}`));
      window.location.hash = "#vault";
    });
  }
</script>

<section class="stack" aria-labelledby="titre-vault">
  <a class="back" href="#vault"><Icon name="back" />{t("title.vault")}</a>
  <div>
    <h1 id="titre-vault" tabindex="-1">{t("vault.add")}</h1>
    <p class="lead">{t("vault.add.intro")}</p>
  </div>
  {#if error}<ErrorNote code={error} />{/if}
  <div class="give-columns">
    <div class="card">
      <Finder label={t("vault.add.where")} {find} {chosen} onChange={(c) => (chosen = c)} {onFailure} />
    </div>
    <section class="card" aria-labelledby="titre-comptes-coffre">
      <h2 id="titre-comptes-coffre">{t("vault.add.which")}</h2>
      {#if chosen === null}
        <p class="muted">{t("vault.add.first")}</p>
      {:else if chosen.destination.accounts.length === 0}
        <p>{t("destinations.accountsNone")}</p>
        <a class="button secondary" href={`#admin/${chosen.id}`}>{t("admin.addAccount")}</a>
      {:else}
        <ul class="rows">
          {#each chosen.destination.accounts as a (a.name)}
            <li>
              <span class="row-text">
                <strong class="mono">{a.name}</strong>
                <span class="muted small">{t(`destinations.custody.${a.custody}`)}</span>
              </span>
              <button
                type="button"
                class="secondary"
                disabled={changes.busy}
                aria-label={t("custody.openLabel", { name: a.name })}
                onclick={() => (keeping = a)}>{t(a.custody === "vault" ? "vault.prepare" : "vault.add.hand")}</button
              >
            </li>
          {/each}
        </ul>
      {/if}
      <ChangeNotes {changes} {session} {onFailure} />
    </section>
  </div>
</section>

{#if chosen !== null && keeping !== null}
  {@const d = chosen.destination}
  {@const a = keeping}
  <CustodyDialog destination={d} account={a} first="vault" onChoose={(custody) => keep(d, a, custody)} onClose={() => (keeping = null)} {onFailure} />
{/if}

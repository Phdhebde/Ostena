<script lang="ts">
  // Destinations from a CSV file (ADR-0054): shown line by line before
  // anything is created, then created as if each was typed. The file stays
  // in the browser.
  import { onMount } from "svelte";
  import { destinations, saveFile } from "./api";
  import type { SessionInfo } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { MAX_FILE, MAX_LINES, readImport, templateOf, textOf, unknownOf } from "./destinations-import";
  import type { Imported } from "./destinations-import";
  import ImportLines from "./ImportLines.svelte";
  import { lang, t } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();

  /** The groups of gateways. */
  let known = $state.raw<string[] | null>(null);
  let error = $state<string | null>(null);
  let read = $state<Imported | null>(null);
  let fileName = $state("");
  let tooLarge = $state(false);

  onMount(async () => {
    try {
      known = (await destinations.list({ limit: 1 })).groups;
    } catch (e) {
      error = onFailure(e);
    }
  });

  async function open(event: Event & { currentTarget: HTMLInputElement }) {
    const input = event.currentTarget;
    const file = input.files?.[0];
    if (file === undefined || known === null) {
      return;
    }
    tooLarge = file.size > MAX_FILE;
    fileName = file.name;
    read = null;
    if (!tooLarge) {
      const text = textOf(await file.arrayBuffer());
      try {
        // The names of the file first, then those of them that are taken.
        const names = readImport(text, known, []).lines.flatMap((l) => (l.problem === "badName" || l.name === "" ? [] : l.name));
        read = readImport(text, known, names.length === 0 ? [] : await destinations.known([...new Set(names)]));
        error = null;
      } catch (e) {
        error = onFailure(e);
      }
    }
    // The same file, corrected, can be chosen again.
    input.value = "";
  }

  function template() {
    saveFile("destinations.csv", templateOf(lang(), known?.[0] ?? "paris"), "text/csv");
  }
</script>

<section class="stack" aria-labelledby="titre-admin">
  <a class="back" href="#admin"><Icon name="back" />{t("admin.resources")}</a>
  <h1 id="titre-admin" tabindex="-1">{t("import.title")}</h1>
  <p class="lead">{t("import.intro")}</p>
  {#if error}<ErrorNote code={error} />{/if}
  {#if known === null}
    {#if error === null}<p class="muted">{t("app.loading")}</p>{/if}
  {:else}
    <section class="card" aria-labelledby="titre-fichier">
      <h2 id="titre-fichier">{t("import.file")}</h2>
      <p>{t("import.columns")}</p>
      <div class="actions">
        <label class="button file"
          ><input type="file" accept=".csv,text/csv,text/plain" onchange={(e) => void open(e)} />{t("import.choose")}</label
        >
        <button type="button" class="secondary" onclick={template}><Icon name="down" />{t("import.template")}</button>
      </div>
      <p class="hint">{t("import.privacy")}</p>
    </section>

    {#if tooLarge}
      <p class="error" role="alert">{t("import.tooLarge")}</p>
    {:else if read !== null && read.empty}
      <p class="error" role="alert">{t("import.empty", { file: fileName })}</p>
    {:else if read !== null}
      <h2 id="titre-lignes" role="status">{t("import.found", { file: fileName, count: read.lines.length, good: read.lines.filter((l) => l.problem === null).length })}</h2>
      {#if read.cut}<p class="hint">{t("import.cut", { count: MAX_LINES })}</p>{/if}
      {#if read.ignored.length > 0}<p class="hint">{t("import.ignored", { names: read.ignored.join(", ") })}</p>{/if}
      {#key read}
        <ImportLines bind:lines={read.lines} numbered {session} {onFailure} />
      {/key}
    {/if}
  {/if}
</section>

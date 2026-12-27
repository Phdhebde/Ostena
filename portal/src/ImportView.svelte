<script lang="ts">
  // Destinations from a CSV file (ADR-0054): shown line by line before
  // anything is created, then created as if each was typed. The file stays
  // in the browser.
  import { onMount } from "svelte";
  import { ApiError, UNREACHABLE, destinations, needsFreshAuthentication, saveFile } from "./api";
  import type { Protocol, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { readable, settingsOf, trialsOf, trust } from "./destinations";
  import { MAX_FILE, MAX_LINES, readImport, templateOf, textOf, unknownOf } from "./destinations-import";
  import type { ImportLine, Imported } from "./destinations-import";
  import { counted, lang, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  /** The groups of gateways. */
  let known = $state.raw<string[] | null>(null);
  let error = $state<string | null>(null);
  let read = $state<Imported | null>(null);
  let fileName = $state("");
  let tooLarge = $state(false);
  let created = $state<string[]>([]);
  /** Why a line was refused, or its target not recognised. */
  let faults = $state<Record<string, string>>({});
  /** What was read on the targets, to compare. */
  let prints = $state<Record<string, { protocol: Protocol; print: string }[]>>({});
  let reading = $state<number | null>(null);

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
    created = [];
    faults = {};
    prints = {};
    changes.done = "";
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

  const lacking = (l: ImportLine) => unknownOf(settingsOf(l.draft));
  const pending = $derived((read?.lines ?? []).filter((l) => l.problem === null && !created.includes(l.name)));
  /** SSH opens nothing without the key of the target. */
  const ready = $derived(pending.filter((l) => !lacking(l).includes("ssh")));
  const unread = $derived(pending.filter((l) => lacking(l).length > 0));

  const pause = (ms: number) => new Promise((done) => window.setTimeout(done, ms));
  /** The core admits one try every three seconds past the first ones. */
  async function patiently<T>(attempt: () => Promise<T>): Promise<T> {
    for (;;) {
      try {
        return await attempt();
      } catch (e) {
        if (!(e instanceof ApiError && e.code === "ACC-E009")) {
          throw e;
        }
        await pause(3000);
      }
    }
  }
  /** Reads on each target what it presents. */
  async function readTargets() {
    let left = true;
    const asked = [...unread];
    for (const [i, l] of asked.entries()) {
      reading = i + 1;
      const missing = lacking(l);
      for (const trial of trialsOf(l.draft).filter((one) => missing.includes(one.asked.protocol))) {
        const { protocol } = trial.asked;
        try {
          const machines = await patiently(() => destinations.test(trial.asked));
          const seen = machines.find((m) => m.presented !== undefined);
          if (seen?.presented !== undefined && seen.step === "identity") {
            trust(l.draft, trial, seen.presented);
            prints[l.name] = [...(prints[l.name] ?? []), { protocol, print: seen.fingerprint ?? seen.presented }];
          } else if (seen === undefined) {
            const step = machines[0]?.step;
            const why = step === undefined ? t("test.nobody") : t(`test.step.${step}` as Key, { protocol: t(`protocol.${protocol}`), account: "" });
            faults[l.name] = `${t(`protocol.${protocol}`)} : ${why}`;
          }
        } catch (e) {
          const code = onFailure(e);
          if (code === null) {
            left = false;
            break;
          }
          faults[l.name] = `${refusalMessage(code, e instanceof ApiError ? e.field : null)} (${code})`;
        }
      }
      if (!left) {
        break;
      }
    }
    reading = null;
  }

  function add() {
    void changes.run(async () => {
      for (const l of [...ready]) {
        try {
          await destinations.add(l.name, settingsOf(l.draft), l.accounts);
          created.push(l.name);
          delete faults[l.name];
        } catch (e) {
          // Asked again who it is, then goes on with the lines left.
          if (needsFreshAuthentication(e) || !(e instanceof ApiError) || e.code === UNREACHABLE) {
            throw e;
          }
          const code = onFailure(e);
          if (code === null) {
            return;
          }
          faults[l.name] = `${refusalMessage(code, e.field)} (${code})`;
        }
      }
      changes.done = counted("import.done", created.length);
    });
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
      <h2 id="titre-lignes" role="status">{t("import.found", { file: fileName, count: read.lines.length, good: pending.length })}</h2>
      {#if read.cut}<p class="hint">{t("import.cut", { count: MAX_LINES })}</p>{/if}
      {#if read.ignored.length > 0}<p class="hint">{t("import.ignored", { names: read.ignored.join(", ") })}</p>{/if}
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="card table-wrap" role="region" aria-labelledby="titre-lignes" tabindex="0">
        <table>
          <thead>
            <tr>
              <th scope="col">{t("import.line")}</th>
              <th scope="col">{t("import.destination")}</th>
              <th scope="col">{t("admin.host")}</th>
              <th scope="col">{t("destinations.gateway")}</th>
              <th scope="col">{t("admin.accesses")}</th>
              <th scope="col">{t("admin.accounts")}</th>
              <th scope="col">{t("import.state")}</th>
            </tr>
          </thead>
          <tbody>
            {#each read.lines as l (l.line)}
              {@const s = settingsOf(l.draft)}
              {@const fault = l.problem === null ? faults[l.name] : undefined}
              <tr>
                <td>{l.line}</td>
                <td>{#if l.draft.label !== ""}{l.draft.label}<br />{/if}<span class="mono muted">{l.name}</span></td>
                <td class="mono">{s.host}</td>
                <td>{l.draft.group}</td>
                <td>{l.draft.serves.map((p) => t(`protocol.${p}`)).join(", ")}</td>
                <td class="mono">{l.accounts.join(", ")}</td>
                <td>
                  {#if l.problem !== null}
                    <span class="chip bad">{t("import.toFix")}</span><br />{t(`import.problem.${l.problem}`)}
                  {:else if created.includes(l.name)}
                    <span class="chip good"><Icon name="check" />{t("import.created")}</span>
                  {:else if fault !== undefined}
                    <span class="chip bad">{t("import.refused")}</span><br />{fault}
                  {:else if lacking(l).includes("ssh")}
                    <span class="chip wait">{t("import.noKey")}</span>
                  {:else}
                    <span class="chip good">{t("import.ready")}</span>
                  {/if}
                  {#each prints[l.name] ?? [] as one (one.protocol)}
                    <br /><span class="small">{t(`protocol.${one.protocol}`)} : <span class="mono breaks">{readable(one.print)}</span></span>
                  {/each}
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if unread.length > 0 || reading !== null}
        <section class="advice" aria-labelledby="titre-identites">
          <Icon name="help" />
          <div>
            <h3 id="titre-identites">{counted("import.unread", unread.length)}</h3>
            <p>{t("import.unreadWhy")}</p>
            <div>
              <button type="button" class="secondary" disabled={reading !== null || changes.busy} onclick={() => void readTargets()}
                >{t("import.read")}</button
              >
            </div>
            <p class="muted" role="status">{reading === null ? "" : t("import.reading", { count: reading })}</p>
          </div>
        </section>
      {/if}
      {#if Object.keys(prints).length > 0}<p>{t("import.compare")}</p>{/if}
      <ChangeNotes {changes} {session} {onFailure} />
      <p id="admin-result" class={changes.done === "" ? "visually-hidden" : "good"} role="status">{changes.done}</p>
      <div class="actions">
        {#if ready.length > 0}
          <button type="button" disabled={changes.busy || reading !== null} onclick={add}>{counted("import.add", ready.length)}</button>
        {/if}
        {#if created.length > 0}<a class={`button ${ready.length > 0 ? "secondary" : ""}`} href="#admin">{t("import.see")}</a>{/if}
      </div>
    {/if}
  {/if}
</section>

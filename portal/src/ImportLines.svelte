<script lang="ts">
  // Destinations about to be created, one line each (ADR-0054, ADR-0067):
  // checked, the identity of their machines read, then created as if each
  // was typed. Under a title of the page, `titre-lignes`.
  import { ApiError, UNREACHABLE, destinations, needsFreshAuthentication } from "./api";
  import type { Protocol, SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import Icon from "./Icon.svelte";
  import { readable, settingsOf, trialsOf, trust } from "./destinations";
  import { unknownOf } from "./destinations-import";
  import type { ImportLine } from "./destinations-import";
  import { counted, refusalMessage, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  interface Props {
    lines: ImportLine[];
    /** They come from a file, where each has its number. */
    numbered?: boolean;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { lines = $bindable(), numbered = false, session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let created = $state<string[]>([]);
  /** Why a line was refused, or its target not recognised. */
  let faults = $state<Record<string, string>>({});
  /** What was read on the targets, to compare. */
  let prints = $state<Record<string, { protocol: Protocol; print: string }[]>>({});
  let reading = $state<number | null>(null);

  const lacking = (l: ImportLine) => unknownOf(settingsOf(l.draft));
  const pending = $derived(lines.filter((l) => l.problem === null && !created.includes(l.name)));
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
</script>

<!-- svelte-ignore a11y_no_noninteractive_tabindex -->
<div class="card table-wrap" role="region" aria-labelledby="titre-lignes" tabindex="0">
  <table>
    <thead>
      <tr>
        {#if numbered}<th scope="col">{t("import.line")}</th>{/if}
        <th scope="col">{t("import.destination")}</th>
        <th scope="col">{t("admin.host")}</th>
        <th scope="col">{t("destinations.gateway")}</th>
        <th scope="col">{t("admin.accesses")}</th>
        <th scope="col">{t("admin.accounts")}</th>
        <th scope="col">{t("import.state")}</th>
      </tr>
    </thead>
    <tbody>
      {#each lines as l (l.line)}
        {@const s = settingsOf(l.draft)}
        {@const fault = l.problem === null ? faults[l.name] : undefined}
        <tr>
          {#if numbered}<td>{l.line}</td>{/if}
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

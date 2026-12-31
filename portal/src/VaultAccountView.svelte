<script lang="ts">
  // One account of the vault (ADR-0059): where it stands, who saw its
  // password, when it changes. Its rules are set on the vault: this page
  // says them, and gives the commands that change them there.
  import { onMount, tick } from "svelte";
  import { may } from "./admin-nav";
  import { vault } from "./api";
  import type { SessionInfo, VaultAccountDetail } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import { mayChange, nextOf, standingOf } from "./checkouts";
  import Command from "./Command.svelte";
  import ErrorNote from "./ErrorNote.svelte";
  import Here from "./Here.svelte";
  import Icon from "./Icon.svelte";
  import type { IconName } from "./Icon.svelte";
  import { keepTitle } from "./focus";
  import { counted, formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { nameOf } from "./targets";

  interface Props {
    id: string;
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { id, session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));

  let one = $state.raw<VaultAccountDetail | null>(null);
  let error = $state<string | null>(null);
  let now = $state(Math.floor(Date.now() / 1000));
  const s = $derived(one?.account.state);
  const standing = $derived(one === null ? "ready" : standingOf(one.account));
  const next = $derived(one === null ? null : nextOf(one.account, now));
  const possible = $derived(one !== null && may(session, "machines.accounts") && mayChange(one.account));
  const name = $derived(one === null ? "" : t("vault.accountOn", { account: one.account.account, name: nameOf(one.account) }));

  interface Moment {
    key: string;
    icon: IconName;
    tone: "good" | "wait" | "bad" | "";
    what: string;
    when: string;
    at: number;
  }
  /** What comes, then what was, the last first. */
  const story = $derived.by((): Moment[] => {
    if (one === null) {
      return [];
    }
    const seen = one.seen.map(
      (v, i): Moment => ({
        key: `seen-${i}`,
        icon: "eye",
        tone: "wait",
        what: v.approvers.length === 0 ? t("vault.story.seen", { name: v.person }) : t("vault.story.seenBy", { name: v.person, others: v.approvers.join(", ") }),
        when: formatWhen(v.shown_at),
        at: v.shown_at,
      }),
    );
    const last: Moment[] = s?.changed_at === undefined ? [] : [{ key: "changed", icon: "check", tone: "good", what: t("vault.story.changed"), when: formatWhen(s.changed_at), at: s.changed_at }];
    const failed: Moment[] = standing === "failing" ? [{ key: "failed", icon: "close", tone: "bad", what: counted("vault.story.failed", s?.failures ?? 0), when: "", at: now }] : [];
    const coming: Moment[] =
      next === null || next.kind === "session" || next.kind === "hand"
        ? []
        : [{ key: "next", icon: "clock", tone: "", what: t(standing === "failing" ? "vault.story.again" : "vault.story.next"), when: next.kind === "at" ? formatWhen(next.when) : t(`vault.next.${next.kind}`), at: Infinity }];
    return [...coming, ...failed, ...last, ...seen].sort((a, b) => b.at - a.at);
  });

  async function load() {
    const read = await vault.account(id);
    await keepTitle("titre-vault", () => {
      one = read;
      now = Math.floor(Date.now() / 1000);
      error = null;
    });
  }
  onMount(() => {
    load().catch((e: unknown) => (error = onFailure(e)));
  });
  function changeNow() {
    void changes.run(async () => {
      const outcome = (await vault.change([id])).results[0]?.outcome ?? "absent";
      await load();
      changes.done = counted(`vault.did.${outcome}`, 1);
      await tick();
      document.getElementById("vault-result")?.focus();
    });
  }
</script>

<section class="stack" aria-labelledby="titre-vault">
  <Here name={one === null ? null : name} />
  <div class="heading">
    <h1 id="titre-vault" tabindex="-1">{one === null ? t("title.vault") : name}</h1>
    {#if possible && standing !== "failing"}
      <button type="button" disabled={changes.busy} onclick={changeNow}><Icon name="turn" />{t("vault.changeNow")}</button>
    {/if}
  </div>
  <p id="vault-result" class={changes.done === "" ? "visually-hidden" : "outcome"} role="status" tabindex="-1">{changes.done}</p>
  <ChangeNotes {changes} {session} {onFailure} />
  {#if error}<ErrorNote code={error} />{/if}
  {#if one === null}
    {#if error === null}<p class="muted">{t("vault.loading")}</p>{/if}
  {:else}
    {#if one.unavailable !== undefined}
      <div class="flash bad" role="alert"><p>{t("vault.unavailable")} <span class="code">({one.unavailable})</span></p></div>
    {:else if standing !== "ready" && standing !== "unknown"}
      <div class="advice">
        <Icon name={standing === "seen" || standing === "rotating" ? "clock" : "alert"} />
        <div>
          <h2 class="advice-title">{t(`vault.why.${standing}.title` as Key)}</h2>
          <p>{t(`vault.why.${standing}` as Key)}</p>
          {#if standing === "incident" || standing === "altered"}
            <p>{t("vault.onVault")}</p>
            <Command text={standing === "incident" ? "sudo ostena vault rotation status" : "sudo ostena vault secret check"} />
          {/if}
          <div class="actions">
            {#if possible && standing === "failing"}
              <button type="button" disabled={changes.busy} onclick={changeNow}><Icon name="turn" />{t("vault.retry")}</button>
            {/if}
            {#if standing === "absent" && may(session, "machines.accounts")}
              <a class="button" href={`#vault/new:${encodeURIComponent(one.account.resource)}`}>{t("vault.prepare")}</a>
            {/if}
          </div>
        </div>
      </div>
    {/if}
    <div class="person-page">
      <section class="card" aria-labelledby="titre-histoire">
        <h2 id="titre-histoire">{t("vault.story")}</h2>
        {#if story.length === 0}
          <p class="muted">{t(s?.certificate ? "vault.certificate" : "vault.story.none")}</p>
        {:else}
          <ol class="story">
            {#each story as m (m.key)}
              <li class={m.tone === "" ? "" : `is-${m.tone}`}>
                <span class="story-sign"><Icon name={m.icon} /></span>
                <span><strong>{m.what}</strong>{#if m.when !== ""}<span class="muted">{m.when}</span>{/if}</span>
              </li>
            {/each}
          </ol>
        {/if}
      </section>
      <div class="stack">
        <section class="card" aria-labelledby="titre-regles">
          <h2 id="titre-regles">{t("vault.rules")}</h2>
          {#if s !== undefined && s.status !== "absent" && s.status !== "altered"}
            <dl class="facts">
              <div>
                <dt>{t("vault.rules.change")}</dt>
                <dd>
                  {#if s.certificate}{t("vault.certificate")}{:else if !s.rotation}{t("vault.next.hand")}{:else if s.every_days === undefined}{t(
                      "vault.rotation",
                    )}{:else}{counted("vault.everyDays", s.every_days)}{/if}
                </dd>
              </div>
              <div>
                <dt>{t("vault.rules.show")}</dt>
                <dd>
                  {s.shown_for_mins === undefined ? t("vault.shown.nobody") : t("vault.showable", { duration: formatDuration(s.shown_for_mins * 60) })}
                </dd>
              </div>
            </dl>
          {/if}
          <p class="muted">{t("vault.rules.where")}</p>
          <details>
            <summary>{t("vault.rules.how")}</summary>
            <div class="stack">
              <p class="muted">{t("vault.rules.sheet")}</p>
              <Command text="sudo ostena vault secret list" />
              <p class="muted">{t("vault.rules.showHow")}</p>
              <Command text="sudo ostena vault checkout allow FICHE --minutes 15" />
            </div>
          </details>
        </section>
        {#if may(session, "accesses.view") || may(session, "journal.read")}
          <section class="card" aria-labelledby="titre-suite">
            <h2 id="titre-suite">{t("vault.more")}</h2>
            <div class="actions">
              {#if may(session, "accesses.view")}
                <a class="button secondary" href={`#rights/check::${encodeURIComponent(one.account.resource)}`}>{t("vault.whoGoes")}</a>
              {/if}
              {#if may(session, "journal.read")}
                <a class="button secondary" href={`#journal/${encodeURIComponent(one.account.resource)}`}>{t("journal.history")}</a>
              {/if}
            </div>
          </section>
        {/if}
      </div>
    </div>
  {/if}
</section>

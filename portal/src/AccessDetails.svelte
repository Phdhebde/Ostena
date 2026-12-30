<script lang="ts">
  // The details of a destination: every way in, in the browser or with the
  // usual client of the user (ADR-0028 for RDP, ADR-0010 for SSH). The
  // grant of the native RDP client is shown until its end of validity, then
  // forgotten; the information notice comes before the first one, since RDP
  // has no message to show it in the client.
  import { onDestroy, onMount, tick } from "svelte";
  import { requestNativeRdp, saveRdpFile } from "./api";
  import type { AccessGrant, CatalogAccess, CatalogItem, NativeRdpChannel, Notice } from "./api";
  import ErrorNote from "./ErrorNote.svelte";
  import Icon from "./Icon.svelte";
  import { formatDuration, formatWhen, t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";
  import { offered } from "./emergencies";
  import type { NoticeGate } from "./native-notice";
  import NoticeText from "./NoticeText.svelte";
  import { isAway, mainAccess, nameOf, opensNow, techOf } from "./targets";

  interface Props {
    item: CatalogItem;
    nativeNotice: NoticeGate;
    onOpen: (access: CatalogAccess, event: Event) => void;
    onRequest: (access: CatalogAccess) => void;
    /** An access closed now, opened at once in an emergency (ADR-0039). */
    onEmergency: (access: CatalogAccess) => void;
    onFailure: (e: unknown) => string | null;
    onClose: () => void;
  }
  let { item, nativeNotice, onOpen, onRequest, onEmergency, onFailure, onClose }: Props = $props();

  let dialog: HTMLDialogElement;
  let busy = $state(false);
  let error = $state<string | null>(null);
  let native = $state<{ grant: AccessGrant; channel: NativeRdpChannel } | null>(null);
  // The notice to read before the grant of `channel` is asked for.
  let reading = $state<{ notice: Notice; channel: NativeRdpChannel } | null>(null);
  let noticeBox = $state<HTMLElement | null>(null);
  let copied = $state<string | null>(null);
  let now = $state(Date.now());
  let clock: number | undefined;

  let main = $derived(mainAccess(item));
  let inBrowser = $derived(item.accesses.filter((a) => a.browser && opensNow(a)));
  let closed = $derived(item.accesses.filter((a) => a.window_closed === true));
  // Watched by a supervisor: the usual clients are refused (ADR-0045).
  const openNow = (p: string) =>
    item.supervised !== true &&
    item.accesses.some((a) => a.protocol === p && opensNow(a) && a.entra !== true);
  let secondsLeft = $derived(native === null ? 0 : Math.ceil(native.grant.expires_at - now / 1000));
  // A file of the RD Gateway carries the grant itself: nothing to paste.
  let viaGateway = $derived(native?.grant.rdp_file?.includes("\r\ngatewayaccesstoken:") ?? false);

  onMount(() => {
    dialog.showModal();
    clock = window.setInterval(() => {
      now = Date.now();
      if (native !== null && native.grant.expires_at * 1000 <= now) {
        native = null;
      }
    }, 1000);
  });
  onDestroy(() => window.clearInterval(clock));

  async function getNative(channel: NativeRdpChannel) {
    if (busy) {
      return;
    }
    busy = true;
    error = null;
    native = null;
    try {
      const notice = await nativeNotice.toShow();
      if (notice !== null) {
        reading = { notice, channel };
        await tick();
        noticeBox?.focus();
        return;
      }
      const grant = await requestNativeRdp(item.resource, item.account, channel);
      if (channel === "rdp-file" && grant.rdp_file !== undefined) {
        saveRdpFile(`${item.resource}.rdp`, grant.rdp_file);
      }
      now = Date.now();
      native = { grant, channel };
    } catch (e) {
      error = onFailure(e);
    } finally {
      busy = false;
    }
  }

  /** After the notice: the grant asked for, or back to the choice. The
   *  keyboard goes back to the button the user pressed first. */
  async function leaveNotice(goOn: boolean) {
    const channel = reading?.channel;
    reading = null;
    if (channel === undefined) {
      return;
    }
    if (goOn) {
      nativeNotice.read();
      await getNative(channel);
    }
    await tick();
    document.getElementById(`native-${channel}`)?.focus();
  }

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      copied = value;
    } catch {
      // Refused: the value stays on the page, to select.
      copied = null;
    }
  }
</script>

{#snippet value(label: string, text: string)}
  <div class="copy">
    <span class="copy-label">{label}</span>
    <div class="copy-box">
      <code>{text}</code>
      <button type="button" class="round" aria-label={t("details.copy", { label })} onclick={() => copy(text)}>
        <Icon name={copied === text ? "check" : "copy"} />
      </button>
    </div>
  </div>
{/snippet}

<dialog class="sheet" bind:this={dialog} onclose={onClose} aria-labelledby="titre-details">
  <button type="button" class="round close" aria-label={t("common.close")} onclick={() => dialog.close()}>
    <Icon name="close" />
  </button>
  <div>
    <h2 id="titre-details">{nameOf(item)}</h2>
    <p class="mono muted">{techOf(item)}</p>
  </div>
  {#if main !== null}
    <p class="lead">
      {t("details.until", {
        until: formatWhen(main.valid_until),
        duration: formatDuration(main.max_session_secs),
      })}
    </p>
  {/if}
  {#if item.supervised === true}
    <p>{t(inBrowser.length > 0 ? "details.supervised" : "details.supervisedOnly")}</p>
  {/if}
  {#if item.accesses.some((a) => a.entra === true)}
    <p>{t("details.entra")}</p>
  {/if}
  {#each inBrowser as a (a.protocol)}
    <button
      type="button"
      class={a.protocol === main?.protocol ? "wide" : "secondary wide"}
      onclick={(e) => {
        // First: the passage opens from the button, still in the page.
        onOpen(a, e);
        dialog.close();
      }}
    >
      {t((a.isolated === true ? "open.isolated" : `open.${a.protocol}`) as Key)}
    </button>
  {/each}
  {#if item.accesses.some((a) => a.elsewhere === true)}
    <p>{t(isAway(item) ? "details.elsewhere" : "details.partlyElsewhere")}</p>
  {/if}
  {#each closed as a (a.protocol)}
    <button
      type="button"
      class="secondary wide"
      onclick={() => {
        dialog.close();
        onRequest(a);
      }}>{t("details.request", { kind: t(`kind.${a.protocol}` as Key) })}</button
    >
  {/each}
  {#if offered(item).length > 0}
    <section class="ways" aria-labelledby="titre-urgences">
      <h3 id="titre-urgences">{t("emergency.section")}</h3>
      <p class="muted">{t("emergency.sectionIntro")}</p>
      {#each offered(item) as a (a.protocol)}
        <button
          type="button"
          class="secondary wide"
          onclick={() => {
            dialog.close();
            onEmergency(a);
          }}
          >{t("emergency.openNow", {
            kind: t(`kind.${a.protocol}` as Key),
            duration: formatDuration(a.emergency_secs ?? 0),
          })}</button
        >
      {/each}
    </section>
  {/if}

  {#if openNow("rdp")}
    <section class="ways" aria-labelledby="titre-rdp">
      <h3 id="titre-rdp">{t("details.rdp")}</h3>
      <p class="muted">{t("details.rdpIntro")}</p>
      {#if reading !== null}
        <h4 id="titre-mention">{t("login.notice")}</h4>
        <!-- svelte-ignore a11y_no_noninteractive_tabindex (scrolled with the keyboard) -->
        <div class="notice-box" role="region" aria-labelledby="titre-mention" tabindex="0" bind:this={noticeBox}>
          <NoticeText notice={reading.notice} />
        </div>
        <div class="actions">
          <button type="button" onclick={() => leaveNotice(true)}>{t("details.noticeContinue")}</button>
          <button type="button" class="secondary" onclick={() => leaveNotice(false)}>{t("common.cancel")}</button>
        </div>
      {:else}
        <div class="actions">
          <button
            type="button"
            id="native-rdp-file"
            class="secondary"
            disabled={busy}
            onclick={() => getNative("rdp-file")}
          >
            <Icon name="down" />{t("details.rdpFile")}
          </button>
          <button
            type="button"
            id="native-rdp-direct"
            class="secondary"
            disabled={busy}
            onclick={() => getNative("rdp-direct")}
          >
            <Icon name="key" />{t("details.rdpDirect")}
          </button>
        </div>
      {/if}
      {#if native !== null}
        <div class="native-grant" role="status">
          {#if native.channel === "rdp-file"}
            <p>{t("details.rdpSaved", { file: `${item.resource}.rdp` })}</p>
          {/if}
          {#if viaGateway}
            <p>{t("details.rdpGateway")}</p>
          {:else}
            {@render value(t("details.user"), `${native.grant.account}#${native.grant.resource}`)}
            {@render value(t("details.password"), native.grant.grant)}
          {/if}
        </div>
        <p class="soon" role="timer">{t("details.secondsLeft", { count: secondsLeft })}</p>
      {/if}
    </section>
  {/if}
  {#if openNow("ssh")}
    <section class="ways" aria-labelledby="titre-ssh">
      <h3 id="titre-ssh">{t("details.ssh")}</h3>
      <p class="muted">{t("details.sshIntro")}</p>
      {@render value(t("details.user"), techOf(item))}
    </section>
  {/if}
  {#if error}<ErrorNote code={error} />{/if}
</dialog>

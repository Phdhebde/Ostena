<script lang="ts">
  // A new gateway (ADR-0053): its name and the networks it reaches; the
  // assistant of its first machine follows.
  import { gateways } from "./api";
  import type { SessionInfo } from "./api";
  import ChangeNotes from "./ChangeNotes.svelte";
  import { Changes } from "./changes.svelte";
  import Icon from "./Icon.svelte";
  import NetworkLines from "./NetworkLines.svelte";
  import OwnHost from "./OwnHost.svelte";
  import { allowOf, emptyLine, nameOf } from "./gateways";
  import type { Line } from "./gateways";
  import { t } from "./i18n.svelte";

  interface Props {
    session: SessionInfo;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onFailure }: Props = $props();
  const changes = new Changes((e) => onFailure(e));
  let name = $state("");
  let lines = $state<Line[]>([emptyLine("22, 3389, 5900")]);
  let ownHost = $state(false);

  function submit(event: SubmitEvent) {
    event.preventDefault();
    void changes.run(async () => {
      const { id } = await gateways.add(name, allowOf(lines), ownHost);
      window.location.hash = `#gateways/add:${id}`;
    });
  }
</script>

<section class="narrow" aria-labelledby="titre-gateways">
  <a class="back" href="#gateways"><Icon name="back" />{t("title.gateways")}</a>
  <h1 id="titre-gateways" tabindex="-1">{t("gateways.new")}</h1>
  <p class="lead">{t("gateways.newIntro")}</p>
  <form onsubmit={submit}>
    <div class="field">
      <label for="gateway-name">{t("gateways.name")}</label>
      <input
        id="gateway-name"
        required
        maxlength="63"
        autocomplete="off"
        autocapitalize="none"
        spellcheck="false"
        bind:value={name}
        onchange={() => (name = nameOf(name))}
        aria-invalid={changes.wrong("name")}
        aria-describedby="gateway-name-aide"
      />
      <p id="gateway-name-aide" class="hint">{t("gateways.nameHint")}</p>
    </div>
    <h2>{t("gateways.reaches")}</h2>
    <p class="muted">{t("gateways.reachesHint")}</p>
    <NetworkLines kind="allow" bind:lines fault={changes.field} />
    <OwnHost bind:checked={ownHost} />
    <ChangeNotes {changes} {session} {onFailure} />
    <div class="actions">
      <button type="submit" disabled={changes.busy}>{t("gateways.goOn")}</button>
      <a class="button link" href="#gateways">{t("common.cancel")}</a>
    </div>
  </form>
</section>

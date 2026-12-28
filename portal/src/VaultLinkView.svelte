<script lang="ts">
  // How to link a vault to this bastion (ADR-0038): what is typed on each
  // of the two machines. The link itself is never made from the portal:
  // whoever holds the bastion does not choose its vault.
  import Command from "./Command.svelte";
  import Icon from "./Icon.svelte";
  import Ring from "./Ring.svelte";
  import { t } from "./i18n.svelte";
  import type { Key } from "./i18n.svelte";

  const STEPS: readonly { key: string; commands: string[] }[] = [
    { key: "install", commands: ["sudo ostena vault status"] },
    {
      key: "declare",
      commands: ['[core.vault]\naddress = "ADRESSE-DU-COFFRE:7443"\nauthority_fingerprint = "EMPREINTE"'],
    },
    { key: "token", commands: ["sudo ostena vault peer token --role core --label core-1"] },
    { key: "pair", commands: ["sudo -u ostena_core ostena core vault pair"] },
    { key: "confirm", commands: ["sudo ostena vault peer confirm IDENTIFIANT --fingerprint EMPREINTE"] },
    { key: "end", commands: ["sudo -u ostena_core ostena core vault status"] },
  ];
</script>

<section class="stack" aria-labelledby="titre-vault">
  <a class="back" href="#vault"><Icon name="back" />{t("title.vault")}</a>
  <div class="heading">
    <div>
      <h1 id="titre-vault" tabindex="-1">{t("vault.link")}</h1>
      <p class="lead">{t("vault.link.intro")}</p>
    </div>
  </div>
  <div class="aside-page">
    <ol class="steps cards-steps">
      {#each STEPS as step (step.key)}
        <li>
          <h2>{t(`vault.link.${step.key}` as Key)}</h2>
          <p class="muted">{t(`vault.link.${step.key}.why` as Key)}</p>
          {#each step.commands as text (text)}<Command {text} />{/each}
        </li>
      {/each}
    </ol>
    <aside class="band tall">
      <Ring kind="big" waves />
      <div class="band-words">
        <h2>{t("vault.link.other")}</h2>
        <p class="lead">{t("vault.link.otherWhy")}</p>
      </div>
    </aside>
  </div>
</section>

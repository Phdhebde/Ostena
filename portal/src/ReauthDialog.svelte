<script lang="ts">
  // The confirmation of the identity, over the page that asked for it.
  import { onMount } from "svelte";
  import type { SessionInfo } from "./api";
  import Reauth from "./Reauth.svelte";

  interface Props {
    session: SessionInfo;
    onDone: () => void | Promise<void>;
    onCancel: () => void;
    onFailure: (e: unknown) => string | null;
  }
  let { session, onDone, onCancel, onFailure }: Props = $props();

  let dialog: HTMLDialogElement;
  onMount(() => dialog.showModal());
</script>

<dialog class="confirm" bind:this={dialog} oncancel={onCancel} aria-labelledby="titre-reauth">
  <Reauth {session} {onDone} {onCancel} {onFailure} />
</dialog>

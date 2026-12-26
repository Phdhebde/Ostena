<script lang="ts" module>
  // The icons of the portal: strokes on a grid of 24, always next to a text
  // or in a control that has a name.
  const PATHS = {
    search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
    key: "M8 10a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM11 11l9-7M16 7l3 3",
    back: "M19 12H5M11 6l-6 6 6 6",
    close: "M6 6l12 12M18 6L6 18",
    down: "M12 4v11M7 11l5 5 5-5M5 20h14",
    copy: "M9 9h11v11H9zM15 9V4H4v11h5",
    plus: "M12 5v14M5 12h14",
    minus: "M5 12h14",
    play: "M8 5l11 7-11 7z",
    pause: "M9 5v14M15 5v14",
    out: "M7 17L17 7M9 7h8v8",
    check: "M5 12l5 5 9-10",
    clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
    more: "M5 12h.01M12 12h.01M19 12h.01",
    full: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
    help: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 16.5h.01",
  } as const;
  export type IconName = keyof typeof PATHS;
</script>

<script lang="ts">
  let { name }: { name: IconName } = $props();
</script>

<svg class={`icon icon-${name}`} viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d={PATHS[name]} /></svg>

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
    chevron: "M7 10l5 5 5-5",
    out: "M7 17L17 7M9 7h8v8",
    check: "M5 12l5 5 9-10",
    turn: "M20 12a8 8 0 1 1-2.6-5.9M20 4v4.5h-4.5",
    clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
    more: "M5 12h.01M12 12h.01M19 12h.01",
    bell: "M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15zM10 21h4",
    menu: "M4 7h16M4 12h16M4 17h16",
    chart: "M4 4v16h16M8 16v-4M12.5 16V8M17 16v-6",
    user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM4 20c1-4 4-5 8-5s7 1 8 5",
    shield: "M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z",
    users: "M9 5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM2.5 19c.6-3 3-4.3 6.5-4.3s5.9 1.3 6.5 4.3M15.5 5.3a3.5 3.5 0 0 1 0 6.400M18 15c2 .5 3.200 1.800 3.5 4",
    path: "M4 12h13M12 6l6 6-6 6",
    inbox: "M4 13l3-8h10l3 8v6H4zM4 13h5l1 3h4l1-3h5",
    server: "M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5h.01M7.5 16.5h.01",
    gate: "M5 8a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19 4a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM19 14a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5zM8 10l8.5-3M8 12l8.5 4",
    lock: "M5 11h14v9H5zM8 11V8a4 4 0 0 1 8 0v3M12 15v2",
    eye: "M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12zM12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z",
    alert: "M12 4l9 16H3zM12 10v4M12 17h.01",
    list: "M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01",
    terminal: "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M13 15h4",
    screen: "M3 4h18v12H3zM8 20h8M12 16v4",
    globe: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c5 5.5 5 12.5 0 18M12 3c-5 5.5-5 12.5 0 18",
    full: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
    mail: "M3 6h18v12H3zM3 7l9 7 9-7",
    help: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.3-1 .8-1 1.7M12 16.5h.01",
  } as const;
  export type IconName = keyof typeof PATHS;
</script>

<script lang="ts">
  let { name }: { name: IconName } = $props();
</script>

<svg class={`icon icon-${name}`} viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d={PATHS[name]} /></svg>

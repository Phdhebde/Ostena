// When the desktop is drawn: at once if nothing was since the last
// animation frame, then once per frame at most. A key typed on a still
// screen shows without waiting for the next frame of the browser (up to
// 16 ms at 60 Hz, several times what the bastion adds; docs/bancs.md), and
// a burst of updates still costs one drawing per frame.

type Schedule = (callback: () => void) => number;
type Cancel = (handle: number) => void;

export class Painter {
  #frame = 0;
  #late = false;
  readonly #draw: () => void;
  readonly #schedule: Schedule;
  readonly #cancel: Cancel;

  constructor(
    draw: () => void,
    schedule: Schedule = (callback) => requestAnimationFrame(callback),
    cancel: Cancel = (handle) => cancelAnimationFrame(handle),
  ) {
    this.#draw = draw;
    this.#schedule = schedule;
    this.#cancel = cancel;
  }

  /** The screen changed. */
  changed() {
    if (this.#frame !== 0) {
      this.#late = true;
      return;
    }
    this.#paint();
  }

  /** Nothing more is drawn. */
  stop() {
    if (this.#frame !== 0) {
      this.#cancel(this.#frame);
      this.#frame = 0;
    }
    this.#late = false;
  }

  #paint() {
    this.#late = false;
    this.#frame = this.#schedule(() => {
      this.#frame = 0;
      if (this.#late) {
        this.#paint();
      }
    });
    this.#draw();
  }
}

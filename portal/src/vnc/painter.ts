// When the desktop is drawn: at once while little was drawn since the last
// animation frame, then at the next frame. A key typed on a still screen
// shows without waiting for the next frame of the browser (up to 16 ms at
// 60 Hz, several times what the bastion adds; docs/bancs.md), even just
// after a small change (the agent asks the target for one pixel again now
// and then), and a burst of updates still costs a bounded work per frame.

type Schedule = (callback: () => void) => number;
type Cancel = (handle: number) => void;

/** Pixels drawn at once between two frames, at most before the last one. */
export const AT_ONCE = 65_536;
/** What a drawing costs at least, in pixels. */
const DRAWING = 4_096;

export class Painter {
  #frame = 0;
  #spent = 0;
  #late = false;
  /** Draws what changed and returns its pixels. */
  readonly #draw: () => number;
  readonly #schedule: Schedule;
  readonly #cancel: Cancel;

  constructor(
    draw: () => number,
    schedule: Schedule = (callback) => requestAnimationFrame(callback),
    cancel: Cancel = (handle) => cancelAnimationFrame(handle),
  ) {
    this.#draw = draw;
    this.#schedule = schedule;
    this.#cancel = cancel;
  }

  /** The screen changed. */
  changed() {
    if (this.#frame !== 0 && this.#spent >= AT_ONCE) {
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
    if (this.#frame === 0) {
      this.#spent = 0;
      this.#frame = this.#schedule(() => {
        this.#frame = 0;
        if (this.#late) {
          this.#paint();
        }
      });
    }
    this.#spent += Math.max(DRAWING, this.#draw());
  }
}

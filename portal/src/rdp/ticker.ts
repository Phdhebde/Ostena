// The animation loop of the replay player. It runs a step once per animation
// frame until the step says it is done or someone stops it. `running` stays
// true during the step itself, so a callback made by the step (the progress
// shown by the page) reads that the player is still playing. Reading it from
// a pending frame handle got this wrong: the handle is cleared while the
// step runs, so the button showed « Lecture » during playback and a click
// on it paused the replay.

export type Schedule = (callback: () => void) => number;
export type Cancel = (handle: number) => void;

export class Ticker {
  private readonly step: () => boolean;
  private readonly schedule: Schedule;
  private readonly cancel: Cancel;
  private frame: number | undefined;
  private active = false;

  /** `step` returns whether to go on at the next frame. */
  constructor(step: () => boolean, schedule: Schedule, cancel: Cancel) {
    this.step = step;
    this.schedule = schedule;
    this.cancel = cancel;
  }

  get running(): boolean {
    return this.active;
  }

  start(): void {
    if (this.active) {
      return;
    }
    this.active = true;
    this.frame = this.schedule(() => this.run());
  }

  stop(): void {
    this.active = false;
    if (this.frame !== undefined) {
      this.cancel(this.frame);
      this.frame = undefined;
    }
  }

  private run(): void {
    this.frame = undefined;
    if (!this.active) {
      return;
    }
    const more = this.step();
    // The step may have stopped the loop, or started it again.
    if (!this.active || this.frame !== undefined) {
      return;
    }
    if (more) {
      this.frame = this.schedule(() => this.run());
    } else {
      this.active = false;
    }
  }
}

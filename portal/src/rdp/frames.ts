// The acknowledgements of the graphics frames (ADR-0019, section 5;
// [MS-RDPEGFX] 2.2.2.13): each ended frame is acknowledged once its
// pictures are drawn, with the number of frames decoded since the channel
// opened, this one included. The count is of frames, not of pictures: a
// frame without any picture (the first one, which only resets the graphics
// and maps the surface) counts too. A target that reads 0 decoded frames
// in the acknowledgement of a frame ends the session
// (ERRINFO_GRAPHICSSUBSYSTEMFAILED). No import: tested by node --test.

export class FrameAcks {
  #waiting: number[] = [];
  #decoded = 0;

  /** The target ended frame `id`. */
  ended(id: number): void {
    this.#waiting.push(id);
  }

  /** The frames to acknowledge now, in order, each with its count. */
  take(): Array<[number, number]> {
    const acks: Array<[number, number]> = this.#waiting.map((id) => {
      this.#decoded += 1;
      return [id, this.#decoded];
    });
    this.#waiting = [];
    return acks;
  }
}

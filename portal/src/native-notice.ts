// The information notice before a native access (GDPR, plan M3): the
// protocols of the direct RDP door carry no message of the bastion before
// the recording starts, so the portal shows the notice before it asks for
// the grant. Once per session of the portal: a user who opens several
// desktops reads it once.
import type { Notice } from "./api";

/** What `noticeGate` remembers, for the current session of the portal. */
export interface NoticeGate {
  /** The notice to show now; `null` when there is nothing to show: already
   *  read, or no `[core.notice]`. Fails as `load` does: without the notice,
   *  no grant is asked for. */
  toShow: () => Promise<Notice | null>;
  /** The user went on after reading. */
  read: () => void;
  /** The session of the portal ended: the next user reads it again. */
  forget: () => void;
}

export function noticeGate(load: () => Promise<Notice>): NoticeGate {
  let done = false;
  return {
    toShow: async () => {
      if (done) {
        return null;
      }
      const notice = await load();
      return notice.configured ? notice : null;
    },
    read: () => {
      done = true;
    },
    forget: () => {
      done = false;
    },
  };
}

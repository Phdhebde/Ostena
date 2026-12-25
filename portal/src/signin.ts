// The sign-in to Entra ID before a desktop opens (ADR-0049, section 3). The
// page of Microsoft opens in a window of its own; it comes back to
// signin.html, which tells what it received to the pages of the portal and
// nobody else: a BroadcastChannel stays within the origin. The agent alone
// can use that code (PKCE and the key of the session).

/** The channel of public/signin.js. */
export const CHANNEL = "ostena.signin";

/** Whether `address` can be opened: the provider, over HTTPS only. */
export function isAddress(address: string): boolean {
  return URL.canParse(address) && new URL(address).protocol === "https:";
}

/** Calls `onAnswer` once with what came back for `address`, told apart from
 *  the other sign-ins by its state; returns how to stop waiting. */
export function awaitAnswer(address: string, onAnswer: (answer: string) => void): () => void {
  const state = new URL(address).searchParams.get("state");
  const channel = new BroadcastChannel(CHANNEL);
  channel.onmessage = ({ data }: MessageEvent<unknown>) => {
    if (typeof data === "string" && state !== null && new URLSearchParams(data).get("state") === state) {
      channel.close();
      onAnswer(data);
    }
  };
  return () => channel.close();
}

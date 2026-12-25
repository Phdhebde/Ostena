// What the core puts in the address of the portal for an application that
// trusts Ostena (ADR-0047): the request to answer, or why there is none.

/** The request of an application, or the code of its refusal. */
export type Asked = { id: string } | { code: string };

const REQUEST = /^#federation=([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/;
const REFUSED = /^#federation_error=([A-Z]{2,5}-E[0-9]{3})$/;

/** Reads `hash`; `null` for any other address of the portal. */
export function asked(hash: string): Asked | null {
  const id = REQUEST.exec(hash)?.[1];
  if (id !== undefined) {
    return { id };
  }
  const code = REFUSED.exec(hash)?.[1];
  return code === undefined ? null : { code };
}

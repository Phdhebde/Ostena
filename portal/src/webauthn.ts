// WebAuthn ceremonies of the portal (ADR-0021, PR 15 part 4): the options
// come from the core, the browser asks the security key, the response goes
// back in base64url without padding. Nothing is checked here: the core
// verifies everything (origin, RP ID, challenge, UV, signature, counter).
import { ApiError } from "./api";

/** Local code: the key was refused, removed, or the ceremony cancelled or
 *  timed out (the browser does not say which, on purpose). */
export const KEY_CANCELLED = "PORTAL-E004";
/** Local code: this browser has no WebAuthn. */
export const NO_WEBAUTHN = "PORTAL-E005";

/** An assertion, as `POST /api/v1/session` and the others take it. */
export interface WebAuthnAssertion {
  credential_id: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
  user_handle?: string;
}

/** The options of `POST /api/v1/webauthn/challenge`. */
export interface WebAuthnChallenge {
  challenge: string;
  rp_id: string;
  timeout_ms: number;
}

/** The options of `POST /api/v1/webauthn/credentials/challenge`. */
export interface WebAuthnCreation {
  challenge: string;
  rp_id: string;
  rp_name: string;
  user_id: string;
  user_name: string;
  user_display_name: string;
  algorithms: number[];
  exclude_credentials: string[];
  timeout_ms: number;
}

/** A new authenticator, as `POST /api/v1/webauthn/credentials` takes it. */
export interface WebAuthnRegistration {
  name: string;
  credential_id: string;
  client_data_json: string;
  attestation_object: string;
}

/** Whether this browser can use a security key. */
export function supported(): boolean {
  return typeof window.PublicKeyCredential === "function" && navigator.credentials !== undefined;
}

export function toBase64url(data: ArrayBuffer): string {
  const bytes = new Uint8Array(data);
  let binary = "";
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64url(text: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) {
    throw new ApiError(KEY_CANCELLED);
  }
  const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function ceremony<T>(run: () => Promise<Credential | null>, read: (c: PublicKeyCredential) => T): Promise<T> {
  if (!supported()) {
    throw new ApiError(NO_WEBAUTHN);
  }
  let credential: Credential | null;
  try {
    credential = await run();
  } catch {
    throw new ApiError(KEY_CANCELLED);
  }
  if (!(credential instanceof PublicKeyCredential)) {
    throw new ApiError(KEY_CANCELLED);
  }
  return read(credential);
}

/** Asks the security key for an assertion over `options`: discoverable
 *  credentials, user verification required. */
export function assert(options: WebAuthnChallenge): Promise<WebAuthnAssertion> {
  return ceremony(
    () =>
      navigator.credentials.get({
        publicKey: {
          challenge: fromBase64url(options.challenge),
          rpId: options.rp_id,
          timeout: options.timeout_ms,
          userVerification: "required",
        },
      }),
    (c) => {
      const response = c.response as AuthenticatorAssertionResponse;
      const assertion: WebAuthnAssertion = {
        credential_id: toBase64url(c.rawId),
        client_data_json: toBase64url(response.clientDataJSON),
        authenticator_data: toBase64url(response.authenticatorData),
        signature: toBase64url(response.signature),
      };
      if (response.userHandle !== null && response.userHandle.byteLength > 0) {
        assertion.user_handle = toBase64url(response.userHandle);
      }
      return assertion;
    },
  );
}

/** Asks the security key for a new credential over `options`, named `name`. */
export function create(options: WebAuthnCreation, name: string): Promise<WebAuthnRegistration> {
  return ceremony(
    () =>
      navigator.credentials.create({
        publicKey: {
          challenge: fromBase64url(options.challenge),
          rp: { id: options.rp_id, name: options.rp_name },
          user: {
            id: fromBase64url(options.user_id),
            name: options.user_name,
            displayName: options.user_display_name,
          },
          pubKeyCredParams: options.algorithms.map((alg) => ({ type: "public-key" as const, alg })),
          excludeCredentials: options.exclude_credentials.map((id) => ({
            type: "public-key" as const,
            id: fromBase64url(id),
          })),
          timeout: options.timeout_ms,
          attestation: "none",
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
        },
      }),
    (c) => {
      const response = c.response as AuthenticatorAttestationResponse;
      return {
        name,
        credential_id: toBase64url(c.rawId),
        client_data_json: toBase64url(response.clientDataJSON),
        attestation_object: toBase64url(response.attestationObject),
      };
    },
  );
}

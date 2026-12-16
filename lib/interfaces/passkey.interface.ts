import type { CookieAttributes } from '../session/cookies.util.js';
import type { Duration } from './duration.interface.js';

export interface PasskeyOptions {
  /** The relying party id: the site's domain, e.g. `example.com`. Passkeys work on it and its subdomains. */
  rpId: string;
  /** Shown by the authenticator. */
  rpName: string;
  /**
   * Origins that may register and sign in, e.g. `['https://app.example.com']`.
   * An Android app's origin is `android:apk-key-hash:` and the unpadded
   * base64url SHA-256 of its signing certificate, kept as written.
   */
  origins: string[];
  /** How long a challenge lasts, and the browser's timeout. Default `'5m'`. */
  timeout?: Duration;
  /**
   * Default `'required'`: an assertion without user verification (a PIN or
   * biometrics) is refused, so a passkey alone never signs in. Set
   * `'preferred'` to accept one the authenticator did not verify.
   */
  userVerification?: 'required' | 'preferred' | 'discouraged';
  /**
   * Whether a sign-in works only in the browser that asked for its options.
   * Default `true`: `authenticationOptions()` refuses a request from another
   * origin and sets a transaction cookie, `__Host-passkey_tx`, holding a
   * secret the challenge is stored under; the assertion is refused
   * (`'browser'`) without it. That keeps another site's page from starting a
   * sign-in here, and a challenge from being answered elsewhere. It needs an
   * HTTP response to set the cookie on: outside HTTP (a WebSocket, a job),
   * set `false`.
   */
  bindToBrowser?: boolean;
  /**
   * Attributes of the transaction cookie, `__Host-passkey_tx` (or
   * `passkey_tx` when they rule the prefix out). `secure` defaults to `true`;
   * `SameSite` is always `Lax`.
   */
  cookie?: CookieAttributes;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
}

/** The HTTP request that presents an assertion, as Express and Fastify provide it. */
export type PasskeyRequest = {
  headers: Record<string, string | string[] | undefined>;
};

/** The account behind a passkey, as `PasskeyHandler.resolveUser()` returns it. */
export interface PasskeyAccount {
  /** The id the handler was asked about: a different one is refused. */
  id: string;
}

/** The account a passkey is registered to. */
export interface PasskeyUser {
  id: string;
  /** Usually the email or username. */
  name: string;
  displayName?: string;
}

/** Options for `navigator.credentials.create({ publicKey })`, in JSON: decode `challenge` and `user.id` from base64url. */
export interface PasskeyRegistrationOptions {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: 'public-key'; alg: number }[];
  timeout: number;
  attestation: 'none';
  excludeCredentials: PasskeyDescriptor[];
  authenticatorSelection: {
    residentKey: 'required';
    userVerification: 'required' | 'preferred' | 'discouraged';
  };
}

/** Options for `navigator.credentials.get({ publicKey })`, in JSON. */
export interface PasskeyAuthenticationOptions {
  rpId: string;
  challenge: string;
  timeout: number;
  userVerification: 'required' | 'preferred' | 'discouraged';
  /** Empty: the browser offers the passkeys it holds for this site. */
  allowCredentials: PasskeyDescriptor[];
}

export interface PasskeyDescriptor {
  type: 'public-key';
  id: string;
  transports?: string[];
}

/** What `PublicKeyCredential.toJSON()` returns after `create()`. */
export interface PasskeyRegistrationResponse {
  id: string;
  rawId: string;
  type: 'public-key';
  response: {
    clientDataJSON: string;
    attestationObject: string;
    transports?: string[];
  };
}

/** What `PublicKeyCredential.toJSON()` returns after `get()`. */
export interface PasskeyAuthenticationResponse {
  id: string;
  rawId: string;
  type: 'public-key';
  response: {
    clientDataJSON: string;
    authenticatorData: string;
    signature: string;
    userHandle?: string | null;
  };
}

export type PasskeyFailure =
  | 'malformed'
  | 'browser'
  | 'challenge'
  | 'origin'
  | 'rp-id'
  | 'flags'
  | 'attestation'
  | 'key'
  | 'credential'
  | 'user'
  | 'signature'
  | 'counter'
  | 'refused';

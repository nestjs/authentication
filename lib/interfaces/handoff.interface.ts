import type { Duration } from './duration.interface.js';

/**
 * `handoff`: lets a sign-in that ends in a browser (a magic link opened
 * from the mail, a provider's login) continue in a client that keeps
 * tokens, a mobile app or a CLI, the way native apps do OAuth (RFC 8252):
 * the client starts with a
 * PKCE challenge, the browser is redirected back to it with a one-time
 * code, and the client exchanges that code, with its verifier and the
 * user's second factor, for tokens. Needs `accessToken` and the `handoffs`
 * store.
 */
export interface HandoffOptions {
  /**
   * Where a sign-in may be handed to: the callback URLs of your clients,
   * matched exactly (no prefixes, no wildcards, and the port included, so a
   * CLI listens on a fixed one). Each is `https:`, `http:` on a loopback
   * address (`http://127.0.0.1:8123/callback`), or a scheme of your app
   * (`com.example.app:/callback`), without a fragment.
   *
   * Prefer `https:` links your app has claimed (universal links, app
   * links): the redirect is what delivers the code, and any app can
   * register a custom scheme, as any local process can answer a loopback
   * address. The client's PKCE verifier covers the sign-ins it started
   * itself, not a link or a provider's login that someone else started and
   * the user completed.
   */
  redirectUris: string[];
  /**
   * Lifetime of a handoff code. Default `'5m'`: long enough to type a
   * second factor, since a code survives an exchange that lacked one.
   */
  ttl?: Duration;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
}

/** What a client asks for when it starts a sign-in it wants handed back. */
export interface HandoffRequest {
  /** One of `handoff.redirectUris`, exactly as listed. */
  redirectUri: string;
  /**
   * The PKCE challenge, `BASE64URL(SHA-256(code_verifier))`: 43 characters.
   * `S256` is the only method.
   */
  codeChallenge: string;
  /**
   * An opaque value of the client's, returned to it with the code: up to
   * 512 characters of printable ASCII.
   */
  state?: string;
}

/** Where to send the browser: the client's `redirectUri`, with `code` (and `state`) added. */
export interface HandoffRedirect {
  redirectUri: string;
}

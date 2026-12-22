import type { CookieAttributes } from '../session/cookies.util.js';
import type { Duration } from './duration.interface.js';

export interface MagicLink {
  email: string;
  url: string;
  expiresAt: Date;
  /**
   * With `magicLink.code`: the code to show in the same email, which signs
   * in where the customer types it. Absent when the address already has as
   * many pending codes as `code.maxPerEmail` allows: send the link alone.
   */
  code?: string;
}

/** The account behind an address, as `MagicLinkHandler.resolveUser()` returns it. */
export interface MagicLinkAccount {
  id: string;
  /**
   * The address the account has stored. The link signs the account in only
   * when it is the link's address (compared trimmed and lowercased).
   */
  email: string;
}

/** `magicLink.code`: the code emailed with each link. */
export interface MagicLinkCodeOptions {
  /** Digits in a code, from 6 to 10. Default 6. */
  length?: number;
  /**
   * Guesses a code takes, right or wrong, before it stops working: an
   * integer of at least 1. Default 5. The link in the same email stays
   * usable.
   */
  maxAttempts?: number;
  /**
   * Codes an address can have pending at once: an integer of at least 1.
   * Default 3. Each code is a new set of guesses, so past the cap `create()`
   * sends the link alone until one expires or signs in. With `maxAttempts`
   * it is the whole guess budget of an address: 3 × 5 guesses at a
   * six-digit code per `magicLink.ttl` by default.
   */
  maxPerEmail?: number;
}

export interface MagicLinkOptions {
  /** Page that receives `?token=…`, e.g. `https://app.example.com/auth/magic`. */
  url: string;
  /** Lifetime of a link. Default `'15m'`. */
  ttl?: Duration;
  /**
   * Whether a link works only in the browser that requested it. Default
   * `true`: `create()` sets a transaction cookie, and `consume()` refuses a
   * link the browser holds no cookie for (`magic-link-refused`,
   * `not-this-browser`). The cookie keeps the last five links the browser
   * requested: a "resend" does not void the link before it. Without it, anyone can request a link for their
   * own address and get someone else to open it, which signs that person's
   * browser in to the attacker's account (login CSRF). `false` trades that
   * for links that work on another device than the one that asked for them
   * (requested on the laptop, opened on the phone).
   */
  bindToBrowser?: boolean;
  /**
   * Emails a short code with each link (`MagicLink.code`), for a customer
   * who reads the mail on another device, a token client, or an API with no
   * page for the link to open. `consumeCode()` signs the browser in, and
   * `exchangeCode()` issues tokens. Needs the `magicLinkCodes` store.
   * Default: off.
   *
   * With `bindToBrowser` on (the default), a code works only in the
   * browser or client that asked for it, which sends the transaction cookie
   * back. That stops a code read or phished from the mail; it does not stop
   * guessing, since anyone can ask for a code for someone else's address
   * and guess from the browser that asked. What bounds guessing, in both
   * modes, is `code.maxPerEmail` × `code.maxAttempts` per `ttl`.
   *
   * Throttle the route that calls `create()`: anyone can also keep an
   * address at `maxPerEmail`, and its mail then carries the link alone.
   */
  code?: boolean | MagicLinkCodeOptions;
  /**
   * Attributes of the transaction cookie, `__Host-magic_link_tx` (or
   * `magic_link_tx` when they rule the prefix out). `secure` defaults to
   * `true`; `SameSite` is always `Lax`, which lets the cookie through the
   * top-level navigation from the mail client to the page.
   */
  cookie?: CookieAttributes;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
}

/**
 * The HTTP request that presents an emailed link or code, as Express and Fastify provide it. Without its `method` it
 * counts as one that changes state, so a link opened from a webmail page would be refused as cross-origin.
 */
export type MagicLinkRequest = { headers: Record<string, string | string[] | undefined>; method?: string };

export interface CreatedMagicLink {
  expiresAt: Date;
  /**
   * The `Set-Cookie` value of the transaction cookie, already set on the HTTP
   * response when called from a handler; send it yourself elsewhere. Absent
   * with `bindToBrowser: false`.
   */
  cookie?: string;
}

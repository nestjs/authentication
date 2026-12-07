import type { CookieAttributes } from '../session/cookies.util.js';
import type { Duration } from './duration.interface.js';
import type { MagicLinkCodeOptions } from './magic-link.interface.js';
import type { IssuedSession } from './session.interface.js';

/** The account behind an address, as `PasswordResetHandler.findUser()` returns it. */
export interface PasswordResetAccount {
  id: string;
  /**
   * The address the account has stored. The link goes there, never to the
   * address typed in the form: a lookup that ignores accents or dots (MySQL's
   * default collation does) would otherwise mail `victim@example.com`'s link
   * to whoever typed `victim@exämple.com`. A link works only while the
   * account keeps this address.
   */
  email: string;
  /**
   * The stored password hash, or `null` for an account without a password
   * (a reset then sets one). A link only works while this is unchanged, so
   * any password change invalidates the links sent before it.
   */
  passwordHash: string | null;
}

/** What `PasswordResetHandler.send()` delivers. */
export interface PasswordResetLink {
  userId: string;
  email: string;
  /** `passwordReset.url` with `?token=…`. */
  url: string;
  expiresAt: Date;
  /**
   * With `passwordReset.code`: the code to show in the same email, which
   * resets the password where the customer types it, with
   * `resetWithCode()`. Absent when the address already has as many pending
   * codes as `code.maxPerEmail` allows: send the link alone.
   */
  code?: string;
}

/**
 * `passwordReset.code`: the code emailed with each reset link. The same
 * settings as `magicLink.code`, counted apart from sign-in codes: 6 digits,
 * 5 guesses a code and 3 codes pending per address by default.
 */
export type PasswordResetCodeOptions = MagicLinkCodeOptions;

export interface PasswordResetOptions {
  /** Page that receives `?token=…`, asks for a new password and POSTs both, e.g. `https://app.example.com/reset-password`. */
  url: string;
  /** Lifetime of a link, and of the code sent with it. Default `'1h'`. */
  ttl?: Duration;
  /**
   * Emails a short code with each reset link (`PasswordResetLink.code`), for
   * a customer who reads the mail on another device, a mobile app with no
   * page for the link, or an API without a web page: `resetWithCode()` sets
   * the new password with it, as `reset()` does with the link. Needs the
   * `magicLinkCodes` store, where the codes are kept apart from sign-in
   * codes. Default: off.
   *
   * The code is stored hashed, limited to `code.maxAttempts` guesses, and
   * spent together with its link: one email resets once. With
   * `bindToBrowser` on (the default), it works only in the browser or
   * client that asked for it, which sends the transaction cookie back. What
   * bounds guessing is `code.maxPerEmail` × `code.maxAttempts` per `ttl`.
   *
   * Throttle the route that calls `request()`: anyone can keep an address
   * at `maxPerEmail`, and its mail then carries the link alone.
   */
  code?: boolean | PasswordResetCodeOptions;
  /**
   * With `code`: whether a code works only in the browser or client that
   * requested the reset. Default `true`: `request()` sets a transaction
   * cookie, `__Host-password_reset_tx`, for every well-formed address
   * (whether or not it has an account, so the answer still reveals
   * nothing), and `resetWithCode()` finds the code only with it: a code read
   * from the mail, or phished, is refused anywhere else. The link itself is
   * never bound to a browser. `false` lets a code work on any device.
   */
  bindToBrowser?: boolean;
  /**
   * Attributes of the transaction cookie (see `bindToBrowser`). `secure`
   * defaults to `true`; `SameSite` is always `Lax`.
   */
  cookie?: CookieAttributes;
  /** Clock in epoch milliseconds, for tests. */
  now?: () => number;
}

export interface ResetPasswordOptions {
  /**
   * Signs the user in on this browser afterwards, through
   * `SignInService.signIn()` (so a user with an authenticator gets a
   * pending session). Default `false`.
   */
  signIn?: boolean;
}

/** The HTTP request that presents a reset code, as Express and Fastify provide it. */
export type PasswordResetRequest = { headers: Record<string, string | string[] | undefined> };

export interface ResetPasswordWithCodeOptions extends ResetPasswordOptions {
  /** Outside an HTTP handler: the request that carries the transaction cookie (see `bindToBrowser`). */
  request?: PasswordResetRequest;
}

export interface PasswordResetResult {
  userId: string;
  /** With `signIn: true`: the new session, as `SignInService.signIn()` returns it. */
  signedIn?: IssuedSession;
}

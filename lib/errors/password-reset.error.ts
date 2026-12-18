import { AuthenticationError } from './authentication.error.js';

/**
 * A password reset code was presented in a browser or client other than the
 * one that requested the reset (see `passwordReset.bindToBrowser`). The one
 * refusal `resetWithCode()` tells apart: the customer can act on it (type the
 * code where they asked for it, or request a new one here), and it is decided
 * before the code is looked up or counted, so it reveals nothing about the
 * address or the code. Wrong, used and expired codes share one answer,
 * `null`, and so does a code sent to this browser five or more resets ago:
 * its secret has left the cookie, but the cookie still holds others.
 *
 * An `AuthenticationError`: a route that lets it escape answers 401 on any
 * transport, with `not_this_browser` as the body's `errorCode` (and `error`),
 * as `MagicLinkError` does.
 */
export class PasswordResetError extends AuthenticationError {
  /** Why the code was refused: the only reason apps are told. */
  readonly reason = 'not-this-browser' as const;

  constructor(message = 'Enter the code in the browser or app you requested it from, or request a new one here') {
    super(message, { code: 'not_this_browser' });
    this.name = 'PasswordResetError';
  }
}

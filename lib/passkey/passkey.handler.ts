import type { PasskeyAccount } from '../interfaces/passkey.interface.js';

/**
 * Optional: lets the app refuse a user before `PasskeyService.authenticate()`
 * signs them in, so disabling an account stops passkey sign-in too. Without
 * one, a passkey signs in whoever it is registered to. An ordinary provider
 * of one of your modules, which registers itself from its constructor:
 * `registry.registerHandler('passkey', this)`.
 *
 * Only `authenticate()` asks it; `verifyAuthentication()` proves who holds a
 * passkey and starts no session. The TOTP second factor is separate: a user
 * with a confirmed authenticator still gets a pending MFA session.
 */
export abstract class PasskeyHandler {
  /**
   * The account behind the user id a passkey proved, or `null` to refuse
   * (disabled, deleted, locked). It must return the `id` it was asked about:
   * a different one is refused, as a lookup that finds another account must
   * not sign that one in.
   */
  abstract resolveUser(
    userId: string,
  ): PasskeyAccount | null | Promise<PasskeyAccount | null>;
}

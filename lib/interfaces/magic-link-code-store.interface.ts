/** What an emailed code is for: signing in (`magicLink.code`) or resetting a password (`passwordReset.code`). */
export type MagicLinkCodePurpose = 'sign-in' | 'password-reset';

export interface MagicLinkCodeRecord {
  /** Derived from the id of the link sent in the same email: either one finds the other. */
  id: string;
  /**
   * What a guess finds the code by: the SHA-256 of the address and of the
   * secret that binds it to the browser that asked (`magicLink.bindToBrowser`,
   * `passwordReset.bindToBrowser`), with what it is for.
   * Not unique: without the binding, the codes of one address share it.
   */
  key: string;
  /** SHA-256 of the code, with what `key` is made of. */
  hash: string;
  /**
   * The `id` of the link sent in the same email: using either spends both.
   * For a password reset, the id of its `EmailTokenRecord`.
   */
  linkId: string;
  /** What the code is for. The cap on pending codes counts each purpose of an address on its own. */
  purpose: MagicLinkCodePurpose;
  email: string;
  /** The guesses made so far, right or wrong. */
  attempts: number;
  createdAt: Date;
  expiresAt: Date;
}

/**
 * Storage for the codes emailed with magic links (`magicLink.code`) and
 * password reset links (`passwordReset.code`), told apart by `purpose`.
 * Implement it on your database or Redis, and register the provider with
 * `AuthenticationStorage.registerSource({ magicLinkCodes: this })`.
 *
 * A code is short, so two methods are what keep it from being guessed, and
 * must be atomic: `saveMagicLinkCode()` caps the codes of an address (each
 * new code is a new set of guesses), and `attemptMagicLinkCodes()` counts a
 * guess before the service (`MagicLinkService`, `PasswordResetService`)
 * checks it. Each one's comment has the race
 * it prevents, and `authenticationStoreContract()` from
 * `@nestjs/authentication/testing` checks them (`concurrent: true`).
 *
 * Anyone can request codes, for any number of addresses, so the store must
 * stay bounded, as `MagicLinkStore` is: drop expired codes as new ones are
 * saved, and cap the rest.
 */
export interface MagicLinkCodeStore {
  /**
   * Inserts the code, and keeps the store bounded: deletes the codes whose
   * `expiresAt` is at or before this one's `createdAt`, and past a cap,
   * those that expire first. Then counts the codes of `record.email` with
   * `record.purpose`, this one included: if there are more than
   * `maxPerEmail`, deletes this one
   * again and resolves `false`. Insert first, count second, each visible
   * to other callers as soon as it returns, so parallel calls cannot all
   * slip under the cap. A code that used up its guesses still counts until
   * it expires: dropping it would let a new one, with new guesses, take its
   * place.
   */
  saveMagicLinkCode(record: MagicLinkCodeRecord, maxPerEmail: number): Promise<boolean>;
  /**
   * Adds one to `attempts` of every code with this `key`, and returns them
   * with the new count; `[]` if there is none. One atomic write per code
   * (`UPDATE … SET attempts = attempts + 1 … RETURNING`, `HINCRBY`): of
   * several concurrent calls, each gets its own count. The services
   * call it *before* checking a code, which is what stops a burst of
   * parallel guesses. Expired codes may be returned: the service checks
   * expiry.
   */
  attemptMagicLinkCodes(key: string): Promise<MagicLinkCodeRecord[]>;
  /** Deletes the code, if it is still there. */
  deleteMagicLinkCode(id: string): Promise<void>;
}

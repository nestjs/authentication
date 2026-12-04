export interface HandoffRecord {
  /** SHA-256 of the handoff code. */
  id: string;
  /** The user whose first factor was proven. */
  userId: string;
  /** The PKCE `S256` challenge the client sent when the sign-in started. */
  codeChallenge: string;
  /** How the user proved who they are (`magic-link`), for the `sign-in` event. */
  method?: string;
  createdAt: Date;
  expiresAt: Date;
}

/**
 * Storage for sign-ins being handed to a token client (`handoff`): a first
 * factor was proven in a browser, and the app has a few minutes to exchange
 * the code it was redirected with. Implement it on your database or Redis,
 * and register the provider with
 * `AuthenticationStorage.registerSource({ handoffs: this })`.
 *
 * `consumeHandoff()` must be one atomic get-and-delete
 * (`DELETE … RETURNING`, `GETDEL`), so a code issues tokens once however
 * many requests present it. The store must stay bounded: drop expired
 * handoffs as new ones are saved, and cap the rest.
 */
export interface HandoffStore {
  /**
   * Saves a new handoff (a fresh random id: a plain insert), then keeps the
   * store bounded: deletes those whose `expiresAt` is at or before this
   * one's `createdAt`, and past a cap, those that expire first.
   */
  saveHandoff(record: HandoffRecord): Promise<void>;
  /**
   * The handoff, left in place; `undefined` if there is none. An exchange
   * that lacks its second factor reads it and leaves it for the next call.
   * Expired handoffs may be returned: `HandoffService` checks expiry.
   */
  getHandoff(id: string): Promise<HandoffRecord | undefined>;
  /**
   * Removes and returns the handoff, in one atomic step; `undefined` if
   * there is none. Of several concurrent calls, exactly one gets the record.
   */
  consumeHandoff(id: string): Promise<HandoffRecord | undefined>;
}

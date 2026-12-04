import { TOKEN_PATTERN } from './crypto.util.js';

/**
 * The transaction cookie of a browser-bound flow (magic links, passkeys): the
 * secrets of the last few transactions this browser started, each as
 * `<hint>.<secret>` and joined by `~`. The hint is public and tells which
 * transaction a secret is for; the secret, which nothing else carries, is
 * what the store keys the transaction by.
 */

/** How many transactions a browser holds the secrets of. */
export const PENDING_TRANSACTIONS = 5;
const HINT_PATTERN = /^[\w-]{12}$/;

/** A transaction this browser started: its hint, and the secret it is stored under. */
export type PendingTransaction = { hint: string; secret: string };

/** The transactions in the cookie, newest first. Anything else is dropped. */
export function readPending(value: string | undefined): PendingTransaction[] {
  return (value ?? '')
    .split('~')
    .map((pair) => pair.split('.'))
    .filter(
      ([hint, secret, ...rest]) =>
        HINT_PATTERN.test(hint) &&
        TOKEN_PATTERN.test(secret ?? '') &&
        !rest.length,
    )
    .slice(0, PENDING_TRANSACTIONS)
    .map(([hint, secret]) => ({ hint, secret }));
}

export function writePending(transactions: PendingTransaction[]): string {
  return transactions.map(({ hint, secret }) => `${hint}.${secret}`).join('~');
}

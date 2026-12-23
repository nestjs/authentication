import type { HandoffRequest } from '../interfaces/handoff.interface.js';

/** The client's `redirectUri` with what the sign-in ended in added (a `code` or an `error`), and its `state`. */
export function clientRedirect({ redirectUri, state }: HandoffRequest, result: { code: string } | { error: string }): string {
  const url = new URL(redirectUri);
  for (const [name, value] of Object.entries(result)) {
    url.searchParams.set(name, value);
  }
  if (state !== undefined) {
    url.searchParams.set('state', state);
  }
  return url.toString();
}

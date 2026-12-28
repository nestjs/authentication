import type { HandoffRequest } from '../interfaces/handoff.interface.js';
import { randomToken } from '../utils/crypto.util.js';

/**
 * What the transaction cookie of a login holds: a secret and, for a login made for a token client, what
 * the client asked for. The login's `state` is the hash of it all, so neither part can be changed.
 */
export function createBinding(handoff?: HandoffRequest): string {
  const secret = randomToken();
  return handoff ? `${secret}.${encodeHandoff(handoff)}` : secret;
}

/** What the client of a login asked for, from a binding whose hash is the login's `state`. */
export function handoffOf(binding: string): HandoffRequest | undefined {
  const [, encoded] = binding.split('.');
  return encoded ? (JSON.parse(Buffer.from(encoded, 'base64url').toString()) as HandoffRequest) : undefined;
}

function encodeHandoff({ redirectUri, codeChallenge, state }: HandoffRequest): string {
  return Buffer.from(JSON.stringify({ redirectUri, codeChallenge, state })).toString('base64url');
}

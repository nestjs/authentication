import { BadRequestException, Inject, Injectable, Optional } from '@nestjs/common';
import { AUTHENTICATION_MODULE_OPTIONS } from '../authentication.constants.js';
import { AuthenticationEvents } from '../events/authentication-events.service.js';
import type { AuthenticationHandoffRefusedEvent } from '../events/authentication-events.interface.js';
import type { HandoffOptions, HandoffRedirect, HandoffRequest } from '../interfaces/handoff.interface.js';
import type { JwtSignerOptions } from '../interfaces/jwt-options.interface.js';
import type { IssuedTokens, IssueTokensOptions } from '../interfaces/token.interface.js';
import { TokenService } from '../jwt/token.service.js';
import { AuthenticationStorage } from '../storage/authentication.storage.js';
import { TOKEN_PATTERN, randomToken, safeEqual, sha256 } from '../utils/crypto.util.js';
import { durationOr, hasExpired } from '../utils/duration.util.js';
import { clientRedirect } from './client-redirect.util.js';

/** A PKCE code verifier (RFC 7636 §4.1): 43 to 128 unreserved characters. */
const VERIFIER_PATTERN = /^[A-Za-z0-9._~-]{43,128}$/;
/** What `state` may hold: printable ASCII, so it travels in a URL as it was given. */
const STATE_PATTERN = /^[\x21-\x7e]{1,512}$/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]', 'localhost']);
/** Schemes a redirect must never use: they run or read something instead of opening an app. */
const REFUSED_SCHEMES = new Set(['javascript:', 'data:', 'file:', 'blob:', 'vbscript:', 'about:']);

/** Thrown inside `TokenService.issue()` when another request exchanged the code first. */
const SPENT = new Error('HandoffService: the code was exchanged by another request');

/**
 * Hands a sign-in that ended in a browser to a client that keeps tokens,
 * as native apps do OAuth (RFC 8252), with PKCE:
 *
 * 1. The client makes a `code_verifier`, and starts the sign-in with its
 *    `redirectUri` and the verifier's `S256` challenge (for a magic link:
 *    `MagicLinkService.create(email, { handoff })`; for a provider:
 *    `OidcService.start(provider, { handoff })`).
 * 2. Once the first factor is proven, `start()` (for a magic link:
 *    `MagicLinkService.handOff()`; for a provider: `OidcService.finish()`)
 *    returns the client's `redirectUri` with a one-time `code`: send the
 *    browser there.
 * 3. The client calls a route of yours that calls `exchange()` with the
 *    code, its verifier and the user's second factor, and gets tokens.
 *
 * The code alone is worth nothing: only the client that holds the verifier
 * can exchange it, so when a client started the sign-in, another app that
 * catches the redirect gets no tokens.
 *
 * PKCE does not help when someone else started it: whoever asks for a link
 * to another person's address, or gets them to open a provider's login,
 * holds the verifier, and if that person signs in, the redirect URI alone
 * decides who gets the code. So
 * `redirectUri` must be one of `handoff.redirectUris`, exactly, and what
 * you list matters: an `https:` link your app has claimed (universal links,
 * app links) reaches only your app, while a custom scheme can be
 * registered by any app on the device, and a loopback address answered by
 * any process on the machine.
 */
@Injectable()
export class HandoffService {
  private readonly options?: HandoffOptions;
  private readonly ttl: number;

  constructor(
    private readonly storage: AuthenticationStorage,
    private readonly tokens: TokenService,
    @Optional() @Inject(AUTHENTICATION_MODULE_OPTIONS) options?: { handoff?: HandoffOptions; accessToken?: JwtSignerOptions },
    private readonly events: AuthenticationEvents = new AuthenticationEvents(),
  ) {
    this.options = options?.handoff;
    this.ttl = durationOr(this.options?.ttl, '5m');
    if (!this.options) {
      return;
    }

    if (!options?.accessToken) {
      throw new TypeError('AuthenticationModule: `handoff` needs `accessToken`: a handoff ends in the tokens `TokenService` issues.');
    }
    const uris = this.options.redirectUris;
    if (!Array.isArray(uris) || uris.length === 0) {
      throw new TypeError('AuthenticationModule: `handoff.redirectUris` is required: the callback URLs of your clients, matched exactly.');
    }
    for (const uri of uris) {
      const problem = redirectUriProblem(uri);
      if (problem) {
        throw new TypeError(`AuthenticationModule: \`handoff.redirectUris\`: ${JSON.stringify(uri)} ${problem}.`);
      }
    }
  }

  /**
   * Checks what a client asked for, before a sign-in is started for it: a
   * `redirectUri` that is not listed, a `codeChallenge` that is not an
   * `S256` challenge, or a `state` that is too long or not printable ASCII
   * throws a `BadRequestException`. `start()` checks again.
   */
  check(request: HandoffRequest): void {
    const options = this.feature();
    if (typeof request?.redirectUri !== 'string' || !options.redirectUris.includes(request.redirectUri)) {
      throw new BadRequestException('Unknown redirect URI');
    }
    if (typeof request.codeChallenge !== 'string' || !TOKEN_PATTERN.test(request.codeChallenge)) {
      throw new BadRequestException('The code challenge must be an S256 challenge');
    }
    if (request.state !== undefined && (typeof request.state !== 'string' || !STATE_PATTERN.test(request.state))) {
      throw new BadRequestException('The state must be up to 512 printable ASCII characters');
    }
  }

  /**
   * The user proved a first factor: makes the one-time code, and returns
   * the client's `redirectUri` with `code` (and `state`) added. Send the
   * browser there. `method` is how the user proved who they are, for the
   * `sign-in` event of the exchange. Nothing is issued yet, and the second
   * factor is asked for at the exchange.
   */
  async start(userId: string, request: HandoffRequest, { method }: { method?: string } = {}): Promise<HandoffRedirect> {
    this.check(request);

    const code = randomToken();
    const now = this.now();
    await this.storage.handoffs.saveHandoff({
      id: sha256(code),
      userId,
      codeChallenge: request.codeChallenge,
      ...(method && { method }),
      createdAt: new Date(now),
      expiresAt: new Date(now + this.ttl),
    });

    return { redirectUri: clientRedirect(request, { code }) };
  }

  /**
   * Exchanges the code for tokens: `TokenService.issue()` for the user the
   * code was made for. The code and the second factor go in one call, and
   * the code is spent only when tokens are issued: for a user with an
   * authenticator, a call without `secondFactor` throws the
   * `AuthenticationError` whose body says `mfa_required`, as `issue()`
   * does, and the same code works again with one, until it expires.
   *
   * `null` for an unknown, used or expired code, and for a `codeVerifier`
   * that is not the one the sign-in started with: that code is gone, since
   * whoever presented it is not the client it was made for. Each refusal
   * is a `handoff-refused` event with its reason.
   */
  async exchange(
    code: string,
    codeVerifier: string,
    { secondFactor, claims }: Pick<IssueTokensOptions, 'secondFactor' | 'claims'> = {},
  ): Promise<IssuedTokens | null> {
    this.feature();
    if (typeof code !== 'string' || !TOKEN_PATTERN.test(code) || typeof codeVerifier !== 'string' || !VERIFIER_PATTERN.test(codeVerifier)) {
      return this.refuse('unknown');
    }

    const store = this.storage.handoffs;
    const id = sha256(code);
    const record = await store.getHandoff(id);
    if (!record) {
      return this.refuse('unknown');
    }
    if (hasExpired(record.expiresAt, this.now())) {
      await store.consumeHandoff(id);
      return this.refuse('expired', record.userId);
    }
    // PKCE S256: BASE64URL(SHA-256(verifier)) is the challenge the sign-in started with.
    if (!safeEqual(sha256(codeVerifier), record.codeChallenge)) {
      await store.consumeHandoff(id);
      return this.refuse('verifier', record.userId);
    }

    try {
      return await this.tokens.issue(record.userId, {
        claims,
        secondFactor,
        ...(record.method && { method: record.method }),
        // After the second factor, before the tokens: a code presented twice at once issues once.
        beforeIssue: async () => {
          if (!(await store.consumeHandoff(id))) {
            throw SPENT;
          }
        },
      });
    } catch (error) {
      if (error === SPENT) {
        return this.refuse('unknown', record.userId);
      }
      throw error;
    }
  }

  private feature(): HandoffOptions {
    if (!this.options) {
      throw new Error('HandoffService: handoffs are not enabled. Configure `handoff` in the AuthenticationModule options.');
    }
    return this.options;
  }

  /** The generic answer: which refusal it was is told only by the event. */
  private refuse(reason: AuthenticationHandoffRefusedEvent['reason'], userId?: string): null {
    this.events.emit({ type: 'handoff-refused', reason, ...(userId && { userId }) });
    return null;
  }

  private now() {
    return this.options?.now?.() ?? Date.now();
  }
}

/** What is wrong with a listed redirect URI, or `undefined`. */
function redirectUriProblem(uri: unknown): string | undefined {
  let url: URL | undefined;
  try {
    url = typeof uri === 'string' ? new URL(uri) : undefined;
  } catch {
    url = undefined;
  }
  if (!url) {
    return 'is not an absolute URL';
  }
  if (url.hash || (uri as string).includes('#')) {
    return 'must not have a fragment';
  }
  if (REFUSED_SCHEMES.has(url.protocol)) {
    return `must not use the \`${url.protocol}\` scheme`;
  }
  if (url.protocol === 'http:' && !LOOPBACK_HOSTS.has(url.hostname)) {
    return 'must use https (http is for loopback addresses only)';
  }
  return undefined;
}

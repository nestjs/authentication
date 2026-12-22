import { randomInt } from 'node:crypto';
import { Inject, Injectable, Logger, Optional } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { firstHeader } from '../utils/auth-state.util.js';
import { AuthenticationScope } from '../context/authentication-scope.service.js';
import { AuthenticationRegistry } from '../services/authentication-registry.service.js';
import { AuthenticationStorage } from '../storage/authentication.storage.js';
import { AUTHENTICATION_MODULE_OPTIONS } from '../authentication.constants.js';
import { TOKEN_PATTERN, randomToken, safeEqual, safeRedirectPath, sha256 } from '../utils/crypto.util.js';
import { durationOr, hasExpired } from '../utils/duration.util.js';
import { AuthenticationEvents } from '../events/authentication-events.service.js';
import type { AuthenticationMagicLinkRefusedEvent } from '../events/authentication-events.interface.js';
import { requireIntegerOption, requireUrlOption } from '../utils/options.util.js';
import { defaultCookieName, readCookie, serializeCookie } from '../session/cookies.util.js';
import type { IssuedSession } from '../interfaces/session.interface.js';
import { SignInService } from '../session/sign-in.service.js';
import type { CreatedMagicLink, MagicLinkAccount, MagicLinkOptions, MagicLinkRequest } from '../interfaces/magic-link.interface.js';
import { HandoffService } from '../handoff/handoff.service.js';
import type { HandoffRedirect, HandoffRequest } from '../interfaces/handoff.interface.js';
import type { MagicLinkCodeRecord } from '../interfaces/magic-link-code-store.interface.js';
import type { MagicLinkRecord } from '../interfaces/magic-link-store.interface.js';
import type { IssuedTokens, IssueTokensOptions } from '../interfaces/token.interface.js';
import { TokenService } from '../jwt/token.service.js';
import { MagicLinkError } from '../errors/magic-link.error.js';
import { MagicLinkHandler } from './magic-link.handler.js';
import { PENDING_TRANSACTIONS, readPending, writePending, type PendingTransaction } from '../utils/transaction-cookie.util.js';
import { isMailableEmail, normalizeEmail } from '../account/email.util.js';

/**
 * What the store keys a link by: the SHA-256 of its token, and of the secret
 * that binds it to a browser when it is bound (`bindToBrowser`), so the link
 * alone finds nothing.
 */
function linkId(token: string, binding: string | undefined): string {
  return sha256(binding === undefined ? token : `${token}.${binding}`);
}

/**
 * What the store keys a link for a token client by (`create()` with
 * `handoff`): its token and everything the client asked for, so the link is
 * found only by `handOff()`, with the same redirect URI, challenge and
 * state, and never by `consume()`: it cannot become a cookie session.
 */
function handoffLinkId(token: string, { redirectUri, codeChallenge, state }: HandoffRequest): string {
  return sha256(`nestjs-authentication magic-link handoff ${token} ${codeChallenge} ${JSON.stringify([redirectUri, state ?? null])}`);
}

/** Which link a browser's cookie is for: a public hint, computable from the link. */
function hintOf(token: string): string {
  return sha256(`nestjs-authentication magic-link hint ${token}`).slice(0, 12);
}

/** The id of the code sent with a link: either one finds the other, so signing in with one spends both. */
function codeIdOf(link: string): string {
  return sha256(`nestjs-authentication magic-link code of ${link}`);
}

/**
 * What a code is stored under and hashed with: the address, and the secret
 * that binds it to a browser when it is bound, so a leaked store gives
 * nothing to check six digits against.
 */
function codeMaterial(email: string, binding: string | undefined): string {
  return binding === undefined
    ? `nestjs-authentication magic-link open code ${email}`
    : `nestjs-authentication magic-link bound code ${binding} ${email}`;
}

/** `length` random digits, leading zeros kept. */
function randomCode(length: number): string {
  return randomInt(0, 10 ** length)
    .toString()
    .padStart(length, '0');
}

/** A code that checked out, and the browser's transaction it came with. */
interface FoundCode {
  record: MagicLinkCodeRecord;
  pending: PendingTransaction[];
  transaction?: PendingTransaction;
}

/** Thrown inside `TokenService.issue()` when another request spent the code first. */
const SPENT = new Error('MagicLinkService: the code was spent by another request');

/**
 * Passwordless sign-in links: 256-bit single-use tokens, stored hashed,
 * short-lived, and bound to the browser that requested them.
 *
 * Point the link at a page that POSTs the token back: mail scanners and
 * link previews follow GET links, and would burn (or use) the token.
 *
 * Like `OidcService`, the service binds each link to the browser that
 * requested it: `create()` refuses a request from another origin (another
 * site's page must not start a link here), and sets an `HttpOnly`,
 * `SameSite=Lax` cookie, `__Host-magic_link_tx`, holding a secret that no
 * link carries; the store keys the link by the token and that secret
 * together, so `consume()` finds it only with the cookie. The cookie holds
 * the secrets of the last five links the browser requested, so a "resend"
 * leaves the link before it usable there. The `__Host-`
 * prefix keeps sibling subdomains from planting one. So the link's page
 * must be on the same site as the API, as the session cookie requires
 * anyway, and a link forwarded to another browser or device, or read from
 * a log, is refused there while it stays usable where it was requested.
 * See `magicLink.bindToBrowser`.
 *
 * With `magicLink.code`, each email also carries a short code, for where a
 * link does not work: mail read on another device, a client that keeps
 * tokens, an API without a page for the link. `consumeCode()` signs a
 * browser in as `consume()` does, and `exchangeCode()` issues tokens,
 * taking the second factor in the same call. The code is stored hashed,
 * bound to the same cookie as its link, limited to `code.maxAttempts`
 * guesses, and spent together with the link: one email signs in once.
 *
 * With `handoff`, a link can end in a client that keeps tokens instead of a
 * cookie session: `create(email, { handoff })` takes the client's redirect
 * URI and PKCE challenge, and `handOff()`, called by the page the link
 * opens, returns where to send the browser, with a one-time code the client
 * exchanges through `HandoffService.exchange()`. Such a link is not bound
 * to a browser (the mail is opened wherever the customer reads it): the
 * client's PKCE verifier is what ties the sign-in to the app that asked.
 */
@Injectable()
export class MagicLinkService {
  private static readonly logger = new Logger('MagicLinkService');
  private readonly options?: MagicLinkOptions;
  private readonly ttl: number;
  private readonly bindToBrowser: boolean;
  private readonly txCookieName: string;
  private readonly code?: Required<MagicLinkCodeSettings>;

  constructor(
    private readonly storage: AuthenticationStorage,
    private readonly registry: AuthenticationRegistry,
    private readonly signIn: SignInService,
    @Optional() @Inject(AUTHENTICATION_MODULE_OPTIONS) options?: { magicLink?: MagicLinkOptions },
    private readonly scope: AuthenticationScope = new AuthenticationScope(),
    @Optional() private readonly adapterHost?: HttpAdapterHost,
    private readonly events: AuthenticationEvents = new AuthenticationEvents(),
    @Optional() private readonly tokens?: TokenService,
    @Optional() private readonly handoffs?: HandoffService,
  ) {
    this.options = options?.magicLink;
    if (this.options) {
      requireUrlOption(this.options.url, 'magicLink.url', 'the page that receives the link');
    }
    if (this.options?.code) {
      const { length, maxAttempts, maxPerEmail }: MagicLinkCodeSettings = this.options.code === true ? {} : this.options.code;
      requireIntegerOption(length, 'magicLink.code.length', { min: 6, max: 10 });
      requireIntegerOption(maxAttempts, 'magicLink.code.maxAttempts', { min: 1 });
      requireIntegerOption(maxPerEmail, 'magicLink.code.maxPerEmail', { min: 1 });
      this.code = { length: length ?? 6, maxAttempts: maxAttempts ?? 5, maxPerEmail: maxPerEmail ?? 3 };
    }
    this.ttl = durationOr(this.options?.ttl, '15m');
    this.bindToBrowser = this.options?.bindToBrowser !== false;
    this.txCookieName = defaultCookieName('magic_link_tx', this.options?.cookie);
  }

  /**
   * Creates a link and hands it to `MagicLinkHandler.send()`. The token is
   * not returned. Called from an HTTP handler, it sets the transaction
   * cookie on the response (see `bindToBrowser`); the returned `cookie` is
   * that `Set-Cookie` value, for callers outside HTTP. A request from another
   * origin than the app's own and `session.trustedOrigins` gets a
   * `ForbiddenException`, as `SignInService.signIn()` does. An `email` no
   * mail should go to (missing, blank, without `@`, over 254 characters, or
   * with whitespace or control characters) creates and sends nothing, and
   * gets the same answer, like `PasswordResetService.request()`. With
   * `magicLink.code`, the handler also gets a code, unless the address has
   * `code.maxPerEmail` of them pending already.
   *
   * With `handoff` (what a token client sent: its `redirectUri`, PKCE
   * `codeChallenge` and `state`), the link is for that client: its URL
   * carries them as `redirect_uri`, `code_challenge` and `state`, the page
   * that opens it calls `handOff()` instead of `consume()`, and it sets no
   * transaction cookie unless a code goes with it. A request the
   * `handoff` options do not allow throws a `BadRequestException`.
   */
  async create(
    email: string,
    { redirectTo, handoff }: { redirectTo?: string; handoff?: HandoffRequest } = {},
  ): Promise<CreatedMagicLink> {
    const { options, handler } = this.feature();
    if (handoff) {
      this.requireHandoffs().check(handoff);
    }
    // The cookie binds the link to this browser: another site's page must not get one set here for
    // an address its author reads (login CSRF), whatever the request asks for.
    this.signIn.refuseCrossOrigin(this.scope.exchange()?.request);

    const now = this.now();
    const expiresAt = new Date(now + this.ttl);

    const normalized = typeof email === 'string' ? normalizeEmail(email) : '';
    if (!isMailableEmail(normalized)) {
      return { expiresAt };
    }

    const token = randomToken();
    // A link for a token client opens wherever the mail is read: only its code, if any, is bound.
    const binding = this.bindToBrowser && (!handoff || this.code) ? randomToken() : undefined;
    const safe = handoff ? undefined : safeRedirectPath(redirectTo);
    const id = handoff ? handoffLinkId(token, handoff) : linkId(token, binding);
    await this.storage.magicLinks.saveMagicLink({
      id,
      email: normalized,
      createdAt: new Date(now),
      expiresAt,
      ...(safe && { redirectTo: safe }),
    });

    let code: string | undefined;
    if (this.code) {
      const candidate = randomCode(this.code.length);
      const material = codeMaterial(normalized, binding);
      const saved = await this.storage.magicLinkCodes.saveMagicLinkCode(
        {
          id: codeIdOf(id),
          key: sha256(material),
          hash: sha256(`${material} ${candidate}`),
          linkId: id,
          email: normalized,
          attempts: 0,
          createdAt: new Date(now),
          expiresAt,
        },
        this.code.maxPerEmail,
      );
      // Past the cap the mail carries the link alone: another code would be another set of guesses.
      code = saved ? candidate : undefined;
    }

    let cookie: string | undefined;
    if (binding) {
      // The links this browser requested before stay usable here, the oldest dropped past the cap.
      const hint = hintOf(token);
      const before = readPending(this.pendingCookie(this.scope.exchange()?.request)).filter((link) => link.hint !== hint);
      cookie = this.txCookie(writePending([{ hint, secret: binding }, ...before].slice(0, PENDING_TRANSACTIONS)), this.ttl / 1000);
      this.setCookie(cookie);
    }

    const url = new URL(options.url);
    url.searchParams.set('token', token);
    if (handoff) {
      url.searchParams.set('redirect_uri', handoff.redirectUri);
      url.searchParams.set('code_challenge', handoff.codeChallenge);
      if (handoff.state !== undefined) {
        url.searchParams.set('state', handoff.state);
      }
    }
    await handler.send({ email: normalized, url: url.toString(), expiresAt, ...(code && { code }) });

    return { expiresAt, ...(cookie && { cookie }) };
  }

  /**
   * Burns the token, asks `MagicLinkHandler.resolveUser()` for the user, and
   * signs them in on this browser through `SignInService`, which sets the
   * cookie. `null` for unknown, used or expired tokens and for addresses
   * the handler refuses, one answer for all of them. A link this browser
   * did not request (see `bindToBrowser`) throws {@link MagicLinkError}
   * instead, before anything is looked up or burned: the module answers it
   * with a 401 that tells the customer where to open the link. Each
   * refusal is a `magic-link-refused` event with its reason. Outside an
   * HTTP handler, pass the `request` that carries the cookie. A request from
   * another origin than the app's own and `session.trustedOrigins` gets a
   * `ForbiddenException` first, as `SignInService.signIn()` does, so the
   * link and the cookie stay as they were. When `resolveUser()` throws, the
   * link works again until it expires, and the error is rethrown.
   */
  async consume(
    token: string,
    { request }: { request?: MagicLinkRequest } = {},
  ): Promise<(IssuedSession & { redirectTo?: string }) | null> {
    const { handler } = this.feature();
    // Signing in would refuse this request at the end, after the link is spent and the cookie
    // settled: refuse it before, whatever the token is.
    this.signIn.refuseCrossOrigin(this.scope.exchange()?.request ?? request);
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
      return this.refuse('unknown');
    }

    let binding: string | undefined;
    let pending: PendingTransaction[] = [];
    let link: PendingTransaction | undefined;
    if (this.bindToBrowser) {
      pending = readPending(this.pendingCookie(request ?? this.scope.exchange()?.request));
      // The hint names a link this browser requested; anyone holding the link can compute it, so it
      // only tells a link opened elsewhere from a bad one. The secret, which no link carries, is what
      // the link is stored under: a leaked or forwarded link finds nothing without it. On a refusal
      // here the cookie stays (it holds the links this browser did request), and nothing is looked
      // up: a link was presented, not proved.
      const hint = hintOf(token);
      link = pending.find((candidate) => safeEqual(candidate.hint, hint));
      if (!link) {
        this.events.emit({ type: 'magic-link-refused', reason: 'not-this-browser' });
        throw new MagicLinkError();
      }
      binding = link.secret;
    }

    const id = linkId(token, binding);
    const record = await this.storage.magicLinks.consumeMagicLink(id);
    if (!record) {
      // Another request may hold the link and give it back: the cookie stays for that.
      return this.refuse('unknown');
    }
    const expired = hasExpired(record.expiresAt, this.now());
    // Before the code and the cookie go: a lookup that throws leaves both, with the link given back.
    const user = expired ? null : await this.accountForLink(handler, record);
    // The code sent with the link goes with it: one email signs in once.
    if (this.code) {
      await this.storage.magicLinkCodes.deleteMagicLinkCode(codeIdOf(id));
    }
    // This link is settled either way: its secret goes, and the cookie with it when it held no other.
    this.settle(pending, link);

    if (expired) {
      return this.refuse('expired', record.email);
    }
    if (!user) {
      return this.refuse('refused', record.email);
    }

    const issued = await this.signIn.signIn(user.id, { method: 'magic-link' });
    return { ...issued, redirectTo: record.redirectTo };
  }

  /**
   * Hands the sign-in of a link made for a token client (`create()` with
   * `handoff`) to that client: burns the token, asks
   * `MagicLinkHandler.resolveUser()` for the user, and returns the client's
   * redirect URI with a one-time code, where to send the browser. No session
   * is created and no cookie is set; the client gets its tokens from
   * `HandoffService.exchange()`, which is where a second factor is asked for.
   *
   * `request` is what the link's URL carries (`redirect_uri`,
   * `code_challenge`, `state`), as the page read it: the link is found only
   * with the values `create()` was given, so a page cannot send the code
   * anywhere else. `null` for unknown, used or expired tokens, for a link
   * that was not made for a handoff, and for addresses the handler refuses;
   * a `request` the `handoff` options do not allow throws a
   * `BadRequestException`, before the token is looked at.
   */
  async handOff(token: string, request: HandoffRequest): Promise<HandoffRedirect | null> {
    const { handler } = this.feature();
    const handoffs = this.requireHandoffs();
    handoffs.check(request);
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token)) {
      return this.refuse('unknown');
    }

    const id = handoffLinkId(token, request);
    const record = await this.storage.magicLinks.consumeMagicLink(id);
    const expired = !!record && hasExpired(record.expiresAt, this.now());
    const user = record && !expired ? await this.accountForLink(handler, record) : null;
    if (record && this.code) {
      await this.storage.magicLinkCodes.deleteMagicLinkCode(codeIdOf(id));
    }
    if (!record) {
      return this.refuse('unknown');
    }
    if (expired) {
      return this.refuse('expired', record.email);
    }
    if (!user) {
      return this.refuse('refused', record.email);
    }

    return handoffs.start(user.id, request, { method: 'magic-link' });
  }

  /**
   * Signs this browser in with the code from the email (`magicLink.code`),
   * as `consume()` does with the link: same answers, same events, and the
   * link of that email is spent with it. `email` is the address the
   * customer asked with, and `code` what they typed (spaces and hyphens are
   * ignored). `null` for a wrong code, one that used up its guesses, an
   * address with no code pending, and an address the handler refuses. With
   * `bindToBrowser` on, a browser that holds no transaction cookie gets a
   * {@link MagicLinkError}, before anything is looked up or counted.
   *
   * Every well-formed guess counts against `code.maxAttempts`, whoever
   * makes it. A customer with an authenticator gets a pending session, as
   * after a link.
   */
  async consumeCode(
    email: string,
    code: string,
    { request }: { request?: MagicLinkRequest } = {},
  ): Promise<(IssuedSession & { redirectTo?: string }) | null> {
    const { handler } = this.feature();
    this.signIn.refuseCrossOrigin(this.scope.exchange()?.request ?? request);
    const found = await this.findCode(email, code, request);
    if (!found) {
      return null;
    }

    // Whoever takes the link, by its token or by its code, is the one sign-in the email is good for.
    const link = await this.storage.magicLinks.consumeMagicLink(found.record.linkId);
    if (!link) {
      // As in consume(): the request that holds the link may give it back, so the code and the cookie stay.
      return this.refuse('unknown', found.record.email);
    }
    const user = await this.accountForLink(handler, link);
    await this.forget(found);
    if (!user) {
      return this.refuse('refused', found.record.email);
    }

    const issued = await this.signIn.signIn(user.id, { method: 'email-code' });
    return { ...issued, redirectTo: link.redirectTo };
  }

  /**
   * Issues tokens for the code from the email (`magicLink.code`), for a
   * client that keeps no cookie session: `TokenService.issue()` with the
   * code as the first factor. The code and the second factor go in one
   * call, and the code is spent only when tokens are issued: for a customer
   * with an authenticator, a call without `secondFactor` throws the
   * `AuthenticationError` whose body says `mfa_required`, as `issue()`
   * does, and the same code works again with one. Each call still counts
   * as a guess (`code.maxAttempts`).
   *
   * `null` for what `consumeCode()` answers `null` to. With `bindToBrowser`
   * on, the client sends back the transaction cookie `create()` set (pass
   * the `request` outside an HTTP handler), or gets a {@link MagicLinkError}.
   */
  async exchangeCode(
    email: string,
    code: string,
    { request, secondFactor, claims }: { request?: MagicLinkRequest } & Pick<IssueTokensOptions, 'secondFactor' | 'claims'> = {},
  ): Promise<IssuedTokens | null> {
    const { handler } = this.feature();
    if (!this.tokens) {
      throw new Error('MagicLinkService.exchangeCode(): no TokenService to issue the tokens with');
    }
    const found = await this.findCode(email, code, request);
    if (!found) {
      return null;
    }
    const user = await this.accountFor(handler, found.record.email);
    if (!user) {
      return this.refuse('refused', found.record.email);
    }

    try {
      return await this.tokens.issue(user.id, {
        claims,
        secondFactor,
        method: 'email-code',
        // After the second factor, before the tokens: a code presented twice at once issues once.
        beforeIssue: async () => {
          if (!(await this.spend(found))) {
            throw SPENT;
          }
        },
      });
    } catch (error) {
      if (error === SPENT) {
        return this.refuse('unknown', found.record.email);
      }
      throw error;
    }
  }

  /**
   * Counts a guess against every code the address has pending here, then
   * checks it: `null` (after the refusal event) unless one of them matches.
   * Counting first is what stops a burst of parallel guesses.
   */
  private async findCode(email: unknown, code: unknown, request: MagicLinkRequest | undefined): Promise<FoundCode | null> {
    if (!this.code) {
      throw new Error('MagicLinkService: codes are not enabled. Set `magicLink.code` in the AuthenticationModule options.');
    }
    const normalized = typeof email === 'string' ? normalizeEmail(email) : '';
    const digits = typeof code === 'string' ? code.replace(/[\s-]/g, '') : '';
    // Not a guess: nothing a code could be, so nothing is counted.
    if (!isMailableEmail(normalized) || digits.length !== this.code.length || !/^\d+$/.test(digits)) {
      return this.refuse('unknown');
    }

    let pending: PendingTransaction[] = [];
    let bindings: (string | undefined)[] = [undefined];
    if (this.bindToBrowser) {
      pending = readPending(this.pendingCookie(request ?? this.scope.exchange()?.request));
      if (!pending.length) {
        this.events.emit({ type: 'magic-link-refused', reason: 'not-this-browser' });
        throw new MagicLinkError('Enter the code in the browser or app you requested it from, or request a new one here');
      }
      // The cookie doesn't say which of its secrets goes with this address: the store does.
      bindings = pending.map((transaction) => transaction.secret);
    }

    const now = this.now();
    let found: FoundCode | undefined;
    let seen = 0;
    let live = 0;
    let open = 0;
    for (const binding of bindings) {
      const material = codeMaterial(normalized, binding);
      const hash = sha256(`${material} ${digits}`);
      for (const record of await this.storage.magicLinkCodes.attemptMagicLinkCodes(sha256(material))) {
        seen++;
        if (hasExpired(record.expiresAt, now)) {
          continue;
        }
        live++;
        if (record.attempts > this.code.maxAttempts) {
          continue;
        }
        open++;
        if (safeEqual(record.hash, hash)) {
          found ??= { record, pending, transaction: pending.find((transaction) => transaction.secret === binding) };
        }
      }
    }

    if (found) {
      return found;
    }
    if (!seen) {
      return this.refuse('unknown');
    }
    return this.refuse(!live ? 'expired' : !open ? 'locked' : 'code', normalized);
  }

  /**
   * Takes the link the code was sent with, which is what makes one email
   * sign in once, then drops the code and its secret from the cookie.
   * `undefined` when the link was gone already: used, by its token or by
   * this code in another request.
   */
  private async spend(found: FoundCode): Promise<MagicLinkRecord | undefined> {
    const link = await this.storage.magicLinks.consumeMagicLink(found.record.linkId);
    if (link) {
      await this.forget(found);
    }
    return link;
  }

  /** Drops a code whose link was taken, and its secret from the cookie. */
  private async forget({ record, pending, transaction }: FoundCode): Promise<void> {
    await this.storage.magicLinkCodes.deleteMagicLinkCode(record.id);
    if (transaction) {
      this.settle(pending, transaction);
    }
  }

  /** Drops a transaction's secret from the cookie, and the cookie with it when it held no other. */
  private settle(pending: PendingTransaction[], transaction: PendingTransaction | undefined): void {
    const rest = writePending(pending.filter((candidate) => candidate !== transaction));
    this.setCookie(this.txCookie(rest, rest ? this.ttl / 1000 : 0));
  }

  /**
   * {@link accountFor} the address of a link just consumed. When the lookup throws, the link is
   * given back, so the customer can open it again rather than ask for another email.
   */
  private async accountForLink(handler: MagicLinkHandler, record: MagicLinkRecord): Promise<MagicLinkAccount | null> {
    try {
      return await this.accountFor(handler, record.email);
    } catch (error) {
      try {
        await this.storage.magicLinks.saveMagicLink(record);
      } catch (saveError) {
        MagicLinkService.logger.error('Could not give back a magic link', saveError instanceof Error ? saveError.stack : saveError);
        // Its code is no use without it, and would count against `maxPerEmail` until it expires.
        if (this.code) {
          await this.storage.magicLinkCodes.deleteMagicLinkCode(codeIdOf(record.id)).catch(() => undefined);
        }
      }
      throw error;
    }
  }

  /**
   * The account the handler has for the address, or `null` when it refuses,
   * or returns an account with another address: a link or code proved the
   * address it was sent to, and signs in only the account whose address
   * that is. A lookup that folds accents or ignores dots would otherwise
   * hand `victim@exämple.com`'s mailbox the account of `victim@example.com`.
   */
  private async accountFor(handler: MagicLinkHandler, email: string): Promise<MagicLinkAccount | null> {
    const user = await handler.resolveUser(email);
    if (!user) {
      return null;
    }
    if (typeof user.email !== 'string') {
      throw new TypeError(
        'MagicLinkHandler.resolveUser() must return the account’s stored `email` with its `id`: the link signs in ' +
          'only the account whose address it was sent to.',
      );
    }
    return normalizeEmail(user.email) === email ? user : null;
  }

  private requireHandoffs(): HandoffService {
    if (!this.handoffs) {
      throw new Error('MagicLinkService: no HandoffService to hand the sign-in to a token client with');
    }
    return this.handoffs;
  }

  /** The options and the handler; the module refuses to start with one and not the other. */
  private feature(): { options: MagicLinkOptions; handler: MagicLinkHandler } {
    const handler = this.registry.handler('magicLink');
    if (!this.options || !handler) {
      throw new Error(
        'MagicLinkService: magic links are not enabled. Configure `magicLink` in the AuthenticationModule options, and ' +
          "register a MagicLinkHandler: `registry.registerHandler('magicLink', this)`.",
      );
    }
    return { options: this.options, handler };
  }

  /** The generic answer: which refusal it was is told only by the event. */
  private refuse(reason: Exclude<AuthenticationMagicLinkRefusedEvent['reason'], 'not-this-browser'>, email?: string): null {
    this.events.emit({ type: 'magic-link-refused', reason, ...(email && { email }) });
    return null;
  }

  private pendingCookie(request: MagicLinkRequest | undefined): string | undefined {
    return readCookie(firstHeader(request?.headers, 'cookie'), this.txCookieName);
  }

  private txCookie(value: string, maxAge: number): string {
    return serializeCookie(this.txCookieName, value, { ...this.options?.cookie, sameSite: 'lax', maxAge });
  }

  private setCookie(cookie: string) {
    if (!this.bindToBrowser) {
      return;
    }
    const response = this.scope.exchange()?.response;
    if (response) {
      this.adapterHost?.httpAdapter?.appendHeader(response, 'Set-Cookie', cookie);
    }
  }

  private now() {
    return this.options?.now?.() ?? Date.now();
  }
}

type MagicLinkCodeSettings = Exclude<MagicLinkOptions['code'], boolean | undefined>;

import { Inject, Injectable, Logger, Optional, type OnModuleDestroy } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { AuthenticationScope } from '../context/authentication-scope.service.js';
import { AuthenticationRegistry } from '../services/authentication-registry.service.js';
import { AuthenticationStorage } from '../storage/authentication.storage.js';
import { AUTHENTICATION_MODULE_OPTIONS } from '../authentication.constants.js';
import { TOKEN_PATTERN, randomToken, safeEqual, sha256 } from '../utils/crypto.util.js';
import { durationOr, hasExpired } from '../utils/duration.util.js';
import { AuthenticationEvents } from '../events/authentication-events.service.js';
import { requireUrlOption } from '../utils/options.util.js';
import { TokenService } from '../jwt/token.service.js';
import { PasswordHasher, isHashablePassword } from '../services/password-hasher.service.js';
import { SessionService } from '../session/session.service.js';
import { SignInService } from '../session/sign-in.service.js';
import type {
  PasswordResetAccount,
  PasswordResetOptions,
  ResetPasswordOptions,
  ResetPasswordWithCodeOptions,
  PasswordResetResult,
} from '../interfaces/password-reset.interface.js';
import type { EmailTokenRecord } from '../interfaces/email-token-store.interface.js';
import type { MagicLinkRequest } from '../interfaces/magic-link.interface.js';
import type { MagicLinkCodeRecord } from '../interfaces/magic-link-code-store.interface.js';
import { PasswordResetError } from '../errors/password-reset.error.js';
import type { AuthenticationPasswordResetRefusedEvent } from '../events/authentication-events.interface.js';
import { codeDigits, emailCodeSettings, randomCode, type EmailCodeSettings } from '../utils/email-code.util.js';
import { firstHeader } from '../utils/auth-state.util.js';
import { defaultCookieName, readCookie, serializeCookie } from '../session/cookies.util.js';
import { PENDING_TRANSACTIONS, readPending, writePending, type PendingTransaction } from '../utils/transaction-cookie.util.js';
import { isMailableEmail, normalizeEmail } from './email.util.js';
import { PasswordResetHandler } from './password-reset.handler.js';

/**
 * "Forgot your password?": reset links that are 256-bit single-use tokens,
 * stored hashed, short-lived, and bound to the address they were sent to and
 * to the password they replace.
 *
 * - `request(email)` answers the same way, at once, whether or not the
 *   address has an account: finding the account, storing the token and
 *   sending the link happen after it returned, so neither the answer nor
 *   its timing reveals which addresses are registered. The link goes to the
 *   address the account has stored, never to the one typed in the form.
 * - `reset(token, password)` burns the token, stores the new password's
 *   hash, invalidates the user's other reset links, and ends every session
 *   and refresh-token family of the user (whoever knew the old password is
 *   signed out). It also marks the address verified when email
 *   verification is configured: the link proved it. Passkeys stay, the
 *   owner's along with any that someone else added, and API keys live in
 *   your own table: review or revoke those yourself, on the
 *   `password-reset` event.
 *
 * Point the link at a page that asks for the new password and POSTs it with
 * the token: mail scanners and link previews follow GET links.
 *
 * With `passwordReset.code`, each email also carries a short code, for where
 * a link does not work: mail read on another device, a mobile app with no
 * page for the link, an API without a web page. `resetWithCode(email, code,
 * password)` does what `reset()` does. The code is stored hashed, bound to
 * the browser or client that asked (`bindToBrowser`), limited to
 * `code.maxAttempts` guesses, and spent together with the link: one email
 * resets once.
 */
@Injectable()
export class PasswordResetService implements OnModuleDestroy {
  private static readonly logger = new Logger('PasswordResetService');
  private readonly options?: PasswordResetOptions;
  private readonly ttl: number;
  private readonly code?: EmailCodeSettings;
  private readonly bindToBrowser: boolean;
  private readonly txCookieName: string;
  private readonly inFlight = new Set<Promise<void>>();

  constructor(
    private readonly storage: AuthenticationStorage,
    private readonly registry: AuthenticationRegistry,
    private readonly hasher: PasswordHasher,
    private readonly sessions: SessionService,
    private readonly tokens: TokenService,
    private readonly signInService: SignInService,
    @Optional() @Inject(AUTHENTICATION_MODULE_OPTIONS) options?: { passwordReset?: PasswordResetOptions },
    private readonly events: AuthenticationEvents = new AuthenticationEvents(),
    private readonly scope: AuthenticationScope = new AuthenticationScope(),
    @Optional() private readonly adapterHost?: HttpAdapterHost,
  ) {
    this.options = options?.passwordReset;
    if (this.options) {
      requireUrlOption(this.options.url, 'passwordReset.url', 'the page that receives the link');
    }
    this.ttl = durationOr(this.options?.ttl, '1h');
    this.code = emailCodeSettings(this.options?.code, 'passwordReset.code');
    this.bindToBrowser = this.options?.bindToBrowser !== false;
    this.txCookieName = defaultCookieName('password_reset_tx', this.options?.cookie);
  }

  /**
   * Starts a reset for `email`, if it belongs to an account: the link goes
   * to `PasswordResetHandler.send()`. Returns at once, before the account is
   * looked up, so the caller answers every address the same way and in the
   * same time. Failures are logged, not thrown. On shutdown, the module waits
   * for the requests in flight.
   *
   * With `passwordReset.code` and `bindToBrowser` (the default), it also sets
   * the transaction cookie that `resetWithCode()` finds the code with, for
   * every address it would send to, whether or not the address has an
   * account: called from an HTTP handler, on the response. Called where there
   * is no response to set it on (a WebSocket, an MCP tool, a queued job), the
   * mail carries the link alone, and a warning says so: a code bound to a
   * secret no client holds could never be used. With the code bound, a
   * request from another origin than the app's own and
   * `session.trustedOrigins` gets a `ForbiddenException` first, whatever the
   * address, as `SignInService.signIn()` does: another site's page must not
   * fill this browser's cookie.
   */
  request(email: string): void {
    this.feature();
    const binds = !!this.code && this.bindToBrowser;
    if (binds) {
      // Another site's page must not fill this browser's cookie with its resets: each would push the
      // secret of an older one out. Refused whatever the address, so the refusal tells nothing.
      this.signInService.refuseCrossOrigin(this.scope.exchange()?.request);
    }
    const requested = typeof email === 'string' ? normalizeEmail(email) : '';
    if (!isMailableEmail(requested)) {
      return;
    }
    // Before the lookup, and for every address: the cookie must not tell which ones have an account.
    // `null`: no response to set it on, so no code can be bound, and the mail carries the link alone.
    const binding = binds ? this.bind() : undefined;

    // The lookup runs once the caller has answered: even a handler that works synchronously
    // cannot make the answer, or its timing, depend on the account.
    const work = new Promise<void>((resolve) => setImmediate(resolve))
      .then(() => this.issue(requested, binding))
      .catch((error: unknown) =>
        PasswordResetService.logger.error('A password reset request failed', error instanceof Error ? error.stack : error),
      );
    this.inFlight.add(work);
    void work.finally(() => this.inFlight.delete(work));
  }

  /**
   * Sets a new password with a reset token. `null` (and nothing changed)
   * for an unknown, used or expired token, and for one whose account
   * changed its address or password since the link was sent. `null` too,
   * before the token is looked up (so the link still works), for a password
   * `PasswordHasher` refuses: not a string, empty, or over 4 KiB, also when
   * the handler hashes it with `hashPassword()`. Check your own password
   * rules before calling it. With `signIn`, a request from
   * another origin than the app's own and `session.trustedOrigins` gets a
   * `ForbiddenException` first, as `SignInService.signIn()` does, so the link
   * and the password stay as they were. Without `signIn`, the origin is not
   * checked. When a step throws before the new password is stored (the
   * lookup, `validateNewPassword()`, the hash, ending sign-ins,
   * `updatePassword()`), the link works again until it expires, and the
   * error is rethrown.
   */
  async reset(token: string, password: string, { signIn = false }: ResetPasswordOptions = {}): Promise<PasswordResetResult | null> {
    const { handler } = this.feature();
    // Signing in would refuse this request at the end, after the link is spent and the password
    // changed: refuse it before, whatever the token is.
    if (signIn) {
      this.signInService.refuseCrossOrigin(this.scope.exchange()?.request);
    }
    if (typeof token !== 'string' || !TOKEN_PATTERN.test(token) || !isHashablePassword(password)) {
      return null;
    }

    const record = await this.storage.emailTokens.consumeEmailToken(sha256(token), 'password-reset');
    if (!record || hasExpired(record.expiresAt, this.now())) {
      return null;
    }
    let account: PasswordResetAccount | null;
    try {
      account = await this.setPassword(handler, record, password);
    } catch (error) {
      // A step failed before the new password was stored, as far as this request can tell: give the
      // link back, so the customer can try it again rather than ask for another email. Safe even if
      // updatePassword() stored the hash and then threw: the link is bound to the fingerprint of the
      // password it replaces, so once that changed, it sets nothing.
      await this.storage.emailTokens.saveEmailToken(record).catch((saveError: unknown) =>
        PasswordResetService.logger.error('Could not give back a password reset link', saveError instanceof Error ? saveError.stack : saveError),
      );
      throw error;
    }
    if (!account) {
      return null;
    }
    return this.complete(account, record, signIn);
  }

  /**
   * Sets a new password with the code from the email (`passwordReset.code`),
   * as `reset()` does with the link: the same checks, the same answers, and
   * the link of that email is spent with it. `email` is the address the
   * customer asked with (the code is kept under it, while the mail goes to
   * the address the account has stored), and `code` what they typed (spaces
   * and hyphens are ignored). `null` for a wrong code, one that used up its guesses, an
   * address with no code pending, and for whatever `reset()` answers `null`
   * to. With `bindToBrowser` on, a browser or client that holds no
   * transaction cookie gets a {@link PasswordResetError}, before anything is
   * looked up or counted; outside an HTTP handler, pass the `request` that
   * carries the cookie. Each refusal is a `password-reset-refused` event
   * with its reason.
   *
   * Every well-formed guess counts against `code.maxAttempts`, whoever makes
   * it, except one whose new password is refused afterwards
   * (`validateNewPassword()`, or any other step before the password is
   * stored): the code was right, so the link stays usable, as with
   * `reset()`, and the guess is taken back from every code it was counted
   * on. A password `PasswordHasher` refuses is `null` before the code is
   * looked at, and costs no guess either.
   */
  async resetWithCode(
    email: string,
    code: string,
    password: string,
    { signIn = false, request }: ResetPasswordWithCodeOptions = {},
  ): Promise<PasswordResetResult | null> {
    const { handler } = this.feature();
    if (!this.code) {
      throw new Error('PasswordResetService: codes are not enabled. Set `passwordReset.code` in the AuthenticationModule options.');
    }
    if (signIn) {
      this.signInService.refuseCrossOrigin(this.scope.exchange()?.request ?? request);
    }
    if (!isHashablePassword(password)) {
      return null;
    }
    const found = await this.findCode(this.code, email, code, request);
    if (!found) {
      return null;
    }

    // Whoever takes the link, by its token or by its code, is the one reset the email is good for.
    // The code stays until the password is stored: a step that fails gives the link back, and the
    // code is then still there for it.
    const record = await this.storage.emailTokens.consumeEmailToken(found.record.linkId, 'password-reset');
    if (!record) {
      // The request that took the link may still fail and give it back: the code and the cookie stay for that.
      return this.refuse('unknown', found.record.email);
    }
    if (hasExpired(record.expiresAt, this.now())) {
      await this.settle(found);
      return this.refuse('expired', found.record.email);
    }
    let account: PasswordResetAccount | null;
    try {
      account = await this.setPassword(handler, record, password);
    } catch (error) {
      // The code was right: the link goes back, and the guess is taken back, so the customer can pick
      // another password with the same email.
      await this.giveBack(record, found.counted);
      throw error;
    }
    await this.settle(found);
    if (!account) {
      return this.refuse('refused', found.record.email);
    }
    return this.complete(account, record, signIn);
  }

  async onModuleDestroy() {
    await Promise.all(this.inFlight);
  }

  private async issue(requested: string, binding: string | null | undefined): Promise<void> {
    const { options, handler } = this.feature();
    const found = await handler.findUser(requested);
    if (!found) {
      this.events.emit({ type: 'password-reset-requested', email: requested });
      return;
    }
    const account = checked(found);

    const token = randomToken();
    const id = sha256(token);
    const now = this.now();
    const expiresAt = new Date(now + this.ttl);
    await this.storage.emailTokens.saveEmailToken({
      id,
      purpose: 'password-reset',
      userId: account.id,
      email: account.email,
      fingerprint: fingerprint(account.passwordHash),
      createdAt: new Date(now),
      expiresAt,
    });
    this.events.emit({ type: 'password-reset-requested', email: requested, userId: account.id });

    // To the address the account has stored, never to the one typed: a lookup that ignores accents
    // or dots would otherwise mail `victim@example.com`'s link to whoever typed `victim@exämple.com`.
    // `null`: no client could hold the code's secret, so no code.
    const code = this.code && binding !== null ? await this.saveCode(this.code, id, requested, account.email, binding, now, expiresAt) : undefined;

    const url = new URL(options.url);
    url.searchParams.set('token', token);
    await handler.send({ userId: account.id, email: account.email, url: url.toString(), expiresAt, ...(code && { code }) });
  }

  /**
   * Stores a code for the link `linkId` and returns it; `undefined` past
   * `code.maxPerEmail`, when the mail carries the link alone: another code
   * would be another set of guesses. The code is found by the address the
   * customer asked with (`requested`), which is what they type it with, and
   * capped by the address the account has stored: asking with another
   * spelling of an address (a lookup may ignore dots or accents) gets no more
   * codes for the account.
   */
  private async saveCode(
    settings: EmailCodeSettings,
    linkId: string,
    requested: string,
    stored: string,
    binding: string | undefined,
    now: number,
    expiresAt: Date,
  ): Promise<string | undefined> {
    const candidate = randomCode(settings.length);
    const address = normalizeEmail(stored);
    const material = codeMaterial(requested, binding);
    const saved = await this.storage.magicLinkCodes.saveMagicLinkCode(
      {
        id: codeIdOf(linkId),
        key: sha256(material),
        hash: sha256(`${material} ${candidate}`),
        linkId,
        purpose: 'password-reset',
        email: address,
        attempts: 0,
        createdAt: new Date(now),
        expiresAt,
      },
      settings.maxPerEmail,
    );
    return saved ? candidate : undefined;
  }

  /**
   * Counts a guess against every reset code the address has pending here,
   * then checks it: `null` unless one of them matches. Counting first is
   * what stops a burst of parallel guesses.
   */
  private async findCode(
    settings: EmailCodeSettings,
    email: unknown,
    code: unknown,
    request: MagicLinkRequest | undefined,
  ): Promise<FoundCode | null> {
    const normalized = typeof email === 'string' ? normalizeEmail(email) : '';
    const digits = codeDigits(code, settings.length);
    // Not a guess: nothing a code could be, so nothing is counted.
    if (!isMailableEmail(normalized) || !digits) {
      return this.refuse('unknown');
    }

    let pending: PendingTransaction[] = [];
    let bindings: (string | undefined)[] = [undefined];
    if (this.bindToBrowser) {
      pending = readPending(this.pendingCookie(request ?? this.scope.exchange()?.request));
      if (!pending.length) {
        this.events.emit({ type: 'password-reset-refused', reason: 'not-this-browser' });
        throw new PasswordResetError();
      }
      // The cookie doesn't say which of its secrets goes with this address: the store does.
      bindings = pending.map((transaction) => transaction.secret);
    }

    const now = this.now();
    let found: Omit<FoundCode, 'counted'> | undefined;
    const counted: MagicLinkCodeRecord[] = [];
    let seen = 0;
    let open = 0;
    for (const binding of bindings) {
      const material = codeMaterial(normalized, binding);
      const hash = sha256(`${material} ${digits}`);
      for (const record of await this.storage.magicLinkCodes.attemptMagicLinkCodes(sha256(material))) {
        seen++;
        if (hasExpired(record.expiresAt, now)) {
          continue;
        }
        counted.push(record);
        if (record.attempts > settings.maxAttempts) {
          continue;
        }
        open++;
        if (safeEqual(record.hash, hash)) {
          found ??= { record, pending, transaction: pending.find((transaction) => transaction.secret === binding) };
        }
      }
    }

    if (found) {
      return { ...found, counted };
    }
    if (!seen) {
      return this.refuse('unknown');
    }
    return this.refuse(!counted.length ? 'expired' : !open ? 'locked' : 'code', normalized);
  }

  /** What a successful reset does after the new password is stored, by link or by code. */
  private async complete(account: PasswordResetAccount, record: EmailTokenRecord, signIn: boolean): Promise<PasswordResetResult> {
    await this.storage.emailTokens.deleteUserEmailTokens(account.id, 'password-reset');
    if (this.code) {
      // The code sent with the link goes with it: one email resets once.
      await this.storage.magicLinkCodes.deleteMagicLinkCode(codeIdOf(record.id));
    }
    await this.revokeSignIns(account.id);
    // The link reached the address, and the password is the owner's now.
    await this.registry.handler('emailVerification')?.markVerified(account.id, account.email);
    this.events.emit({ type: 'password-reset', userId: account.id });

    const signedIn = signIn ? await this.signInService.signIn(account.id, { method: 'password-reset' }) : undefined;
    return { userId: account.id, ...(signedIn && { signedIn }) };
  }

  /**
   * Saves back the link a failed step took, and takes the guess back from
   * every code it was counted on: each is saved again with one attempt fewer
   * (there is no atomic decrement in the store contract), under no cap, since
   * it keeps the place it had. A guess another request counted on the same
   * code in between is taken back with it.
   */
  private async giveBack(record: EmailTokenRecord, counted: MagicLinkCodeRecord[]) {
    const log = (what: string) => (error: unknown) =>
      PasswordResetService.logger.error(`Could not give back a password reset ${what}`, error instanceof Error ? error.stack : error);
    await this.storage.emailTokens.saveEmailToken(record).catch(log('link'));
    for (const code of counted) {
      await this.storage.magicLinkCodes
        .deleteMagicLinkCode(code.id)
        .then(() => this.storage.magicLinkCodes.saveMagicLinkCode({ ...code, attempts: Math.max(0, code.attempts - 1) }, Number.MAX_SAFE_INTEGER))
        .catch(log('code'));
    }
  }

  /**
   * A code whose link was taken with it is settled, whatever came of it: it
   * goes, and so does its secret from this browser's cookie.
   */
  private async settle({ record, pending, transaction }: FoundCode) {
    await this.storage.magicLinkCodes.deleteMagicLinkCode(record.id);
    if (transaction) {
      const rest = writePending(pending.filter((candidate) => candidate !== transaction));
      this.setCookie(this.txCookie(rest, rest ? this.ttl / 1000 : 0));
    }
  }

  /** The generic answer: which refusal it was is told only by the event. */
  private refuse(reason: Exclude<AuthenticationPasswordResetRefusedEvent['reason'], 'not-this-browser'>, email?: string): null {
    this.events.emit({ type: 'password-reset-refused', reason, ...(email && { email }) });
    return null;
  }

  /**
   * Adds a new secret to this browser's transaction cookie, keeping the
   * secrets of the last few resets it requested, and returns it.
   */
  private bind(): string | null {
    const exchange = this.scope.exchange();
    if (!exchange?.response || !this.adapterHost?.httpAdapter) {
      PasswordResetService.logger.warn(
        'PasswordResetService.request() was called with no HTTP response to set the transaction cookie on, so the ' +
          'email carries the link alone. Call it from an HTTP handler, or set `passwordReset.bindToBrowser: false`.',
      );
      return null;
    }
    const binding = randomToken();
    const before = readPending(this.pendingCookie(exchange.request));
    const pending = [{ hint: hintOf(binding), secret: binding }, ...before].slice(0, PENDING_TRANSACTIONS);
    this.setCookie(this.txCookie(writePending(pending), this.ttl / 1000));
    return binding;
  }

  private pendingCookie(request: MagicLinkRequest | undefined): string | undefined {
    return readCookie(firstHeader(request?.headers, 'cookie'), this.txCookieName);
  }

  private txCookie(value: string, maxAge: number): string {
    return serializeCookie(this.txCookieName, value, { ...this.options?.cookie, sameSite: 'lax', maxAge });
  }

  private setCookie(cookie: string) {
    const response = this.scope.exchange()?.response;
    if (response) {
      this.adapterHost?.httpAdapter?.appendHeader(response, 'Set-Cookie', cookie);
    }
  }

  /**
   * Checks the link's account and stores the new password's hash. `null` for an account that is gone
   * or changed its address or password since the link was sent.
   */
  private async setPassword(handler: PasswordResetHandler, record: EmailTokenRecord, password: string): Promise<PasswordResetAccount | null> {
    const found = await handler.findUser(normalizeEmail(record.email));
    const account = found && checked(found);
    if (
      !account ||
      account.id !== record.userId ||
      account.email !== record.email ||
      !safeEqual(fingerprint(account.passwordHash), record.fingerprint ?? '')
    ) {
      return null;
    }

    await handler.validateNewPassword?.(account, password);
    const passwordHash = await this.hash(handler, password);
    // Sign-ins end before the new password is stored, so a store that fails leaves the old password
    // without its sessions rather than the new one next to them; and again after, for any sign-in
    // that started in between.
    await this.revokeSignIns(account.id);
    await handler.updatePassword(account.id, passwordHash);
    return account;
  }

  /** The new password's hash: from the handler's `hashPassword()` when it has one, else from `PasswordHasher`. */
  private async hash(handler: PasswordResetHandler, password: string): Promise<string> {
    if (!handler.hashPassword) {
      return this.hasher.hash(password);
    }
    const passwordHash: unknown = await handler.hashPassword(password);
    if (typeof passwordHash !== 'string' || passwordHash === '') {
      throw new TypeError("PasswordResetHandler.hashPassword() must return the new password's hash, a non-empty string.");
    }
    return passwordHash;
  }

  /** Ends every session and refresh-token family (with refresh tokens on) of the user. */
  private async revokeSignIns(userId: string) {
    await this.sessions.revokeAll(userId);
    await this.tokens.revokeAll(userId);
  }

  /** The options and the handler; the module refuses to start with one and not the other. */
  private feature(): { options: PasswordResetOptions; handler: PasswordResetHandler } {
    const handler = this.registry.handler('passwordReset');
    if (!this.options || !handler) {
      throw new Error(
        'PasswordResetService: password reset is not enabled. Configure `passwordReset` in the AuthenticationModule ' +
          "options, and register a PasswordResetHandler: `registry.registerHandler('passwordReset', this)`.",
      );
    }
    return { options: this.options, handler };
  }

  private now() {
    return this.options?.now?.() ?? Date.now();
  }
}

/**
 * The account `findUser()` returned, with what a link is bound to: the
 * address it goes to, and the password hash it replaces. A query that leaves
 * either out would send links to the typed address, or keep them working
 * after a password change.
 */
function checked(account: PasswordResetAccount): PasswordResetAccount {
  if (typeof account.email !== 'string' || account.email.trim() === '') {
    throw new TypeError(
      'PasswordResetHandler.findUser() must return the account’s stored `email`: the link goes there, never to the ' +
        'address typed in the form.',
    );
  }
  if (account.passwordHash === undefined) {
    throw new TypeError(
      'PasswordResetHandler.findUser() must return `passwordHash` (`null` for an account without a password): a link ' +
        'works only while it is unchanged. Does the query leave the column out (TypeORM `select: false`)?',
    );
  }
  return account;
}

/** What a reset link remembers of the password it replaces. */
function fingerprint(passwordHash: string | null): string {
  return sha256(`nestjs-authentication password-reset v1 ${passwordHash ?? ''}`);
}

/** A code that checked out, and the browser's transaction it came with. */
interface FoundCode {
  record: MagicLinkCodeRecord;
  pending: PendingTransaction[];
  transaction?: PendingTransaction;
  /** The live codes this guess was counted on: a guess taken back is taken from each. */
  counted: MagicLinkCodeRecord[];
}

/** The id of the code sent with a reset link: either one finds the other, so a reset with one spends both. */
function codeIdOf(linkId: string): string {
  return sha256(`nestjs-authentication password-reset code of ${linkId}`);
}

/**
 * What a code is stored under and hashed with: the address, and the secret
 * that binds it to a browser when it is bound, so a leaked store gives
 * nothing to check six digits against. Apart from sign-in codes, so neither
 * kind finds the other.
 */
function codeMaterial(email: string, binding: string | undefined): string {
  return binding === undefined
    ? `nestjs-authentication password-reset open code ${email}`
    : `nestjs-authentication password-reset bound code ${binding} ${email}`;
}

/** Names a transaction in the cookie. Public: the secret next to it is what the store keys the code by. */
function hintOf(binding: string): string {
  return sha256(`nestjs-authentication password-reset hint ${binding}`).slice(0, 12);
}

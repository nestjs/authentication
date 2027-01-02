import { Inject, Injectable, Optional } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { createHash } from 'node:crypto';
import { AUTHENTICATION_MODULE_OPTIONS } from '../authentication.constants.js';
import { PasskeyError } from '../errors/passkey.error.js';
import type {
  PasskeyChallengeRecord,
  PasskeyRecord,
} from '../interfaces/passkey-store.interface.js';
import type {
  PasskeyAuthenticationOptions,
  PasskeyAuthenticationResponse,
  PasskeyDescriptor,
  PasskeyOptions,
  PasskeyRegistrationOptions,
  PasskeyRegistrationResponse,
  PasskeyRequest,
  PasskeyUser,
} from '../interfaces/passkey.interface.js';
import { AuthenticationScope } from '../context/authentication-scope.service.js';
import { AuthenticationEvents } from '../events/authentication-events.service.js';
import type { IssuedSession } from '../interfaces/session.interface.js';
import { SignInService } from '../session/sign-in.service.js';
import {
  defaultCookieName,
  readCookie,
  serializeCookie,
} from '../session/cookies.util.js';
import { AuthenticationRegistry } from '../services/authentication-registry.service.js';
import { AuthenticationStorage } from '../storage/authentication.storage.js';
import { firstHeader } from '../utils/auth-state.util.js';
import {
  PENDING_TRANSACTIONS,
  readPending,
  writePending,
  type PendingTransaction,
} from '../utils/transaction-cookie.util.js';
import { randomToken, safeEqual, sha256 } from '../utils/crypto.util.js';
import { durationOr, hasExpired } from '../utils/duration.util.js';
import { requireOption, requireUrlOption } from '../utils/options.util.js';
import {
  COSE_ALGORITHMS,
  FLAG_BE,
  FLAG_BS,
  FLAG_UP,
  FLAG_UV,
  cborDecode,
  coseToSpki,
  parseAuthenticatorData,
  verifyAssertion,
} from './webauthn.util.js';

const MAX_CREDENTIAL_ID = 1_023;
/** An Android app's origin, as Credential Manager reports it: the SHA-256 of its signing certificate, in base64url. */
const ANDROID_ORIGIN_PATTERN = /^android:apk-key-hash:[A-Za-z0-9_-]{43}$/;

/**
 * Passkeys (WebAuthn) as a first factor, on `node:crypto` alone: attestation
 * `none`, and ES256, RS256 and EdDSA credentials. Checks the challenge, the
 * origin, the relying party id hash, the user presence and verification
 * flags, the signature and the sign counter.
 *
 * Each challenge is consumed once, which is what stops concurrent
 * assertions. The counter only catches a cloned authenticator when the
 * authenticator has one: synced passkeys (iCloud Keychain, Google Password
 * Manager) report 0 forever, and a counter that stays 0 is accepted.
 *
 * Registering needs a signed-in user: the caller passes the user it
 * authenticated. `verifyAuthentication()` proves who holds a passkey, for a
 * step-up check that starts no session; `authenticate()` signs that user in.
 *
 * Authentication challenges are bound to the browser that asked for them,
 * like magic links and OIDC logins: `authenticationOptions()` sets an
 * `HttpOnly`, `SameSite=Lax` cookie, `__Host-passkey_tx`, with a secret the
 * challenge is stored under (so a store needs no field for it), and an
 * assertion without that cookie is refused before the challenge is
 * consumed. See `passkey.bindToBrowser`.
 */
@Injectable()
export class PasskeyService {
  private readonly options?: PasskeyOptions;
  private readonly ttl: number;
  private readonly userVerification: 'required' | 'preferred' | 'discouraged';
  private readonly bindToBrowser: boolean;
  private readonly txCookieName: string;

  constructor(
    private readonly storage: AuthenticationStorage,
    @Optional()
    @Inject(AUTHENTICATION_MODULE_OPTIONS)
    options?: { passkey?: PasskeyOptions },
    @Optional() private readonly signIn?: SignInService,
    private readonly scope: AuthenticationScope = new AuthenticationScope(),
    @Optional() private readonly adapterHost?: HttpAdapterHost,
    private readonly events: AuthenticationEvents = new AuthenticationEvents(),
    @Optional() private readonly registry?: AuthenticationRegistry,
  ) {
    this.options = options?.passkey;
    if (this.options) {
      const { rpId, rpName, origins } = this.options;
      requireOption(
        rpId,
        'passkey.rpId',
        "the site's domain, e.g. example.com",
      );
      requireOption(
        rpName,
        'passkey.rpName',
        'the name the authenticator shows',
      );
      if (!Array.isArray(origins) || origins.length === 0) {
        requireOption(
          undefined,
          'passkey.origins',
          'the origins that may sign in, e.g. [https://app.example.com]',
        );
      }
      for (const origin of origins) {
        if (!isAndroidOrigin(origin)) {
          requireUrlOption(
            origin,
            'passkey.origins',
            'an origin such as https://app.example.com',
          );
        }
      }
      // `https://app.test/` is a valid URL, but a browser's origin never has the slash.
      // An Android app's origin is no URL (`new URL()` makes it `'null'`): it is kept as written.
      this.options = {
        ...this.options,
        origins: origins.map((origin) =>
          isAndroidOrigin(origin) ? origin : new URL(origin).origin,
        ),
      };
    }
    this.ttl = durationOr(this.options?.timeout, '5m');
    this.userVerification = this.options?.userVerification ?? 'required';
    this.bindToBrowser = this.options?.bindToBrowser !== false;
    this.txCookieName = defaultCookieName('passkey_tx', this.options?.cookie);
  }

  /** The options for `navigator.credentials.create()`; the user's existing passkeys are excluded. */
  async registrationOptions(
    user: PasskeyUser,
  ): Promise<PasskeyRegistrationOptions> {
    const options = this.feature();
    if (typeof user.id !== 'string' || user.id === '') {
      throw new TypeError('PasskeyService: the user id must not be empty');
    }

    const existing = await this.storage.passkeys.listUserPasskeys(user.id);
    // One handle per user: reuse it from the user's passkeys, or make one.
    const handle = existing[0]?.userHandle ?? randomToken();
    const challenge = await this.challenge('registration', user.id, handle);
    return {
      rp: { id: options.rpId, name: options.rpName },
      user: {
        id: handle,
        name: user.name,
        displayName: user.displayName ?? user.name,
      },
      challenge,
      pubKeyCredParams: Object.values(COSE_ALGORITHMS).map((alg) => ({
        type: 'public-key',
        alg,
      })),
      timeout: this.ttl,
      attestation: 'none',
      excludeCredentials: existing.map(descriptor),
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: this.userVerification,
      },
    };
  }

  /** Verifies what `create()` returned for `userId`, and saves the passkey. Throws {@link PasskeyError}. */
  async verifyRegistration(
    userId: string,
    response: PasskeyRegistrationResponse,
  ): Promise<PasskeyRecord> {
    const options = this.feature();
    const { challenge, clientData } = await this.takeChallenge(
      response,
      'webauthn.create',
      'registration',
    );
    if (challenge.userId !== userId || !challenge.userHandle) {
      throw new PasskeyError('user');
    }
    this.checkOrigin(clientData);

    let attestation: unknown;
    try {
      attestation = cborDecode(
        decode(response.response?.attestationObject),
      ).value;
    } catch {
      throw new PasskeyError('malformed');
    }
    const fmt = attestation instanceof Map ? attestation.get('fmt') : undefined;
    const authData =
      attestation instanceof Map ? attestation.get('authData') : undefined;
    if (!Buffer.isBuffer(authData)) {
      throw new PasskeyError('malformed');
    }
    // Browsers replace any other statement with `none` when asked for `none`;
    // some authenticators still send `packed`, which is checked below.
    if (fmt !== 'none' && fmt !== 'packed') {
      throw new PasskeyError('attestation');
    }

    const data = this.parseAuthData(authData, options);
    if (
      !data.credential ||
      !safeEqual(data.credential.id.toString('base64url'), response.id)
    ) {
      throw new PasskeyError('credential');
    }
    if (data.credential.id.length > MAX_CREDENTIAL_ID) {
      throw new PasskeyError('credential');
    }

    let key: ReturnType<typeof coseToSpki>;
    try {
      key = coseToSpki(data.credential.publicKey);
    } catch {
      throw new PasskeyError('key');
    }
    if (fmt === 'packed') {
      this.checkSelfAttestation(
        (attestation as Map<unknown, unknown>).get('attStmt'),
        authData,
        decode(response.response.clientDataJSON),
        key,
      );
    }
    if (await this.storage.passkeys.getPasskey(response.id)) {
      throw new PasskeyError('credential');
    }

    const transports = response.response.transports;
    const record: PasskeyRecord = {
      id: response.id,
      userId,
      userHandle: challenge.userHandle,
      publicKey: key.spki.toString('base64url'),
      algorithm: key.algorithm,
      counter: data.counter,
      ...(Array.isArray(transports) && {
        transports: transports.filter((t) => typeof t === 'string'),
      }),
      createdAt: new Date(this.now()),
    };
    await this.storage.passkeys.savePasskey(record);
    this.events.emit({
      type: 'passkey-added',
      userId,
      credentialId: record.id,
    });
    return record;
  }

  /**
   * The options for `navigator.credentials.get()`. Without `userId` the
   * browser offers the passkeys it holds for the site (discoverable
   * credentials); with it, only that user's. For a step-up check, pass the
   * same `userId` to `verifyAuthentication()`, which is what refuses
   * another user's passkey.
   */
  async authenticationOptions({
    userId,
  }: { userId?: string } = {}): Promise<PasskeyAuthenticationOptions> {
    const options = this.feature();
    let binding: string | undefined;
    if (this.bindToBrowser) {
      // The cookie binds the challenge to this browser: another site's page must not get one set here.
      this.signIn?.refuseCrossOrigin(this.scope.exchange()?.request);
      if (!this.scope.exchange()?.response) {
        throw new Error(
          'PasskeyService: authenticationOptions() sets a transaction cookie on the HTTP response to bind the challenge ' +
            'to the browser, and there is none here. Call it from an HTTP handler, or set `passkey.bindToBrowser: false`.',
        );
      }
      binding = randomToken();
    }
    const challenge = await this.challenge(
      'authentication',
      userId,
      undefined,
      binding,
    );
    if (binding !== undefined) {
      const before = readPending(
        this.pendingCookie(this.scope.exchange()?.request),
      ).filter((pending) => pending.hint !== hintOf(challenge));
      this.setCookie(
        this.txCookie(
          writePending(
            [{ hint: hintOf(challenge), secret: binding }, ...before].slice(
              0,
              PENDING_TRANSACTIONS,
            ),
          ),
          this.ttl / 1000,
        ),
      );
    }
    const allowed =
      userId === undefined
        ? []
        : await this.storage.passkeys.listUserPasskeys(userId);
    return {
      rpId: options.rpId,
      challenge,
      timeout: this.ttl,
      userVerification: this.userVerification,
      allowCredentials: allowed.map(descriptor),
    };
  }

  /**
   * Verifies what `get()` returned. The user to sign in, or `null` for
   * anything wrong with the assertion: one answer for all of them.
   * `userVerified` says whether the authenticator checked the user (PIN,
   * biometrics), not only that they were present: with the default
   * `userVerification: 'required'` an assertion without it is refused, and
   * with `'preferred'` it is accepted, so check it for anything sensitive.
   *
   * Without `userId` the result is whichever user's passkey signed. For a
   * step-up check, pass the signed-in user's id as `userId`: a passkey of
   * another user is refused (`user`), and pass the same `userId` to
   * `authenticationOptions()` so the browser offers only that user's
   * passkeys.
   */
  async verifyAuthentication(
    response: PasskeyAuthenticationResponse,
    { request, userId }: { request?: PasskeyRequest; userId?: string } = {},
  ): Promise<{
    userId: string;
    credentialId: string;
    userVerified: boolean;
  } | null> {
    try {
      return await this.assert(response, request, userId);
    } catch (error) {
      if (error instanceof PasskeyError) {
        this.events.emit({ type: 'passkey-refused', reason: error.reason });
        return null;
      }
      throw error;
    }
  }

  /**
   * Signs in the user whose passkey signed `response`, as
   * `SignInService.signIn()` does for any first factor: a request from
   * another origin is refused with a 403, the browser's previous session is
   * replaced, and a user with a confirmed authenticator gets a pending MFA
   * session (a user-verified passkey does not skip the second factor).
   * `null` for anything wrong with the assertion, or when a registered
   * `PasskeyHandler.resolveUser()` refuses the user (`passkey-refused` says
   * what). `request` is the HTTP request that carries the transaction
   * cookie, for a caller that is not inside the request's scope (a
   * `bindToBrowser` challenge needs a response to set its cookie on, so
   * `authenticationOptions()` is HTTP only unless `bindToBrowser: false`).
   */
  async authenticate(
    response: PasskeyAuthenticationResponse,
    { request }: { request?: PasskeyRequest } = {},
  ): Promise<IssuedSession | null> {
    this.feature();
    if (!this.signIn) {
      throw new Error(
        'PasskeyService: authenticate() needs SignInService, which the AuthenticationModule provides.',
      );
    }
    // Signing in would refuse this request at the end, after the challenge is spent: refuse it before.
    this.signIn.refuseCrossOrigin(this.scope.exchange()?.request ?? request);
    const verified = await this.verifyAuthentication(response, { request });
    if (!verified) {
      return null;
    }
    // Optional: lets the app refuse a disabled account, which a passkey alone would sign in.
    const handler = this.registry?.handler('passkey');
    if (handler) {
      const account = await handler.resolveUser(verified.userId);
      if (!account || account.id !== verified.userId) {
        this.events.emit({ type: 'passkey-refused', reason: 'refused' });
        return null;
      }
    }
    return this.signIn.signIn(verified.userId, { method: 'passkey' });
  }

  /** The user's passkeys, oldest first. */
  listPasskeys(userId: string): Promise<PasskeyRecord[]> {
    return this.storage.passkeys.listUserPasskeys(userId);
  }

  /** Removes one of the user's passkeys; `false` if they have none by that id. */
  async removePasskey(userId: string, id: string): Promise<boolean> {
    const removed = await this.storage.passkeys.deletePasskey(id, userId);
    if (removed) {
      this.events.emit({ type: 'passkey-removed', userId, credentialId: id });
    }
    return removed;
  }

  private async assert(
    response: PasskeyAuthenticationResponse,
    request?: PasskeyRequest,
    expectedUserId?: string,
  ) {
    const options = this.feature();
    const { challenge, clientData } = await this.takeChallenge(
      response,
      'webauthn.get',
      'authentication',
      request,
    );

    const passkey =
      typeof response.id === 'string'
        ? await this.storage.passkeys.getPasskey(response.id)
        : undefined;
    if (
      !passkey ||
      (challenge.userId !== undefined && challenge.userId !== passkey.userId)
    ) {
      throw new PasskeyError('credential');
    }
    // A step-up check is for one user: another user's passkey, however valid, proves nothing about them.
    if (expectedUserId !== undefined && passkey.userId !== expectedUserId) {
      throw new PasskeyError('user');
    }
    const handle = response.response.userHandle;
    if (handle && !safeEqual(handle, passkey.userHandle)) {
      throw new PasskeyError('user');
    }
    this.checkOrigin(clientData);

    let authData: Buffer;
    let signature: Buffer;
    try {
      authData = decode(response.response.authenticatorData);
      signature = decode(response.response.signature);
    } catch {
      throw new PasskeyError('malformed');
    }
    const data = this.parseAuthData(authData, options);

    const signed = Buffer.concat([
      authData,
      createHash('sha256')
        .update(decode(response.response.clientDataJSON))
        .digest(),
    ]);
    if (
      !verifyAssertion(
        passkey.algorithm,
        Buffer.from(passkey.publicKey, 'base64url'),
        signed,
        signature,
      )
    ) {
      throw new PasskeyError('signature');
    }
    // Both 0: a synced passkey, which has no counter. Otherwise it must advance.
    if (
      (data.counter > 0 || passkey.counter > 0) &&
      data.counter <= passkey.counter
    ) {
      throw new PasskeyError('counter');
    }

    // The check above reads a stored counter that a concurrent assertion may have moved: the write decides.
    if (
      !(await this.storage.passkeys.touchPasskey(
        passkey.id,
        data.counter,
        new Date(this.now()),
      ))
    ) {
      throw new PasskeyError('counter');
    }
    return {
      userId: passkey.userId,
      credentialId: passkey.id,
      userVerified: (data.flags & FLAG_UV) !== 0,
    };
  }

  private pendingCookie(
    request: PasskeyRequest | undefined,
  ): string | undefined {
    return readCookie(
      firstHeader(request?.headers, 'cookie'),
      this.txCookieName,
    );
  }

  private txCookie(value: string, maxAge: number): string {
    return serializeCookie(this.txCookieName, value, {
      ...this.options?.cookie,
      sameSite: 'lax',
      maxAge,
    });
  }

  private setCookie(cookie: string) {
    const response = this.scope.exchange()?.response;
    if (response) {
      this.adapterHost?.httpAdapter?.appendHeader(
        response,
        'Set-Cookie',
        cookie,
      );
    }
  }

  /** The options; throws when the service is used without `passkey` configured. */
  private feature(): PasskeyOptions {
    if (!this.options) {
      throw new Error(
        'PasskeyService: passkeys are not enabled. Configure `passkey` in the AuthenticationModule options.',
      );
    }
    return this.options;
  }

  private async challenge(
    type: PasskeyChallengeRecord['type'],
    userId?: string,
    userHandle?: string,
    binding?: string,
  ): Promise<string> {
    const challenge = randomToken();
    const now = this.now();
    await this.storage.passkeys.savePasskeyChallenge({
      id: challengeId(challenge, binding),
      type,
      ...(userId !== undefined && { userId }),
      ...(userHandle !== undefined && { userHandle }),
      createdAt: new Date(now),
      expiresAt: new Date(now + this.ttl),
    });
    return challenge;
  }

  /** Reads the client data and burns its challenge, whatever else is wrong with the response. */
  private async takeChallenge(
    response: {
      id: string;
      rawId: string;
      type: string;
      response: { clientDataJSON: string };
    },
    type: 'webauthn.create' | 'webauthn.get',
    kind: PasskeyChallengeRecord['type'],
    request?: PasskeyRequest,
  ) {
    let clientData: ClientData;
    try {
      clientData = JSON.parse(
        decode(response.response.clientDataJSON).toString('utf8'),
      );
      if (
        response.type !== 'public-key' ||
        response.id !== response.rawId ||
        clientData.type !== type
      ) {
        throw new Error('not a ' + type);
      }
      if (
        typeof clientData.challenge !== 'string' ||
        clientData.challenge.length > 128
      ) {
        throw new Error('no challenge');
      }
    } catch {
      throw new PasskeyError('malformed');
    }

    let binding: string | undefined;
    let pending: PendingTransaction[] = [];
    let mine: PendingTransaction | undefined;
    const bound = kind === 'authentication' && this.bindToBrowser;
    if (bound) {
      pending = readPending(
        this.pendingCookie(request ?? this.scope.exchange()?.request),
      );
      // The hint names a challenge this browser asked for; the secret, which nothing else carries, is what it is
      // stored under. Without the cookie entry nothing is looked up or consumed: it was presented, not proved.
      const hint = hintOf(clientData.challenge);
      mine = pending.find((candidate) => safeEqual(candidate.hint, hint));
      if (!mine) {
        throw new PasskeyError('browser');
      }
      binding = mine.secret;
    }
    const challenge = await this.storage.passkeys.consumePasskeyChallenge(
      challengeId(clientData.challenge, binding),
    );
    if (bound) {
      // This challenge is settled either way: its secret goes, and the cookie with it when it held no other.
      const rest = writePending(
        pending.filter((candidate) => candidate !== mine),
      );
      this.setCookie(this.txCookie(rest, rest ? this.ttl / 1000 : 0));
    }
    if (
      !challenge ||
      challenge.type !== kind ||
      hasExpired(challenge.expiresAt, this.now())
    ) {
      throw new PasskeyError('challenge');
    }
    return { challenge, clientData };
  }

  /**
   * `packed` self-attestation: the credential key signed the registration
   * itself, which proves nothing about the authenticator but is harmless.
   * A statement with a certificate chain (`x5c`, `ecdaaKeyId`) is refused:
   * without trust anchors it would only be taken on faith.
   */
  private checkSelfAttestation(
    statement: unknown,
    authData: Buffer,
    clientDataJSON: Buffer,
    key: ReturnType<typeof coseToSpki>,
  ) {
    if (
      !(statement instanceof Map) ||
      statement.has('x5c') ||
      statement.has('ecdaaKeyId') ||
      statement.get('alg') !== COSE_ALGORITHMS[key.algorithm] ||
      !Buffer.isBuffer(statement.get('sig')) ||
      !verifyAssertion(
        key.algorithm,
        key.spki,
        Buffer.concat([
          authData,
          createHash('sha256').update(clientDataJSON).digest(),
        ]),
        statement.get('sig'),
      )
    ) {
      throw new PasskeyError('attestation');
    }
  }

  private checkOrigin(clientData: ClientData) {
    if (
      clientData.crossOrigin === true ||
      !this.feature().origins.includes(clientData.origin as string)
    ) {
      throw new PasskeyError('origin');
    }
  }

  /** Parses authenticator data and checks the relying party and the flags. */
  private parseAuthData(authData: Buffer, options: PasskeyOptions) {
    let data: ReturnType<typeof parseAuthenticatorData>;
    try {
      data = parseAuthenticatorData(authData);
    } catch {
      throw new PasskeyError('malformed');
    }
    if (
      !data.rpIdHash.equals(createHash('sha256').update(options.rpId).digest())
    ) {
      throw new PasskeyError('rp-id');
    }
    // A backed-up credential must be backup eligible.
    if (
      !(data.flags & FLAG_UP) ||
      (data.flags & FLAG_BS && !(data.flags & FLAG_BE))
    ) {
      throw new PasskeyError('flags');
    }
    if (this.userVerification === 'required' && !(data.flags & FLAG_UV)) {
      throw new PasskeyError('flags');
    }
    return data;
  }

  private now() {
    return this.options?.now?.() ?? Date.now();
  }
}

interface ClientData {
  type?: string;
  challenge?: string;
  origin?: string;
  crossOrigin?: boolean;
}

/** What the store keys a challenge by: the SHA-256 of it, and of the secret that binds it to a browser when it has one. */
function challengeId(challenge: string, binding: string | undefined): string {
  return sha256(binding === undefined ? challenge : `${challenge}.${binding}`);
}

/** Which challenge a browser's cookie is for: a public hint, computable from the challenge. */
function hintOf(challenge: string): string {
  return sha256(`nestjs-authentication passkey hint ${challenge}`).slice(0, 12);
}

function descriptor(passkey: PasskeyRecord): PasskeyDescriptor {
  return {
    type: 'public-key',
    id: passkey.id,
    ...(passkey.transports && { transports: passkey.transports }),
  };
}

/** base64url → bytes; anything else (non-strings included) throws. */
function decode(value: unknown): Buffer {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new TypeError('not base64url');
  }
  return Buffer.from(value, 'base64url');
}

function isAndroidOrigin(origin: unknown): boolean {
  return typeof origin === 'string' && ANDROID_ORIGIN_PATTERN.test(origin);
}

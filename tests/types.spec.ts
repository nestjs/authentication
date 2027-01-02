import {
  Authenticate,
  AuthenticationContext,
  AuthenticationModule,
  AuthenticationRegistry,
  CurrentUser,
  AuthenticationStorage,
  PasswordResetHandler,
  InMemoryMfaStore,
  InMemorySessionStore,
  SessionCookieProvider,
  type AuthenticationEvent,
  type AuthenticationMfaFailedEvent,
  type AuthenticationModuleOptions,
  type AuthenticationOptionsFactory,
  type MfaStore,
  type SessionExtra,
  type SessionRecord,
  type SessionStore,
  type IssuedTokens,
  type TokenPair,
  type TokenService,
  type JwtBearerProviderOptions,
  type JwtSignerOptions,
  type JwtVerifierOptions,
} from '../lib/index.js';
import { type User } from './fixtures.js';

// Compile-time checks, verified by `tsc --noEmit`. `fixtures.ts` augments
// `AuthenticationTypes` with `user: User`.

export class Handlers {
  ok(@CurrentUser() user: User, @CurrentUser('email') email: string) {
    return [user, email];
  }

  // @ts-expect-error 'emial' is not a key of User
  typo(@CurrentUser('emial') email: string) {
    return email;
  }
}

export function contextTypes(auth: AuthenticationContext, custom: AuthenticationContext<{ tenant: string }>) {
  const user: User | null = auth.user;
  const required: User = auth.requireUser();
  const tenant: string | undefined = custom.user?.tenant;
  // @ts-expect-error the augmented user has no `tenant`
  void auth.user?.tenant;
  return [user, required, tenant];
}

// `SessionRecord.extra` is typed by `sessionExtra` on `AuthenticationTypes` (`{ user: User }` in fixtures.ts).
export function sessionExtraTypes(session: SessionRecord) {
  const extra: SessionExtra | undefined = session.extra;
  const user: User | undefined = session.extra?.user;
  // @ts-expect-error `extra` holds `{ user }`, not the user
  const notUser: User | undefined = session.extra;
  return [extra, user, notUser];
}

// Classes are never options: providers and handlers register with AuthenticationRegistry.
export const providersAreNotOptions = () =>
  AuthenticationModule.forRoot({
    // @ts-expect-error credential providers register themselves: registry.registerProvider(this)
    providers: [SessionCookieProvider],
  });
export const handlersAreNotOptions = () =>
  AuthenticationModule.forRootAsync({
    // @ts-expect-error handlers register themselves: registry.registerHandler('passwordReset', this)
    passwordResetHandler: PasswordResetHandler,
    useFactory: (): AuthenticationModuleOptions => ({}),
  });

// Values, plus the two switches, in forRoot().
export const flat = AuthenticationModule.forRoot({
  isGlobal: false,
  session: { absoluteTtl: '14d', idleTtl: 3 * 86_400_000 },
  allowInMemoryStorage: true,
});

export function registrations(registry: AuthenticationRegistry, reset: PasswordResetHandler) {
  registry.registerProvider({ authenticate: () => null }, { order: 1 });
  // @ts-expect-error a credential provider has authenticate()
  registry.registerProvider({ validate: () => null });

  registry.registerHandler('passwordReset', reset);
  // @ts-expect-error the handler of `magicLink` is a MagicLinkHandler
  registry.registerHandler('magicLink', reset);
  // @ts-expect-error features are named after their options: `passwordReset`
  registry.registerHandler('passwordResetHandler', reset);

  const handler: PasswordResetHandler | undefined = registry.handler('passwordReset');
  return handler;
}

// Storage is registered by providers, never configured (functions: at runtime, `stores` throws).
export const storesAreNotOptions = () =>
  AuthenticationModule.forRoot({
    // @ts-expect-error storage is registered with AuthenticationStorage.registerSource()
    stores: { session: InMemorySessionStore },
  });

// One class may implement several contracts (their method names never collide), and registers each by name.
export class BothStores extends InMemorySessionStore implements SessionStore, MfaStore {
  private readonly mfa = new InMemoryMfaStore();
  constructor(storage: AuthenticationStorage) {
    super();
    storage.registerSource({ sessions: this, mfa: this });
  }
  getTotp = this.mfa.getTotp.bind(this.mfa);
  saveTotp = this.mfa.saveTotp.bind(this.mfa);
  claimTotpStep = this.mfa.claimTotpStep.bind(this.mfa);
  saveRecoveryCodes = this.mfa.saveRecoveryCodes.bind(this.mfa);
  consumeRecoveryCode = this.mfa.consumeRecoveryCode.bind(this.mfa);
  countRecoveryCodes = this.mfa.countRecoveryCodes.bind(this.mfa);
  recordMfaFailure = this.mfa.recordMfaFailure.bind(this.mfa);
  countMfaFailures = this.mfa.countMfaFailures.bind(this.mfa);
  clearMfaFailures = this.mfa.clearMfaFailures.bind(this.mfa);
}
export function wrongContract(storage: AuthenticationStorage) {
  // @ts-expect-error an MFA store is not a session store
  storage.registerSource({ sessions: new InMemoryMfaStore() });
  // @ts-expect-error contracts are named: `sessions`, not `session`
  storage.registerSource({ session: new InMemorySessionStore() });
  const sessions: SessionStore = storage.sessions;
  return sessions;
}

export const badDuration = AuthenticationModule.forRoot({
  // @ts-expect-error durations are milliseconds or strings such as '3d'
  session: { idleTtl: '3 days' },
});

// forRootAsync: values from the factory.
export const asyncOk = AuthenticationModule.forRootAsync({
  useFactory: (): AuthenticationModuleOptions => ({ session: { idleTtl: '1h' } }),
});

export const asyncStoresAreNotOptions = () =>
  AuthenticationModule.forRootAsync({
    // @ts-expect-error storage is registered with AuthenticationStorage.registerSource()
    stores: { mfa: InMemoryMfaStore },
    useFactory: (): AuthenticationModuleOptions => ({ allowInMemoryStorage: true }),
  });

// forRootAsync({ useClass }): Nest's naming, as `createJwtOptions()` and `createThrottlerOptions()`.
export class AuthConfig implements AuthenticationOptionsFactory {
  createAuthenticationOptions(): AuthenticationModuleOptions {
    return { session: { idleTtl: '1h' } };
  }
}
export const withClass = AuthenticationModule.forRootAsync({ useClass: AuthConfig });
export const wrongFactoryMethod = AuthenticationModule.forRootAsync({
  // @ts-expect-error the method is createAuthenticationOptions()
  useClass: class {
    create(): AuthenticationModuleOptions {
      return {};
    }
  },
});

// Event payloads narrow on `type`.
export function locked(event: AuthenticationEvent): boolean {
  if (event.type !== 'mfa-failed') {
    return false;
  }
  const failed: AuthenticationMfaFailedEvent = event;
  return failed.locked;
}

// Encryption keys are the key material; their ids are derived from it.
export const keys: AuthenticationModuleOptions = {
  mfa: { encryption: { keys: ['k'.repeat(32), Buffer.alloc(32)] } },
};
export const namedKeys: AuthenticationModuleOptions = {
  // @ts-expect-error no user-supplied key ids
  mfa: { encryption: { keys: [{ id: '2026-09', key: 'k'.repeat(32) }] } },
};

// `refreshToken: false` takes no refresh-token options alongside it.
export const accessTokensOnly: AuthenticationModuleOptions = { accessToken: { key: 'k'.repeat(32) }, refreshToken: false };
// @ts-expect-error `true` is not a value of `refreshToken`
export const refreshTrue: AuthenticationModuleOptions = { refreshToken: true };

// A verifier takes a list of issuers (a readonly tuple too); a signer, and the module's
// `accessToken`, take one: a token has a single `iss`.
const googleIssuers = ['https://accounts.google.com', 'accounts.google.com'] as const;
export const listedIssuers: JwtVerifierOptions = { jwks: 'https://www.googleapis.com/oauth2/v3/certs', issuer: googleIssuers, audience: 'client' };
export const bearerIssuers: JwtBearerProviderOptions = { issuer: ['https://idp.test', 'idp.test'] };
// @ts-expect-error a signer issues under one name
export const signerIssuers: JwtSignerOptions = { key: 'k'.repeat(32), issuer: ['https://idp.test', 'idp.test'] };
// @ts-expect-error the module's `accessToken` is a signer's options
export const moduleIssuers: AuthenticationModuleOptions = { accessToken: { key: 'k'.repeat(32), issuer: googleIssuers } };

export async function issuedTypes(tokens: TokenService) {
  // Without the `refreshTokens: false` declaration, issue() still returns a pair.
  const pair: TokenPair = await tokens.issue('u1');
  const off: IssuedTokens<{ refreshTokens: false }> = { accessToken: 'a', expiresIn: 1 };
  // @ts-expect-error no refresh token with `refreshTokens: false`
  const missing: string = off.refreshToken;
  // @ts-expect-error a pair has its refresh token
  const incomplete: IssuedTokens<{}> = { accessToken: 'a', expiresIn: 1 };
  return [pair, missing, incomplete];
}

export class Routes {
  @Authenticate({ providers: [SessionCookieProvider], mfa: true })
  cookieOnly() {}

  // @ts-expect-error providers are credential provider classes
  @Authenticate({ providers: [Handlers] })
  notAProvider() {}
}

it('compiles', () => {
  expect(true).toBe(true);
});

// `passkey` takes the relying party; `bindToBrowser` and `cookie` have the magic link's meaning.
export const passkeyOptions: AuthenticationModuleOptions = {
  passkey: { rpId: 'example.com', rpName: 'App', origins: ['https://app.example.com'], bindToBrowser: false, cookie: { domain: 'example.com' } },
};
// @ts-expect-error `rpName` is required
export const noRpName: AuthenticationModuleOptions = { passkey: { rpId: 'example.com', origins: [] } };
export const passkeyAdded: AuthenticationEvent = { type: 'passkey-added', userId: 'u1', credentialId: 'c1' };
// @ts-expect-error which passkey it was
export const passkeyRemoved: AuthenticationEvent = { type: 'passkey-removed', userId: 'u1' };
export const passkeyRefused: AuthenticationEvent = { type: 'passkey-refused', reason: 'browser' };
// @ts-expect-error a PasskeyFailure
export const badReason: AuthenticationEvent = { type: 'passkey-refused', reason: 'nope' };

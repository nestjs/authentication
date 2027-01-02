/** `PasskeyService` against a software authenticator that builds the bytes a browser would send. */
import { ForbiddenException } from '@nestjs/common';
import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  AuthenticationEvents,
  AuthenticationRegistry,
  InMemoryPasskeyStore,
  MfaService,
  PasskeyError,
  SessionService,
  SignInService,
  TokenService,
  type AuthenticationEvent,
  type PasskeyOptions,
  type PasskeyRegistrationResponse,
} from '../lib/index.js';
import { AuthenticationScope } from '../lib/context/authentication-scope.service.js';
import { PasskeyService } from '../lib/passkey/passkey.service.js';
import { storageWith } from './fixtures.js';
import {
  Authenticator,
  ORIGIN,
  RP_ID,
} from './support/webauthn-authenticator.js';

function setup(passkey: Partial<PasskeyOptions> = {}) {
  let clock = 1_700_000_000_000;
  const store = new InMemoryPasskeyStore();
  const events = new AuthenticationEvents();
  const seen: AuthenticationEvent[] = [];
  events.events$.subscribe((event) => seen.push(event));
  const service = new PasskeyService(
    storageWith({ passkeys: store }),
    {
      passkey: {
        rpId: RP_ID,
        rpName: 'App',
        origins: [ORIGIN],
        // These run outside HTTP; the browser binding has its own tests in passkeys.integration.spec.ts.
        bindToBrowser: false,
        now: () => clock,
        ...passkey,
      },
    },
    undefined,
    undefined,
    undefined,
    events,
  );
  const user = { id: 'user-1', name: 'ada@example.com' };
  // The handle is random: the one the service made at registration.
  let handle = '';

  const enroll = async (authenticator: Authenticator) => {
    const options = await service.registrationOptions(user);
    handle = options.user.id;
    return service.verifyRegistration(
      user.id,
      authenticator.register(options.challenge),
    );
  };
  return {
    service,
    store,
    seen,
    user,
    handle: () => handle,
    enroll,
    advance: (ms: number) => (clock += ms),
  };
}

const reason = (promise: Promise<unknown>) =>
  promise.then(
    () => undefined,
    (error: PasskeyError) => error.reason,
  );

describe('PasskeyService', () => {
  for (const kind of ['ES256', 'RS256', 'EdDSA'] as const) {
    it(`registers and signs in with a ${kind} passkey, with discoverable credentials`, async () => {
      const { service, handle, enroll, user } = setup();
      const authenticator = new Authenticator(kind);
      const record = await enroll(authenticator);
      expect(record).toMatchObject({
        userId: user.id,
        algorithm: kind,
        counter: 0,
        transports: ['internal'],
      });

      const options = await service.authenticationOptions();
      expect(options).toMatchObject({ rpId: RP_ID, allowCredentials: [] });
      expect(
        await service.verifyAuthentication(
          authenticator.assert(options.challenge, handle()),
        ),
      ).toEqual({
        userId: user.id,
        credentialId: record.id,
        userVerified: true,
      });
    });
  }

  it('describes the registration: no attestation, existing passkeys excluded', async () => {
    const { service, user } = setup();
    const first = await service.registrationOptions(user);
    expect(first).toMatchObject({
      rp: { id: RP_ID, name: 'App' },
      attestation: 'none',
      excludeCredentials: [],
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
        { type: 'public-key', alg: -8 },
      ],
    });
    expect(JSON.stringify(first.user)).not.toContain(user.id);
    expect(Buffer.from(first.user.id, 'base64url')).toHaveLength(32);
    const authenticator = new Authenticator('ES256');
    const record = await service.verifyRegistration(
      user.id,
      authenticator.register(first.challenge),
    );
    expect(record.userHandle).toBe(first.user.id);
    expect(
      (await service.registrationOptions(user)).excludeCredentials,
    ).toEqual([
      {
        type: 'public-key',
        id: authenticator.id.toString('base64url'),
        transports: ['internal'],
      },
    ]);
  });

  it('gives a user one random handle: reused by their passkeys, different for others', async () => {
    const { service, user, enroll, handle } = setup();
    const before = await service.registrationOptions(user);
    // Not made again while the user has no passkey: a fresh one each time is fine, it is saved with the first.
    const first = await enroll(new Authenticator('ES256'));
    const second = await service.registrationOptions(user);
    expect(second.user.id).toBe(first.userHandle);
    expect(second.user.id).toBe(handle());
    expect(second.user.id).not.toBe(before.user.id);
    const other = await service.registrationOptions({
      id: 'user-2',
      name: 'b',
    });
    expect(other.user.id).not.toBe(first.userHandle);

    const again = await service.verifyRegistration(
      user.id,
      new Authenticator('EdDSA').register(second.challenge),
    );
    expect(again.userHandle).toBe(first.userHandle);
  });

  it('refuses an assertion that carries another user handle', async () => {
    const { service, enroll, handle } = setup();
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    const wrong = randomBytes(32).toString('base64url');
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          wrong,
        ),
      ),
    ).toBeNull();
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
        ),
      ),
    ).not.toBeNull();
  });

  it('refuses a registration with a wrong origin, rp id, flags, attestation, user or a reused challenge', async () => {
    const { service, user } = setup();
    const authenticator = new Authenticator('ES256');
    const attempt = async (
      response: (challenge: string) => PasskeyRegistrationResponse,
      userId = user.id,
    ) => {
      const { challenge } = await service.registrationOptions(user);
      return reason(service.verifyRegistration(userId, response(challenge)));
    };

    expect(
      await attempt((c) =>
        authenticator.register(c, { origin: 'https://evil.test' }),
      ),
    ).toBe('origin');
    expect(
      await attempt((c) => authenticator.register(c, { rpId: 'evil.test' })),
    ).toBe('rp-id');
    expect(
      await attempt((c) => authenticator.register(c, { flags: 0x04 })),
    ).toBe('flags');
    expect(
      await attempt((c) => authenticator.register(c, { flags: 0x10 | 0x01 })),
    ).toBe('flags'); // backed up, not eligible
    expect(
      await attempt((c) => authenticator.register(c, { fmt: 'packed' })),
    ).toBe('attestation');
    for (const statement of ['forged', 'chain'] as const) {
      expect(
        await attempt((c) =>
          authenticator.register(c, { fmt: 'packed', statement }),
        ),
      ).toBe('attestation');
    }
    expect(
      await attempt((c) => authenticator.register(c, { fmt: 'tpm' })),
    ).toBe('attestation');
    expect(
      await attempt((c) => authenticator.register(c), 'someone-else'),
    ).toBe('user');

    const { challenge } = await service.registrationOptions(user);
    await service.verifyRegistration(
      user.id,
      authenticator.register(challenge),
    );
    expect(
      await reason(
        service.verifyRegistration(user.id, authenticator.register(challenge)),
      ),
    ).toBe('challenge');
    expect(await attempt((c) => authenticator.register(c))).toBe('credential'); // already registered
    expect(await service.listPasskeys(user.id)).toHaveLength(1);
  });

  it('refuses a registration challenge as an authentication one, and the reverse', async () => {
    const { service, user, handle, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);

    const registration = await service.registrationOptions(user);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(registration.challenge, handle()),
      ),
    ).toBeNull();
    const authentication = await service.authenticationOptions();
    expect(
      await reason(
        service.verifyRegistration(
          user.id,
          authenticator.register(authentication.challenge),
        ),
      ),
    ).toBe('challenge');
  });

  it('answers null for every failed assertion, and burns the challenge each time', async () => {
    const { service, handle, enroll, advance } = setup();
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    const other = new Authenticator('ES256');
    const challenge = async () =>
      (await service.authenticationOptions()).challenge;

    expect(
      await service.verifyAuthentication(
        authenticator.assert(await challenge(), handle(), {
          origin: 'https://evil.test',
        }),
      ),
    ).toBeNull();
    expect(
      await service.verifyAuthentication(
        authenticator.assert(await challenge(), handle(), {
          rpId: 'evil.test',
        }),
      ),
    ).toBeNull();
    expect(
      await service.verifyAuthentication(
        authenticator.assert(await challenge(), handle(), { flags: 0x04 }),
      ),
    ).toBeNull(); // no presence
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          await challenge(),
          Buffer.from('user-2').toString('base64url'),
        ),
      ),
    ).toBeNull();
    expect(
      await service.verifyAuthentication(
        other.assert(await challenge(), handle()),
      ),
    ).toBeNull(); // unknown credential

    const forged = authenticator.assert(await challenge(), handle());
    forged.response.signature = Buffer.alloc(70, 1).toString('base64url');
    expect(await service.verifyAuthentication(forged)).toBeNull();

    const expired = await challenge();
    advance(6 * 60_000);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(expired, handle()),
      ),
    ).toBeNull();
    expect(await service.verifyAuthentication({} as never)).toBeNull();
  });

  it('takes a challenge once: parallel assertions of one challenge sign in one', async () => {
    const { service, handle, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    const { challenge } = await service.authenticationOptions();
    const response = authenticator.assert(challenge, handle());

    const results = await Promise.all(
      Array.from({ length: 5 }, () => service.verifyAuthentication(response)),
    );
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it('accepts a counter that stays 0 (synced passkeys), and refuses one that does not advance once it has', async () => {
    const { service, store, handle, enroll } = setup();
    const synced = new Authenticator('ES256');
    const record = await enroll(synced);
    for (let i = 0; i < 3; i++) {
      expect(
        await service.verifyAuthentication(
          synced.assert(
            (await service.authenticationOptions()).challenge,
            handle(),
          ),
        ),
      ).not.toBeNull();
    }
    expect((await store.getPasskey(record.id))?.counter).toBe(0);

    for (const counter of [5, 6]) {
      expect(
        await service.verifyAuthentication(
          synced.assert(
            (await service.authenticationOptions()).challenge,
            handle(),
            { counter },
          ),
        ),
      ).not.toBeNull();
    }
    expect((await store.getPasskey(record.id))?.counter).toBe(6);
    for (const counter of [6, 3, 0]) {
      expect(
        await service.verifyAuthentication(
          synced.assert(
            (await service.authenticationOptions()).challenge,
            handle(),
            { counter },
          ),
        ),
      ).toBeNull();
    }
    expect((await store.getPasskey(record.id))?.counter).toBe(6);
  });

  it.each(['ES256', 'RS256', 'EdDSA'] as const)(
    'accepts a %s passkey that sends packed self-attestation',
    async (kind) => {
      const { service, user, handle } = setup();
      const authenticator = new Authenticator(kind);
      const { challenge } = await service.registrationOptions(user);
      const record = await service.verifyRegistration(
        user.id,
        authenticator.register(challenge, {
          fmt: 'packed',
          statement: 'self',
        }),
      );
      expect(
        await service.verifyAuthentication(
          authenticator.assert(
            (await service.authenticationOptions()).challenge,
            handle(),
          ),
        ),
      ).toMatchObject({ credentialId: record.id });
    },
  );

  it('says whether the user was verified, not only present', async () => {
    // Only `'preferred'` accepts an assertion the authenticator did not verify.
    const { service, handle, enroll } = setup({
      userVerification: 'preferred',
    });
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    for (const [flags, userVerified] of [
      [0x05, true],
      [0x01, false],
    ] as const) {
      expect(
        await service.verifyAuthentication(
          authenticator.assert(
            (await service.authenticationOptions()).challenge,
            handle(),
            { flags },
          ),
        ),
      ).toMatchObject({ userId: 'user-1', userVerified });
    }
  });

  it('refuses the lower of two concurrent counters, whatever the order', async () => {
    const { service, store, handle, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    const record = await enroll(authenticator);
    const challenges = await Promise.all([
      service.authenticationOptions(),
      service.authenticationOptions(),
    ]);
    // Both pass the counter check on the stored 0; the write lets one through.
    const results = await Promise.all(
      [6, 5].map((counter, i) =>
        service.verifyAuthentication(
          authenticator.assert(challenges[i].challenge, handle(), { counter }),
        ),
      ),
    );
    expect(results[0]).not.toBeNull();
    expect((await store.getPasskey(record.id))?.counter).toBe(6);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
          { counter: 6 },
        ),
      ),
    ).toBeNull();
  });

  it('accepts an origin written with a trailing slash', async () => {
    const { service, handle, enroll } = setup({ origins: [`${ORIGIN}/`] });
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
        ),
      ),
    ).not.toBeNull();
  });

  it('registers and signs in from a listed Android app, and refuses another one', async () => {
    const app = `android:apk-key-hash:${randomBytes(32).toString('base64url')}`;
    const other = `android:apk-key-hash:${randomBytes(32).toString('base64url')}`;
    const { service, user } = setup({ origins: [ORIGIN, app] });
    const authenticator = new Authenticator('ES256');

    const refused = await service.registrationOptions(user);
    expect(
      await reason(
        service.verifyRegistration(
          user.id,
          authenticator.register(refused.challenge, { origin: other }),
        ),
      ),
    ).toBe('origin');

    const options = await service.registrationOptions(user);
    await service.verifyRegistration(
      user.id,
      authenticator.register(options.challenge, { origin: app }),
    );
    const assert = async (origin: string) =>
      service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          options.user.id,
          { origin },
        ),
      );
    expect(await assert(other)).toBeNull();
    expect(await assert(app)).toMatchObject({ userId: user.id });
  });

  it('requires user verification by default, so a passkey alone never signs in', async () => {
    const { service, handle, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    expect(await service.authenticationOptions()).toMatchObject({
      userVerification: 'required',
    });
    const options = await service.registrationOptions({
      id: 'user-1',
      name: 'ada',
    });
    expect(
      await reason(
        service.verifyRegistration(
          'user-1',
          authenticator.register(options.challenge, { flags: 0x01 }),
        ),
      ),
    ).toBe('flags');
    await enroll(authenticator);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
          { flags: 0x01 },
        ),
      ),
    ).toBeNull();
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
        ),
      ),
    ).not.toBeNull();
  });

  it('restricts an authentication to the user it was asked for', async () => {
    const { service, handle, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    const record = await enroll(authenticator);

    const mine = await service.authenticationOptions({ userId: 'user-1' });
    expect(mine.allowCredentials.map((c) => c.id)).toEqual([record.id]);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(mine.challenge, handle()),
      ),
    ).not.toBeNull();

    const theirs = await service.authenticationOptions({ userId: 'user-2' });
    expect(theirs.allowCredentials).toEqual([]);
    expect(
      await service.verifyAuthentication(
        authenticator.assert(theirs.challenge, handle()),
      ),
    ).toBeNull();
  });

  it('lists and removes the user’s own passkeys', async () => {
    const { service, user, enroll } = setup();
    const record = await enroll(new Authenticator('EdDSA'));
    expect(await service.listPasskeys(user.id)).toEqual([record]);
    expect(await service.removePasskey('user-2', record.id)).toBe(false);
    expect(await service.removePasskey(user.id, record.id)).toBe(true);
    expect(await service.listPasskeys(user.id)).toEqual([]);
  });

  it('publishes an event for a passkey added and one removed, and none when nothing changed', async () => {
    const { service, seen, user, enroll } = setup();
    const authenticator = new Authenticator('ES256');
    const { id: credentialId } = await enroll(authenticator);
    expect(seen).toEqual([
      { type: 'passkey-added', userId: user.id, credentialId },
    ]);

    // Refused: the passkey is registered already.
    seen.length = 0;
    expect(await reason(enroll(authenticator))).toBe('credential');
    // Another user's passkey, and one that does not exist.
    await service.removePasskey('user-2', credentialId);
    await service.removePasskey(user.id, 'unknown');
    expect(seen).toEqual([]);

    await service.removePasskey(user.id, credentialId);
    await service.removePasskey(user.id, credentialId);
    expect(seen).toEqual([
      { type: 'passkey-removed', userId: user.id, credentialId },
    ]);
  });

  it('publishes no event for a passkey the store did not save', async () => {
    const { store, seen, enroll } = setup();
    store.savePasskey = () => Promise.reject(new Error('down'));
    await expect(enroll(new Authenticator('ES256'))).rejects.toThrow('down');
    expect(seen).toEqual([]);
  });

  it('refuses another user’s passkey when a userId is given', async () => {
    const { service, handle, enroll, user } = setup();
    const authenticator = new Authenticator('ES256');
    await enroll(authenticator);
    const verify = async (userId?: string) =>
      service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions({ userId })).challenge,
          handle(),
        ),
        { userId },
      );

    // Without a userId it is whichever user's passkey signed.
    expect(await verify()).toMatchObject({ userId: user.id });
    expect(await verify(user.id)).toMatchObject({ userId: user.id });
    // The options named nobody, so only `verifyAuthentication()` can refuse it.
    expect(
      await service.verifyAuthentication(
        authenticator.assert(
          (await service.authenticationOptions()).challenge,
          handle(),
        ),
        { userId: 'user-2' },
      ),
    ).toBeNull();
  });

  describe('PasskeyHandler', () => {
    const options = {
      passkey: {
        rpId: RP_ID,
        rpName: 'App',
        origins: [ORIGIN],
        bindToBrowser: false,
      },
    };

    /** A service that signs in by returning the user id, with a handler (or none) registered. */
    function withHandler(
      resolveUser?: (userId: string) => { id: string } | null,
    ) {
      const events = new AuthenticationEvents();
      const seen: unknown[] = [];
      events.events$.subscribe((event) => seen.push(event));
      const registry = new AuthenticationRegistry(options);
      if (resolveUser) {
        registry.registerHandler('passkey', { resolveUser });
      }
      const signIn = {
        refuseCrossOrigin() {},
        signIn: async (userId: string) => ({ userId }),
      };
      const service = new PasskeyService(
        storageWith({ passkeys: new InMemoryPasskeyStore() }),
        options,
        signIn as never,
        undefined,
        undefined,
        events,
        registry,
      );
      const authenticate = async () => {
        const authenticator = new Authenticator('ES256');
        const registration = await service.registrationOptions({
          id: 'user-1',
          name: 'ada',
        });
        await service.verifyRegistration(
          'user-1',
          authenticator.register(registration.challenge),
        );
        return service.authenticate(
          authenticator.assert(
            (await service.authenticationOptions()).challenge,
            registration.user.id,
          ),
        );
      };
      return { authenticate, seen };
    }

    it('signs the user in without a handler', async () => {
      expect(await withHandler().authenticate()).toEqual({ userId: 'user-1' });
    });

    it('signs the user in when the handler returns the account', async () => {
      const { authenticate } = withHandler((id) => ({ id }));
      expect(await authenticate()).toEqual({ userId: 'user-1' });
    });

    it('refuses a user the handler refuses, or answers for another account', async () => {
      for (const resolveUser of [() => null, () => ({ id: 'user-2' })]) {
        const { authenticate, seen } = withHandler(resolveUser);
        expect(await authenticate()).toBeNull();
        expect(seen).toContainEqual({
          type: 'passkey-refused',
          reason: 'refused',
        });
      }
    });
  });

  it('refuses a cross-origin `request` passed to authenticate() outside HTTP, before spending the challenge', async () => {
    const storage = storageWith({ passkeys: new InMemoryPasskeyStore() });
    const events = new AuthenticationEvents();
    const scope = new AuthenticationScope();
    const sessions = new SessionService(storage, { session: { cookie: { secure: false } } });
    const signIn = new SignInService(sessions, new MfaService(storage, {}), new TokenService(storage, {}), scope, undefined, events);
    const service = new PasskeyService(
      storage,
      { passkey: { rpId: RP_ID, rpName: 'App', origins: [ORIGIN], bindToBrowser: false } },
      signIn,
      scope,
      undefined,
      events,
    );
    const user = { id: 'user-1', name: 'ada@example.com' };
    const authenticator = new Authenticator('ES256');
    const registration = await service.registrationOptions(user);
    await service.verifyRegistration(user.id, authenticator.register(registration.challenge));
    const options = await service.authenticationOptions();
    const assertion = authenticator.assert(options.challenge, registration.user.id);
    const crossSite = { host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' };

    await expect(service.authenticate(assertion, { request: { headers: crossSite } })).rejects.toEqual(
      new ForbiddenException('Cross-origin sign-in refused'),
    );

    // The challenge is still usable: the same assertion signs in when posted from the app’s own origin.
    const sameOrigin = { host: 'app.test', origin: 'https://app.test', 'sec-fetch-site': 'same-origin' };
    expect(await service.authenticate(assertion, { request: { headers: sameOrigin } })).toMatchObject({
      session: { userId: user.id },
    });
  });

  it('fails without options, and on options that cannot work', async () => {
    const storage = storageWith({ passkeys: new InMemoryPasskeyStore() });
    await expect(
      new PasskeyService(storage).authenticationOptions(),
    ).rejects.toThrow('passkeys are not enabled');
    expect(
      () =>
        new PasskeyService(storage, {
          passkey: { rpId: RP_ID, rpName: 'App', origins: [] },
        }),
    ).toThrow('`passkey.origins` is required');
    for (const origin of [
      'android:apk-key-hash:too-short',
      `android:apk-key-hash:${Buffer.alloc(32, 0xfb).toString('base64')}`,
      `android:apk-key-hash:${'A'.repeat(43)}\n`,
      `android:facet-id:${'A'.repeat(43)}`,
    ]) {
      expect(
        () =>
          new PasskeyService(storage, {
            passkey: { rpId: RP_ID, rpName: 'App', origins: [origin] },
          }),
      ).toThrow('must be an absolute http(s) URL');
    }
    await expect(
      setup().service.registrationOptions({ id: '', name: 'n' }),
    ).rejects.toThrow('must not be empty');
  });
});

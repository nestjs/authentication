/**
 * `HandoffService` and the magic links made for it: what a client may ask for, what the code it
 * is redirected with is worth, and how a link for a token client stays apart from one for a
 * browser.
 */
import { BadRequestException } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { describe, expect, it, vi } from 'vitest';
import {
  AuthenticationError,
  AuthenticationEvents,
  HandoffService,
  InMemoryHandoffStore,
  InMemoryMagicLinkCodeStore,
  InMemoryMagicLinkStore,
  InMemoryMfaStore,
  MagicLinkError,
  MagicLinkHandler,
  MagicLinkService,
  MfaService,
  SessionService,
  SignInService,
  TokenService,
  type AuthenticationEvent,
  type HandoffOptions,
  type HandoffRequest,
  type MagicLink,
  type MagicLinkOptions,
} from '../lib/index.js';
import { AuthenticationScope } from '../lib/context/authentication-scope.service.js';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';
import { randomToken, sha256 } from '../lib/utils/crypto.util.js';
import { registryWith, storageWith } from './fixtures.js';

const KEY = 'k'.repeat(32);
const APP = 'com.example.app:/callback';

class Mailer extends MagicLinkHandler {
  readonly sent: MagicLink[] = [];
  readonly known = new Map([['ada@example.com', { id: 'u1', email: 'ada@example.com' }]]);
  send(link: MagicLink) {
    this.sent.push(link);
  }
  resolveUser(email: string) {
    return this.known.get(email) ?? null;
  }
}

/** A client's side of PKCE: the verifier it keeps, and the request it starts with. */
function client(overrides: Partial<HandoffRequest> = {}) {
  const verifier = randomToken();
  return { verifier, request: { redirectUri: APP, codeChallenge: sha256(verifier), ...overrides } satisfies HandoffRequest };
}

function setup({ handoff = {}, magicLink = {} }: { handoff?: Partial<HandoffOptions>; magicLink?: Partial<MagicLinkOptions> } = {}) {
  let clock = 1_700_000_000_000;
  const links = new InMemoryMagicLinkStore();
  const grants = new InMemoryHandoffStore();
  const storage = storageWith({ magicLinks: links, magicLinkCodes: new InMemoryMagicLinkCodeStore(), handoffs: grants, mfa: new InMemoryMfaStore() });
  const mailer = new Mailer();
  const events = new AuthenticationEvents();
  const seen: AuthenticationEvent[] = [];
  events.events$.subscribe((event) => seen.push(event));

  const options = {
    accessToken: { key: KEY },
    handoff: { redirectUris: [APP, 'https://app.example.com/callback', 'http://127.0.0.1:8123/callback'], now: () => clock, ...handoff },
    magicLink: { url: 'https://app.test/magic', ttl: '10m' as const, now: () => clock, ...magicLink },
  };
  const scope = new AuthenticationScope();
  const adapterHost = new HttpAdapterHost();
  const mfa = new MfaService(storage, { mfa: { encryption: false, now: () => clock } }, events);
  const tokens = new TokenService(storage, options, events, mfa);
  const sessions = new SessionService(storage, { session: { cookie: { secure: false } } });
  const signIn = new SignInService(sessions, mfa, tokens, scope, adapterHost, events);
  const service = new HandoffService(storage, tokens, options, events);
  const magicLinks = new MagicLinkService(storage, registryWith(options, { magicLink: mailer }), signIn, options, scope, adapterHost, events, tokens, service);

  const codeOf = (redirectUri: string) => new URL(redirectUri).searchParams.get('code')!;
  const claimsOf = (accessToken: string) => JSON.parse(Buffer.from(accessToken.split('.')[1], 'base64url').toString());
  /** Enrolls an authenticator for the user, and returns what makes its codes. */
  const enroll = async (userId: string) => {
    const { secret } = await mfa.enroll(userId, userId);
    const totp = (offset = 0) => hotp(base32Decode(secret), Math.floor(clock / 30_000) + offset);
    await mfa.confirm(userId, totp());
    clock += 30_000;
    return totp;
  };
  /** What the page a link opens reads from its URL. */
  const opened = (link: MagicLink) => {
    const params = new URL(link.url).searchParams;
    const state = params.get('state');
    return {
      token: params.get('token')!,
      request: { redirectUri: params.get('redirect_uri')!, codeChallenge: params.get('code_challenge')!, ...(state !== null && { state }) },
    };
  };

  return { service, magicLinks, links, grants, mailer, seen, codeOf, claimsOf, enroll, opened, tick: (ms: number) => (clock += ms) };
}

describe('HandoffService', () => {
  it('checks its options at startup', () => {
    for (const [handoff, message] of [
      [{ redirectUris: [] }, '`handoff.redirectUris` is required'],
      [{ redirectUris: undefined as never }, '`handoff.redirectUris` is required'],
      [{ redirectUris: ['/callback'] }, '"/callback" is not an absolute URL.'],
      [{ redirectUris: ['https://app.example.com/cb#done'] }, 'must not have a fragment.'],
      [{ redirectUris: ['http://app.example.com/cb'] }, 'must use https (http is for loopback addresses only).'],
      [{ redirectUris: ['javascript:alert(1)'] }, 'must not use the `javascript:` scheme.'],
    ] as [Partial<HandoffOptions>, string][]) {
      expect(() => setup({ handoff })).toThrow(message);
    }

    const storage = storageWith();
    expect(() => new HandoffService(storage, new TokenService(storage, {}), { handoff: { redirectUris: [APP] } })).toThrow('`handoff` needs `accessToken`');
  });

  it('refuses to work when `handoff` is not configured', async () => {
    const storage = storageWith();
    const service = new HandoffService(storage, new TokenService(storage, { accessToken: { key: KEY } }), { accessToken: { key: KEY } });
    const { request, verifier } = client();
    expect(() => service.check(request)).toThrow('handoffs are not enabled. Configure `handoff`');
    await expect(service.start('u1', request)).rejects.toThrow('handoffs are not enabled');
    await expect(service.exchange(randomToken(), verifier)).rejects.toThrow('handoffs are not enabled');
  });

  it('accepts only a listed redirect URI, an S256 challenge, and a short printable state', async () => {
    const { service, grants } = setup();
    const save = vi.spyOn(grants, 'saveHandoff');
    const { request } = client();

    for (const [bad, message] of [
      [{ redirectUri: 'com.example.app:/callback/' }, 'Unknown redirect URI'],
      [{ redirectUri: 'com.example.app:/callback?x=1' }, 'Unknown redirect URI'],
      [{ redirectUri: 'https://app.example.com/callback/../evil' }, 'Unknown redirect URI'],
      [{ redirectUri: 'https://evil.test/callback' }, 'Unknown redirect URI'],
      [{ redirectUri: undefined as never }, 'Unknown redirect URI'],
      [{ codeChallenge: 'plain-verifier' }, 'The code challenge must be an S256 challenge'],
      [{ codeChallenge: undefined as never }, 'The code challenge must be an S256 challenge'],
      [{ state: 'x'.repeat(513) }, 'The state must be up to 512 printable ASCII characters'],
      [{ state: 'two words' }, 'The state must be up to 512 printable ASCII characters'],
      [{ state: '' }, 'The state must be up to 512 printable ASCII characters'],
    ] as const) {
      expect(() => service.check({ ...request, ...bad })).toThrow(new BadRequestException(message));
      await expect(service.start('u1', { ...request, ...bad })).rejects.toThrow(message);
    }
    expect(save).not.toHaveBeenCalled();
    expect(() => service.check(undefined as never)).toThrow('Unknown redirect URI');
    expect(() => service.check({ ...request, state: 'a1-._~' })).not.toThrow();
  });

  it('returns the client’s redirect URI with a one-time code and its state, and stores the code hashed', async () => {
    const { service, grants, codeOf } = setup();
    const save = vi.spyOn(grants, 'saveHandoff');

    for (const redirectUri of [APP, 'https://app.example.com/callback', 'http://127.0.0.1:8123/callback']) {
      const { request } = client({ redirectUri, state: 'xyz' });
      const started = await service.start('u1', request, { method: 'magic-link' });
      const url = new URL(started.redirectUri);
      expect(started.redirectUri.startsWith(`${redirectUri}?code=`)).toBe(true);
      expect([...url.searchParams.keys()]).toEqual(['code', 'state']);
      expect(url.searchParams.get('state')).toBe('xyz');
      expect(codeOf(started.redirectUri)).toMatch(/^[\w-]{43}$/);
      expect(save).toHaveBeenLastCalledWith({
        id: sha256(codeOf(started.redirectUri)),
        userId: 'u1',
        codeChallenge: request.codeChallenge,
        method: 'magic-link',
        createdAt: new Date(1_700_000_000_000),
        expiresAt: new Date(1_700_000_000_000 + 5 * 60_000),
      });
    }

    const plain = await service.start('u1', client().request);
    expect([...new URL(plain.redirectUri).searchParams.keys()]).toEqual(['code']);
  });

  it('exchanges the code for tokens once, for the client that holds the verifier', async () => {
    const { service, seen, codeOf, claimsOf } = setup();
    const { request, verifier } = client();
    const code = codeOf((await service.start('u1', request, { method: 'magic-link' })).redirectUri);

    const issued = await service.exchange(code, verifier, { claims: { tenant: 't1' } });
    expect(issued).toEqual({ accessToken: expect.any(String), refreshToken: expect.stringMatching(/^[\w-]{43}$/), expiresIn: 900 });
    expect(claimsOf(issued!.accessToken)).toMatchObject({ sub: 'u1', tenant: 't1' });
    expect(seen).toEqual([expect.objectContaining({ type: 'sign-in', userId: 'u1', method: 'magic-link', tokenFamilyId: expect.any(String) })]);

    seen.length = 0;
    expect(await service.exchange(code, verifier)).toBeNull();
    expect(seen).toEqual([{ type: 'handoff-refused', reason: 'unknown' }]);
  });

  it('burns a code presented with another verifier: whoever holds it is not the client it was made for', async () => {
    const { service, seen, codeOf } = setup();
    const { request, verifier } = client();
    const code = codeOf((await service.start('u1', request)).redirectUri);

    expect(await service.exchange(code, client().verifier)).toBeNull();
    expect(seen).toEqual([{ type: 'handoff-refused', reason: 'verifier', userId: 'u1' }]);
    // The plain challenge is not its own verifier (no `plain` method).
    seen.length = 0;
    expect(await service.exchange(code, verifier)).toBeNull();
    expect(seen).toEqual([{ type: 'handoff-refused', reason: 'unknown' }]);
  });

  it('does not take the challenge as the verifier', async () => {
    const { service, codeOf } = setup();
    const { request } = client();
    const code = codeOf((await service.start('u1', request)).redirectUri);
    expect(await service.exchange(code, request.codeChallenge)).toBeNull();
  });

  it('answers `null` to what could not be a code or a verifier, without reading the store', async () => {
    const { service, grants, seen } = setup();
    const get = vi.spyOn(grants, 'getHandoff');
    const { verifier } = client();

    for (const [code, codeVerifier] of [
      ['short', verifier],
      [undefined, verifier],
      [randomToken(), 'too-short'],
      [randomToken(), 'x'.repeat(129)],
      [randomToken(), `${'x'.repeat(42)} `],
      [randomToken(), undefined],
    ] as [string, string][]) {
      expect(await service.exchange(code, codeVerifier)).toBeNull();
    }
    expect(get).not.toHaveBeenCalled();
    expect(seen).toEqual(Array(6).fill({ type: 'handoff-refused', reason: 'unknown' }));
  });

  it('expires after `handoff.ttl`, five minutes by default', async () => {
    const { service, seen, codeOf, tick } = setup();
    const first = client();
    const kept = codeOf((await service.start('u1', first.request)).redirectUri);
    tick(5 * 60_000 - 1);
    expect(await service.exchange(kept, first.verifier)).toMatchObject({ accessToken: expect.any(String) });

    const second = client();
    const late = codeOf((await service.start('u1', second.request)).redirectUri);
    tick(5 * 60_000);
    seen.length = 0;
    expect(await service.exchange(late, second.verifier)).toBeNull();
    expect(seen).toEqual([{ type: 'handoff-refused', reason: 'expired', userId: 'u1' }]);

    const short = setup({ handoff: { ttl: '30s' } });
    const third = client();
    const code = short.codeOf((await short.service.start('u1', third.request)).redirectUri);
    short.tick(30_000);
    expect(await short.service.exchange(code, third.verifier)).toBeNull();
  });

  it('takes the second factor in the same call, and keeps the code until tokens are issued', async () => {
    const { service, codeOf, claimsOf, enroll } = setup();
    const totp = await enroll('u1');
    const { request, verifier } = client();
    const code = codeOf((await service.start('u1', request)).redirectUri);

    const missing = await service.exchange(code, verifier).catch((error: unknown) => error);
    expect(missing).toBeInstanceOf(AuthenticationError);
    expect(missing).toMatchObject({ message: 'Second factor required', code: 'mfa_required', status: 401 });

    const valid = new Set([-1, 0, 1].map((offset) => totp(offset)));
    const bad = ['111111', '222222', '333333', '444444'].find((guess) => !valid.has(guess))!;
    await expect(service.exchange(code, verifier, { secondFactor: { code: bad } })).rejects.toMatchObject({ message: 'Invalid code', code: 'mfa_required' });

    const issued = await service.exchange(code, verifier, { secondFactor: { code: totp() } });
    expect(claimsOf(issued!.accessToken)).toMatchObject({ sub: 'u1', amr: ['mfa'] });
    expect(await service.exchange(code, verifier, { secondFactor: { code: totp(1) } })).toBeNull();
  });

  it('issues once when the same code arrives several times at once', async () => {
    const { service, seen, codeOf } = setup();
    const { request, verifier } = client();
    const code = codeOf((await service.start('u1', request)).redirectUri);

    const results = await Promise.all(Array.from({ length: 5 }, () => service.exchange(code, verifier)));
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(seen.filter((event) => event.type === 'sign-in')).toHaveLength(1);
  });
});

describe('a magic link made for a token client', () => {
  it('carries what the client asked for, sets no cookie, and hands the sign-in to that client', async () => {
    const { magicLinks, service, mailer, opened, codeOf, claimsOf, seen } = setup();
    const { request, verifier } = client({ state: 'abc' });

    const created = await magicLinks.create('ada@example.com', { handoff: request });
    expect(created).toEqual({ expiresAt: mailer.sent[0].expiresAt });
    const url = new URL(mailer.sent[0].url);
    expect([...url.searchParams.keys()]).toEqual(['token', 'redirect_uri', 'code_challenge', 'state']);
    expect(opened(mailer.sent[0]).request).toEqual(request);

    const { token } = opened(mailer.sent[0]);
    const handed = await magicLinks.handOff(token, request);
    expect(handed!.redirectUri.startsWith(`${APP}?code=`)).toBe(true);
    expect(new URL(handed!.redirectUri).searchParams.get('state')).toBe('abc');
    // Nobody is signed in yet: the tokens come from the exchange.
    expect(seen).toEqual([]);

    const issued = await service.exchange(codeOf(handed!.redirectUri), verifier);
    expect(claimsOf(issued!.accessToken)).toMatchObject({ sub: 'u1' });
    expect(seen).toEqual([expect.objectContaining({ type: 'sign-in', userId: 'u1', method: 'magic-link' })]);

    expect(await magicLinks.handOff(token, request)).toBeNull();
  });

  it('is given back when resolveUser() throws, so the page can hand it off again', async () => {
    const { magicLinks, mailer, opened } = setup();
    const { request } = client();
    await magicLinks.create('ada@example.com', { handoff: request });
    const { token } = opened(mailer.sent[0]);

    vi.spyOn(mailer, 'resolveUser').mockRejectedValueOnce(new Error('the database is unavailable') as never);
    await expect(magicLinks.handOff(token, request)).rejects.toThrow('the database is unavailable');
    expect(await magicLinks.handOff(token, request)).toMatchObject({ redirectUri: expect.stringContaining('?code=') });
    expect(await magicLinks.handOff(token, request)).toBeNull();
  });

  it('is found only with the redirect URI, challenge and state it was made with, and burns nothing otherwise', async () => {
    const { magicLinks, mailer, opened, links } = setup();
    const { request } = client({ state: 'abc' });
    await magicLinks.create('ada@example.com', { handoff: request });
    const { token } = opened(mailer.sent[0]);
    const consume = vi.spyOn(links, 'consumeMagicLink');

    expect(await magicLinks.handOff(token, { ...request, redirectUri: 'https://app.example.com/callback' })).toBeNull();
    expect(await magicLinks.handOff(token, { ...request, codeChallenge: client().request.codeChallenge })).toBeNull();
    expect(await magicLinks.handOff(token, { ...request, state: 'other' })).toBeNull();
    expect(await magicLinks.handOff(token, { redirectUri: request.redirectUri, codeChallenge: request.codeChallenge })).toBeNull();
    expect(consume.mock.results.length).toBe(4);
    expect(await Promise.all(consume.mock.results.map((result) => result.value))).toEqual([undefined, undefined, undefined, undefined]);

    expect(await magicLinks.handOff(token, request)).toMatchObject({ redirectUri: expect.stringContaining('?code=') });
  });

  it('refuses a request the options do not allow before the token is looked at', async () => {
    const { magicLinks, mailer, opened, links } = setup();
    const { request } = client();
    const save = vi.spyOn(links, 'saveMagicLink');

    await expect(magicLinks.create('ada@example.com', { handoff: { ...request, redirectUri: 'https://evil.test/cb' } })).rejects.toThrow(
      new BadRequestException('Unknown redirect URI'),
    );
    expect(save).not.toHaveBeenCalled();
    expect(mailer.sent).toEqual([]);

    await magicLinks.create('ada@example.com', { handoff: request });
    const consume = vi.spyOn(links, 'consumeMagicLink');
    await expect(magicLinks.handOff(opened(mailer.sent[0]).token, { ...request, redirectUri: 'https://evil.test/cb' })).rejects.toThrow('Unknown redirect URI');
    expect(consume).not.toHaveBeenCalled();
  });

  it('never becomes a cookie session, and a link for a browser is never handed off', async () => {
    const { magicLinks, mailer, opened, seen } = setup();
    const { request } = client();

    await magicLinks.create('ada@example.com', { handoff: request });
    const forClient = opened(mailer.sent[0]).token;
    // No browser asked for it: with `bindToBrowser` on, `consume()` stops there.
    await expect(magicLinks.consume(forClient)).rejects.toBeInstanceOf(MagicLinkError);

    const created = await magicLinks.create('ada@example.com');
    const forBrowser = opened(mailer.sent[1]).token;
    seen.length = 0;
    expect(await magicLinks.handOff(forBrowser, request)).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'unknown' }]);

    // Each still works where it belongs.
    const browser = { request: { headers: { cookie: created.cookie!.split(';')[0] } } };
    expect(await magicLinks.consume(forBrowser, browser)).toMatchObject({ session: { userId: 'u1' } });
    expect(await magicLinks.handOff(forClient, request)).toMatchObject({ redirectUri: expect.stringContaining('?code=') });
  });

  it('stays apart from browser links with `bindToBrowser: false` too', async () => {
    const { magicLinks, mailer, opened } = setup({ magicLink: { bindToBrowser: false } });
    const { request } = client();
    await magicLinks.create('ada@example.com', { handoff: request });
    const { token } = opened(mailer.sent[0]);

    expect(await magicLinks.consume(token)).toBeNull();
    expect(await magicLinks.handOff(token, request)).toMatchObject({ redirectUri: expect.stringContaining('?code=') });
  });

  it('expires with `magicLink.ttl`, and is refused for an address the handler has no account for', async () => {
    const { magicLinks, mailer, opened, seen, tick } = setup();
    const { request } = client();

    await magicLinks.create('carl@example.com', { handoff: request });
    expect(await magicLinks.handOff(opened(mailer.sent[0]).token, request)).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'refused', email: 'carl@example.com' }]);

    await magicLinks.create('ada@example.com', { handoff: request });
    tick(10 * 60_000);
    seen.length = 0;
    expect(await magicLinks.handOff(opened(mailer.sent[1]).token, request)).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'expired', email: 'ada@example.com' }]);
  });

  it('hands off once when the link is posted twice at once', async () => {
    const { magicLinks, mailer, opened } = setup();
    const { request } = client();
    await magicLinks.create('ada@example.com', { handoff: request });
    const { token } = opened(mailer.sent[0]);

    const results = await Promise.all([magicLinks.handOff(token, request), magicLinks.handOff(token, request)]);
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it('carries a code too with `magicLink.code`, and either one spends the other', async () => {
    const { magicLinks, mailer, opened } = setup({ magicLink: { code: true } });
    const first = client();
    const created = await magicLinks.create('ada@example.com', { handoff: first.request });
    // The code is bound to the client that asked, by the cookie it was given.
    const asked = { request: { headers: { cookie: created.cookie!.split(';')[0] } } };
    expect(mailer.sent[0].code).toMatch(/^\d{6}$/);

    expect(await magicLinks.exchangeCode('ada@example.com', mailer.sent[0].code!, asked)).toMatchObject({ accessToken: expect.any(String) });
    expect(await magicLinks.handOff(opened(mailer.sent[0]).token, first.request)).toBeNull();

    const second = client();
    const again = await magicLinks.create('ada@example.com', { handoff: second.request });
    expect(await magicLinks.handOff(opened(mailer.sent[1]).token, second.request)).toMatchObject({ redirectUri: expect.any(String) });
    const askedAgain = { request: { headers: { cookie: again.cookie!.split(';')[0] } } };
    expect(await magicLinks.exchangeCode('ada@example.com', mailer.sent[1].code!, askedAgain)).toBeNull();
  });

  it('says so when the app has no HandoffService', async () => {
    const storage = storageWith();
    const options = { magicLink: { url: 'https://app.test/magic' } };
    const sessions = new SessionService(storage, {});
    const tokens = new TokenService(storage, {});
    const signIn = new SignInService(sessions, new MfaService(storage, {}), tokens);
    const magicLinks = new MagicLinkService(storage, registryWith(options, { magicLink: new Mailer() }), signIn, options);

    const { request } = client();
    await expect(magicLinks.create('ada@example.com', { handoff: request })).rejects.toThrow('no HandoffService');
    await expect(magicLinks.handOff(randomToken(), request)).rejects.toThrow('no HandoffService');
  });
});

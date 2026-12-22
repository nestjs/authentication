/**
 * The code emailed with a magic link (`magicLink.code`): what `create()` sends, what
 * `consumeCode()` and `exchangeCode()` accept, what a guess costs, and how the code and its link
 * spend each other.
 */
import { ForbiddenException, Logger } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { ExecutionContextHost } from '@nestjs/core/internal';
import { describe, expect, it, vi } from 'vitest';
import {
  AuthenticationError,
  AuthenticationEvents,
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
  type MagicLink,
  type MagicLinkOptions,
} from '../lib/index.js';
import { AuthenticationScope } from '../lib/context/authentication-scope.service.js';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';
import { registryWith, storageWith } from './fixtures.js';

const KEY = 'k'.repeat(32);

class Mailer extends MagicLinkHandler {
  readonly sent: MagicLink[] = [];
  readonly known = new Map([
    ['ada@example.com', { id: 'u1', email: 'ada@example.com' }],
    ['bob@example.com', { id: 'u2', email: 'bob@example.com' }],
  ]);
  send(link: MagicLink) {
    this.sent.push(link);
  }
  resolveUser(email: string) {
    return this.known.get(email) ?? null;
  }
}

function setup(magicLink: Partial<MagicLinkOptions> = {}) {
  let clock = 1_700_000_000_000;
  const links = new InMemoryMagicLinkStore();
  const codes = new InMemoryMagicLinkCodeStore();
  const storage = storageWith({ magicLinks: links, magicLinkCodes: codes, mfa: new InMemoryMfaStore() });
  const mailer = new Mailer();
  const events = new AuthenticationEvents();
  const seen: AuthenticationEvent[] = [];
  events.events$.subscribe((event) => seen.push(event));

  const scope = new AuthenticationScope();
  const adapterHost = new HttpAdapterHost();
  adapterHost.httpAdapter = {
    appendHeader: (response: { cookies: string[] }, _name: string, value: string) => response.cookies.push(value),
  } as never;

  const mfa = new MfaService(storage, { mfa: { encryption: false, now: () => clock } }, events);
  const tokens = new TokenService(storage, { accessToken: { key: KEY } }, events, mfa);
  const sessions = new SessionService(storage, { session: { cookie: { secure: false } } });
  const signIn = new SignInService(sessions, mfa, tokens, scope, adapterHost, events);
  const options = { magicLink: { url: 'https://app.test/magic', ttl: '10m' as const, code: true, now: () => clock, ...magicLink } };
  const service = new MagicLinkService(storage, registryWith(options, { magicLink: mailer }), signIn, options, scope, adapterHost, events, tokens);

  class Handler {
    handle() {}
  }
  /** Runs `fn` as the handler of a POST with these headers; the cookies it set come back. */
  const inRequest = async <R>(headers: Record<string, string>, fn: () => Promise<R>) => {
    const response = { cookies: [] as string[] };
    const context = new ExecutionContextHost([{ headers, method: 'POST' }, response], Handler, Handler.prototype.handle);
    context.setType('http');
    const result: { value?: R; error?: unknown } = await scope.run({ result: null, context }, fn).then(
      (value) => ({ value }),
      (error: unknown) => ({ error }),
    );
    return { ...result, cookies: response.cookies };
  };
  const tokenOf = (link: MagicLink) => new URL(link.url).searchParams.get('token')!;
  const cookieHeader = (setCookie: string) => ({ cookie: setCookie.split(';')[0] });
  /** A code of the right length that is not `code`. */
  const wrong = (code: string) => (code === '000000' ? '111111' : '000000');
  /** Enrolls an authenticator for the user, and returns what makes its codes. */
  const enroll = async (userId: string) => {
    const { secret } = await mfa.enroll(userId, userId);
    const totp = (offset = 0) => hotp(base32Decode(secret), Math.floor(clock / 30_000) + offset);
    await mfa.confirm(userId, totp());
    clock += 30_000; // the confirming code's step is spent
    return totp;
  };
  /** Asks for a link as a browser, and returns what it got: the mail, and the cookie to send back. */
  const ask = async (email: string, headers: Record<string, string> = {}) => {
    const created = await inRequest(headers, () => service.create(email));
    const mail = mailer.sent.at(-1)!;
    const cookie: Record<string, string> = created.cookies[0] ? cookieHeader(created.cookies[0]) : {};
    return { mail, code: mail.code!, cookie };
  };

  return { service, links, codes, mailer, seen, inRequest, tokenOf, cookieHeader, wrong, enroll, ask, tick: (ms: number) => (clock += ms) };
}

describe('a code emailed with the link', () => {
  it('goes to the handler with the link, six digits by default, and only when `magicLink.code` is set', async () => {
    const { ask } = setup();
    const { mail } = await ask('ada@example.com');
    expect(mail.code).toMatch(/^\d{6}$/);
    expect(mail.url).toMatch(/^https:\/\/app\.test\/magic\?token=[\w-]{43}$/);

    const longer = await setup({ code: { length: 9 } }).ask('ada@example.com');
    expect(longer.mail.code).toMatch(/^\d{9}$/);

    const off = await setup({ code: false }).ask('ada@example.com');
    expect(off.mail).not.toHaveProperty('code');
  });

  it('checks its options at startup', () => {
    for (const [code, message] of [
      [{ length: 5 }, '`magicLink.code.length` must be an integer from 6 to 10, but it is 5.'],
      [{ length: 11 }, '`magicLink.code.length` must be an integer from 6 to 10, but it is 11.'],
      [{ maxAttempts: 0 }, '`magicLink.code.maxAttempts` must be an integer of at least 1, but it is 0.'],
      [{ maxPerEmail: Number.NaN }, '`magicLink.code.maxPerEmail` must be an integer of at least 1, but it is NaN'],
    ] as const) {
      expect(() => setup({ code })).toThrow(message);
    }
  });

  it('stays usable, with its link, when resolveUser() throws', async () => {
    for (const first of ['code', 'link'] as const) {
      for (const second of ['code', 'link'] as const) {
        const { service, mailer, inRequest, tokenOf, ask } = setup();
        const { mail, code, cookie } = await ask('ada@example.com');
        const open = (how: 'code' | 'link') =>
          inRequest(cookie, () => (how === 'code' ? service.consumeCode('ada@example.com', code) : service.consume(tokenOf(mail))));

        vi.spyOn(mailer, 'resolveUser').mockRejectedValueOnce(new Error('the database is unavailable') as never);
        const failed = await open(first);
        expect(failed.error, `${first}, then ${second}`).toEqual(new Error('the database is unavailable'));
        expect(failed.cookies, `${first}, then ${second}`).toEqual([]);

        expect((await open(second)).value, `${first}, then ${second}`).toMatchObject({ session: { userId: 'u1' } });
        expect((await open('code')).value, `${first}, then ${second}`).toBeNull();
        expect((await open('link')).value, `${first}, then ${second}`).toBeNull();
      }
    }
  });

  it('stays usable when the page is reloaded while resolveUser() hangs and then throws', async () => {
    for (const how of ['code', 'link'] as const) {
      const { service, mailer, inRequest, tokenOf, ask } = setup();
      const { mail, code, cookie } = await ask('ada@example.com');
      const open = () =>
        inRequest(cookie, () => (how === 'code' ? service.consumeCode('ada@example.com', code) : service.consume(tokenOf(mail))));

      let fail!: (error: Error) => void;
      const lookup = vi.spyOn(mailer, 'resolveUser').mockReturnValueOnce(new Promise((_, reject) => (fail = reject)) as never);
      const first = open();
      await vi.waitFor(() => expect(lookup).toHaveBeenCalled());
      const reloaded = await open();
      expect(reloaded.value, how).toBeNull();
      expect(reloaded.cookies, how).toEqual([]);

      fail(new Error('the database is unavailable'));
      expect((await first).error, how).toEqual(new Error('the database is unavailable'));
      expect((await open()).value, how).toMatchObject({ session: { userId: 'u1' } });
    }
  });

  it('can still be exchanged after a try made while the link was held by a lookup that then throws', async () => {
    const { service, mailer, inRequest, tokenOf, ask } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');
    const exchange = () => inRequest(cookie, () => service.exchangeCode('ada@example.com', code));

    let fail!: (error: Error) => void;
    const lookup = vi.spyOn(mailer, 'resolveUser').mockReturnValueOnce(new Promise((_, reject) => (fail = reject)) as never);
    const opened = inRequest(cookie, () => service.consume(tokenOf(mail)));
    await vi.waitFor(() => expect(lookup).toHaveBeenCalled());
    const tried = await exchange();
    expect(tried.value).toBeNull();
    expect(tried.cookies).toEqual([]);

    fail(new Error('the database is unavailable'));
    expect((await opened).error).toEqual(new Error('the database is unavailable'));
    expect((await exchange()).value).toMatchObject({ accessToken: expect.any(String) });
  });

  it('goes with its link when the link cannot be given back, so later emails still carry a code', async () => {
    const { service, mailer, links, inRequest, tokenOf, ask } = setup();
    const log = vi.spyOn(Logger.prototype, 'error').mockImplementation(() => undefined);
    for (let i = 0; i < 3; i++) {
      const { mail, cookie } = await ask('ada@example.com');
      vi.spyOn(mailer, 'resolveUser').mockRejectedValueOnce(new Error('the database is unavailable') as never);
      vi.spyOn(links, 'saveMagicLink').mockRejectedValueOnce(new Error('the store is unavailable'));
      await inRequest(cookie, () => service.consume(tokenOf(mail)));
    }
    expect((await ask('ada@example.com')).mail.code).toMatch(/^\d{6}$/);
    log.mockRestore();
  });

  it('refuses to check a code when codes are off', async () => {
    const { service } = setup({ code: false });
    await expect(service.consumeCode('ada@example.com', '123456')).rejects.toThrow('codes are not enabled. Set `magicLink.code`');
    await expect(service.exchangeCode('ada@example.com', '123456')).rejects.toThrow('codes are not enabled. Set `magicLink.code`');
  });

  it('signs in the browser that asked, spends the link with it, and clears the transaction cookie', async () => {
    const { service, inRequest, mailer, tokenOf, cookieHeader, seen } = setup();
    const created = await inRequest({}, () => service.create('ada@example.com', { redirectTo: '/orders' }));
    const mail = mailer.sent[0];
    const cookie = cookieHeader(created.cookies[0]);

    const consumed = await inRequest(cookie, () => service.consumeCode('  ADA@example.com ', mail.code!));
    expect(consumed.value).toMatchObject({ session: { userId: 'u1' }, redirectTo: '/orders' });
    expect(consumed.cookies).toEqual([
      expect.stringMatching(/^__Host-magic_link_tx=; Max-Age=0; /),
      expect.stringMatching(/^sid=[\w-]{43}; /),
    ]);
    expect(seen).toEqual([expect.objectContaining({ type: 'sign-in', userId: 'u1', method: 'email-code' })]);

    // One email signs in once: its link is spent, and so is the code.
    expect((await inRequest(cookie, () => service.consume(tokenOf(mail)))).value).toBeNull();
    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', mail.code!))).value).toBeNull();
  });

  it('is spent by the link of the same email', async () => {
    const { service, inRequest, ask, tokenOf, seen } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');

    expect((await inRequest(cookie, () => service.consume(tokenOf(mail)))).value).toMatchObject({ session: { userId: 'u1' } });
    seen.length = 0;
    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', code))).value).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'unknown' }]);
  });

  it('signs in once when the code and the link arrive together', async () => {
    const { service, ask, tokenOf } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');
    const request = { headers: cookie };

    const results = await Promise.all([service.consumeCode('ada@example.com', code, { request }), service.consume(tokenOf(mail), { request })]);
    expect(results.filter(Boolean)).toHaveLength(1);
  });

  it('reads a code typed with spaces or hyphens', async () => {
    const { service, inRequest, ask } = setup();
    const first = await ask('ada@example.com');
    const spaced = `${first.code.slice(0, 3)} ${first.code.slice(3)}`;
    expect((await inRequest(first.cookie, () => service.consumeCode('ada@example.com', spaced))).value).toMatchObject({ session: { userId: 'u1' } });

    const second = await ask('ada@example.com');
    const hyphenated = `${second.code.slice(0, 3)}-${second.code.slice(3)}`;
    expect((await inRequest(second.cookie, () => service.consumeCode('ada@example.com', hyphenated))).value).toMatchObject({ session: { userId: 'u1' } });
  });

  it('counts nothing for what could not be a code, or an address', async () => {
    const { service, inRequest, ask, codes, seen } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    for (const [email, guess] of [
      ['ada@example.com', '12345'],
      ['ada@example.com', '1234567'],
      ['ada@example.com', 'abcdef'],
      ['ada@example.com', ''],
      ['ada@example.com', 123456],
      ['ada@example.com', undefined],
      ['not an address', code],
      [undefined, code],
    ] as [string, string][]) {
      expect((await inRequest(cookie, () => service.consumeCode(email, guess))).value).toBeNull();
    }
    expect(attempt).not.toHaveBeenCalled();
    expect(seen).toEqual(Array(8).fill({ type: 'magic-link-refused', reason: 'unknown' }));
  });

  it('refuses a browser that did not ask before anything is counted, and one that asked for another address', async () => {
    const { service, inRequest, ask, codes, seen } = setup();
    const mine = await ask('ada@example.com');
    const other = await ask('bob@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    const stranger = await inRequest({}, () => service.consumeCode('ada@example.com', mine.code));
    expect(stranger.error).toBeInstanceOf(MagicLinkError);
    expect(stranger.error).toMatchObject({ code: 'not_this_browser', message: expect.stringContaining('Enter the code in the browser or app you requested it from') });
    expect(attempt).not.toHaveBeenCalled();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'not-this-browser' }]);

    // Its cookie is for another address: the secret finds no code of this one, right code or not.
    seen.length = 0;
    expect((await inRequest(other.cookie, () => service.consumeCode('ada@example.com', mine.code))).value).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'unknown' }]);

    expect((await inRequest(mine.cookie, () => service.consumeCode('ada@example.com', mine.code))).value).toMatchObject({ session: { userId: 'u1' } });
  });

  it('refuses a sign-in posted from another site’s page before the code is counted', async () => {
    const { service, inRequest, ask, codes } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    const crossSite = await inRequest({ ...cookie, host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' }, () =>
      service.consumeCode('ada@example.com', code),
    );
    expect(crossSite.error).toEqual(new ForbiddenException('Cross-origin sign-in refused'));
    expect(attempt).not.toHaveBeenCalled();
  });

  it('refuses a cross-origin `request` passed to consumeCode() outside HTTP, before the code is counted', async () => {
    const { service, ask, codes } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');
    const crossSite = { ...cookie, host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' };

    await expect(service.consumeCode('ada@example.com', code, { request: { headers: crossSite } })).rejects.toEqual(
      new ForbiddenException('Cross-origin sign-in refused'),
    );
    expect(attempt).not.toHaveBeenCalled();

    // The code still signs in from the request that asked for it.
    expect(await service.consumeCode('ada@example.com', code, { request: { headers: cookie } })).toMatchObject({
      session: { userId: 'u1' },
    });
  });

  it('takes `maxAttempts` guesses, then stops working, while the link of the same email still signs in', async () => {
    const { service, inRequest, ask, tokenOf, wrong, seen } = setup({ code: { maxAttempts: 3 } });
    const { mail, code, cookie } = await ask('ada@example.com');

    for (let guess = 0; guess < 3; guess++) {
      expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', wrong(code)))).value).toBeNull();
    }
    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', code))).value).toBeNull();
    expect(seen).toEqual([
      ...Array(3).fill({ type: 'magic-link-refused', reason: 'code', email: 'ada@example.com' }),
      { type: 'magic-link-refused', reason: 'locked', email: 'ada@example.com' },
    ]);

    expect((await inRequest(cookie, () => service.consume(tokenOf(mail)))).value).toMatchObject({ session: { userId: 'u1' } });
  });

  it('accepts the right code on the last guess it takes', async () => {
    const { service, inRequest, ask, wrong } = setup({ code: { maxAttempts: 2 } });
    const { code, cookie } = await ask('ada@example.com');

    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', wrong(code)))).value).toBeNull();
    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', code))).value).toMatchObject({ session: { userId: 'u1' } });
  });

  it('checks only `maxAttempts` of a burst of parallel guesses', async () => {
    const { service, ask, seen } = setup({ code: { maxAttempts: 3 } });
    const { code, cookie } = await ask('ada@example.com');
    const guesses = Array.from({ length: 10 }, (_, i) => String(100_000 + i)).filter((guess) => guess !== code);

    await Promise.all(guesses.map((guess) => service.consumeCode('ada@example.com', guess, { request: { headers: cookie } })));
    const reasons = seen.map((event) => (event as { reason: string }).reason);
    expect(reasons.filter((reason) => reason === 'code')).toHaveLength(3);
    expect(reasons.filter((reason) => reason === 'locked')).toHaveLength(guesses.length - 3);
  });

  it('sends the link alone once an address has `maxPerEmail` codes, used up or not, until one expires', async () => {
    const { service, inRequest, ask, wrong, tick } = setup({ code: { maxPerEmail: 2, maxAttempts: 1 } });
    const first = await ask('ada@example.com');
    const second = await ask('ada@example.com');
    expect([first.code, second.code]).toEqual([expect.stringMatching(/^\d{6}$/), expect.stringMatching(/^\d{6}$/)]);

    // A code that used up its guesses keeps its place: dropping it would hand out new guesses.
    expect((await inRequest(first.cookie, () => service.consumeCode('ada@example.com', wrong(first.code)))).value).toBeNull();
    const third = await ask('ada@example.com');
    expect(third.mail).not.toHaveProperty('code');
    expect(third.mail.url).toMatch(/\?token=[\w-]{43}$/);
    // Another address has its own.
    expect((await ask('bob@example.com')).code).toMatch(/^\d{6}$/);

    tick(10 * 60_000);
    expect((await ask('ada@example.com')).code).toMatch(/^\d{6}$/);
  });

  it('frees its place when it signs in', async () => {
    const { service, inRequest, ask } = setup({ code: { maxPerEmail: 1 } });
    const first = await ask('ada@example.com');
    expect((await ask('ada@example.com')).mail).not.toHaveProperty('code');

    await inRequest(first.cookie, () => service.consumeCode('ada@example.com', first.code));
    expect((await ask('ada@example.com')).code).toMatch(/^\d{6}$/);
  });

  it('expires with its link', async () => {
    const { service, inRequest, ask, seen, tick } = setup();
    const { code, cookie } = await ask('ada@example.com');

    tick(10 * 60_000);
    expect((await inRequest(cookie, () => service.consumeCode('ada@example.com', code))).value).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'expired', email: 'ada@example.com' }]);
  });

  it('keeps an earlier code usable in a browser that asks again, and settles each on its own', async () => {
    const { service, inRequest, ask } = setup();
    const first = await ask('ada@example.com');
    const second = await ask('ada@example.com', first.cookie);
    expect(second.cookie.cookie).toMatch(/^__Host-magic_link_tx=[\w-]{12}\.[\w-]{43}~[\w-]{12}\.[\w-]{43}$/);

    const older = await inRequest(second.cookie, () => service.consumeCode('ada@example.com', first.code));
    expect(older.value).toMatchObject({ session: { userId: 'u1' } });
    // The newer one stays in the cookie.
    expect(older.cookies[0]).toMatch(/^__Host-magic_link_tx=[\w-]{12}\.[\w-]{43}; Max-Age=600; /);

    const newer = await inRequest({ cookie: older.cookies[0].split(';')[0] }, () => service.consumeCode('ada@example.com', second.code));
    expect(newer.value).toMatchObject({ session: { userId: 'u1' } });
    expect(newer.cookies[0]).toMatch(/^__Host-magic_link_tx=; Max-Age=0; /);
  });

  it('spends the code, then refuses, for an address the handler has no account for', async () => {
    const { service, inRequest, ask, seen } = setup();
    const { code, cookie } = await ask('carl@example.com');

    expect((await inRequest(cookie, () => service.consumeCode('carl@example.com', code))).value).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'refused', email: 'carl@example.com' }]);
    seen.length = 0;
    expect((await inRequest(cookie, () => service.consumeCode('carl@example.com', code))).value).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'unknown' }]);
  });

  describe('with `bindToBrowser: false`', () => {
    it('works from any client, with no cookie set or read', async () => {
      const { service, inRequest, ask } = setup({ bindToBrowser: false });
      const { code, cookie } = await ask('ada@example.com');
      expect(cookie).toEqual({});

      const consumed = await inRequest({}, () => service.consumeCode('ada@example.com', code));
      expect(consumed.value).toMatchObject({ session: { userId: 'u1' } });
      expect(consumed.cookies).toEqual([expect.stringMatching(/^sid=/)]);
    });

    it('counts a guess against every code the address has pending', async () => {
      const { service, ask, seen } = setup({ bindToBrowser: false, code: { maxAttempts: 1 } });
      const first = await ask('ada@example.com');
      const second = await ask('ada@example.com');
      const neither = ['000000', '111111', '222222'].find((guess) => guess !== first.code && guess !== second.code)!;

      expect(await service.consumeCode('ada@example.com', neither)).toBeNull();
      expect(await service.consumeCode('ada@example.com', first.code)).toBeNull();
      expect(await service.consumeCode('ada@example.com', second.code)).toBeNull();
      expect(seen.map((event) => (event as { reason: string }).reason)).toEqual(['code', 'locked', 'locked']);
    });
  });
});

describe('a code exchanged for tokens', () => {
  it('issues a token pair, and spends the code and the link', async () => {
    const { service, inRequest, ask, tokenOf, seen } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');

    const issued = await inRequest(cookie, () => service.exchangeCode('ada@example.com', code, { claims: { tenant: 't1' } }));
    expect(issued.value).toEqual({ accessToken: expect.any(String), refreshToken: expect.stringMatching(/^[\w-]{43}$/), expiresIn: 900 });
    expect(JSON.parse(Buffer.from(issued.value!.accessToken.split('.')[1], 'base64url').toString())).toMatchObject({ sub: 'u1', tenant: 't1' });
    // No session cookie: only the transaction cookie, cleared.
    expect(issued.cookies).toEqual([expect.stringMatching(/^__Host-magic_link_tx=; Max-Age=0; /)]);
    expect(seen).toEqual([expect.objectContaining({ type: 'sign-in', userId: 'u1', method: 'email-code', tokenFamilyId: expect.any(String) })]);

    expect((await inRequest(cookie, () => service.exchangeCode('ada@example.com', code))).value).toBeNull();
    expect((await inRequest(cookie, () => service.consume(tokenOf(mail)))).value).toBeNull();
  });

  it('reads the transaction cookie from the `request` it is given outside HTTP', async () => {
    const { service, ask } = setup();
    const { code, cookie } = await ask('ada@example.com');

    await expect(service.exchangeCode('ada@example.com', code)).rejects.toBeInstanceOf(MagicLinkError);
    expect(await service.exchangeCode('ada@example.com', code, { request: { headers: cookie } })).toMatchObject({ accessToken: expect.any(String) });
  });

  it('takes the second factor in the same call, and keeps the code until tokens are issued', async () => {
    const { service, ask, enroll, wrong } = setup();
    const totp = await enroll('u1');
    const { code, cookie } = await ask('ada@example.com');
    const request = { headers: cookie };

    const missing = await service.exchangeCode('ada@example.com', code, { request }).catch((error: unknown) => error);
    expect(missing).toBeInstanceOf(AuthenticationError);
    expect(missing).toMatchObject({ message: 'Second factor required', code: 'mfa_required', status: 401 });

    const valid = new Set([-1, 0, 1].map((offset) => totp(offset)));
    const bad = ['111111', '222222', '333333', '444444'].find((guess) => !valid.has(guess))!;
    await expect(service.exchangeCode('ada@example.com', code, { request, secondFactor: { code: bad } })).rejects.toMatchObject({
      message: 'Invalid code',
      code: 'mfa_required',
    });
    // A wrong emailed code is still just refused, second factor or not.
    expect(await service.exchangeCode('ada@example.com', wrong(code), { request, secondFactor: { code: totp() } })).toBeNull();

    const issued = await service.exchangeCode('ada@example.com', code, { request, secondFactor: { code: totp() } });
    expect(JSON.parse(Buffer.from(issued!.accessToken.split('.')[1], 'base64url').toString())).toMatchObject({ sub: 'u1', amr: ['mfa'] });
    expect(await service.exchangeCode('ada@example.com', code, { request, secondFactor: { code: totp(1) } })).toBeNull();
  });

  it('counts each call as a guess, the ones that only lacked a second factor too', async () => {
    const { service, ask, enroll, seen } = setup({ code: { maxAttempts: 2 } });
    const totp = await enroll('u1');
    const { code, cookie } = await ask('ada@example.com');
    const request = { headers: cookie };

    for (let call = 0; call < 2; call++) {
      await expect(service.exchangeCode('ada@example.com', code, { request })).rejects.toMatchObject({ code: 'mfa_required' });
    }
    seen.length = 0;
    expect(await service.exchangeCode('ada@example.com', code, { request, secondFactor: { code: totp() } })).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'locked', email: 'ada@example.com' }]);
  });

  it('issues once when the same code arrives twice at once', async () => {
    const { service, ask, seen } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const request = { headers: cookie };

    const results = await Promise.all(Array.from({ length: 4 }, () => service.exchangeCode('ada@example.com', code, { request })));
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(seen.filter((event) => event.type === 'sign-in')).toHaveLength(1);
  });

  it('issues once when the code is exchanged while its link is opened', async () => {
    const { service, ask, tokenOf, seen } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');
    const request = { headers: cookie };

    const results = await Promise.all([service.exchangeCode('ada@example.com', code, { request }), service.consume(tokenOf(mail), { request })]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(seen.filter((event) => event.type === 'sign-in')).toHaveLength(1);
  });

  it('keeps the code when the handler refuses the address', async () => {
    const { service, ask, mailer, seen } = setup();
    const { code, cookie } = await ask('carl@example.com');
    const request = { headers: cookie };

    expect(await service.exchangeCode('carl@example.com', code, { request })).toBeNull();
    expect(seen).toEqual([{ type: 'magic-link-refused', reason: 'refused', email: 'carl@example.com' }]);

    mailer.known.set('carl@example.com', { id: 'u3', email: 'carl@example.com' });
    expect(await service.exchangeCode('carl@example.com', code, { request })).toMatchObject({ accessToken: expect.any(String) });
  });
});

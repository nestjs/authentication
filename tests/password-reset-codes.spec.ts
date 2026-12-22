/**
 * The code emailed with a password reset link (`passwordReset.code`): what `request()` sends and
 * sets, what `resetWithCode()` accepts, what a guess costs, how the code and its link spend each
 * other, and that it is kept apart from sign-in codes.
 */
import { BadRequestException, ForbiddenException, Logger } from '@nestjs/common';
import { HttpAdapterHost } from '@nestjs/core';
import { ExecutionContextHost } from '@nestjs/core/internal';
import { describe, expect, it, vi } from 'vitest';
import {
  AuthenticationError,
  AuthenticationEvents,
  InMemoryEmailTokenStore,
  InMemoryMagicLinkCodeStore,
  InMemoryRefreshTokenStore,
  InMemorySessionStore,
  MfaService,
  PasswordHasher,
  PasswordResetError,
  PasswordResetHandler,
  PasswordResetService,
  SessionService,
  SignInService,
  TokenService,
  type AuthenticationEvent,
  type AuthenticationPasswordResetRefusedEvent,
  type PasswordResetAccount,
  type PasswordResetLink,
  type PasswordResetOptions,
} from '../lib/index.js';
import { AuthenticationScope } from '../lib/context/authentication-scope.service.js';
import { registryWith, storageWith } from './fixtures.js';

class Accounts extends PasswordResetHandler {
  readonly rows = new Map<string, PasswordResetAccount & { email: string }>([
    ['u1', { id: 'u1', email: 'ada@example.com', passwordHash: 'h1' }],
    ['u2', { id: 'u2', email: 'bob@example.com', passwordHash: 'h2' }],
  ]);
  readonly sent: PasswordResetLink[] = [];

  findUser(email: string) {
    const row = [...this.rows.values()].find((r) => r.email.toLowerCase() === email);
    return row ? { id: row.id, email: row.email, passwordHash: row.passwordHash } : null;
  }
  send(link: PasswordResetLink) {
    this.sent.push(link);
  }
  updatePassword(userId: string, passwordHash: string) {
    this.rows.get(userId)!.passwordHash = passwordHash;
  }
}

function setup(passwordReset: Partial<PasswordResetOptions> = {}) {
  let clock = 1_700_000_000_000;
  const accounts = new Accounts();
  const emailTokens = new InMemoryEmailTokenStore();
  const codes = new InMemoryMagicLinkCodeStore();
  const storage = storageWith({
    emailTokens,
    magicLinkCodes: codes,
    sessions: new InMemorySessionStore(),
    refreshTokens: new InMemoryRefreshTokenStore(),
  });
  const events = new AuthenticationEvents();
  const seen: AuthenticationEvent[] = [];
  events.events$.subscribe((event) => seen.push(event));

  const scope = new AuthenticationScope();
  const adapterHost = new HttpAdapterHost();
  adapterHost.httpAdapter = {
    appendHeader: (response: { cookies: string[] }, _name: string, value: string) => response.cookies.push(value),
  } as never;

  const options = {
    passwordReset: { url: 'https://app.test/reset', ttl: '1h' as const, code: true, now: () => clock, ...passwordReset },
  };
  const registry = registryWith(options, { passwordReset: accounts });
  const sessions = new SessionService(storage, { session: { cookie: { secure: false } } });
  const tokens = new TokenService(storage, { accessToken: { key: 'x'.repeat(32) } });
  const signIn = new SignInService(sessions, new MfaService(storage, {}), tokens, scope, adapterHost, events);
  const hasher = new PasswordHasher({ logN: 10 });
  const service = new PasswordResetService(storage, registry, hasher, sessions, tokens, signIn, options, events, scope, adapterHost);

  class Handler {
    handle() {}
  }
  /** Runs `fn` as the handler of a POST with these headers; the cookies it set come back. */
  const inRequest = async <R>(headers: Record<string, string>, fn: () => R | Promise<R>) => {
    const response = { cookies: [] as string[] };
    const context = new ExecutionContextHost([{ headers, method: 'POST' }, response], Handler, Handler.prototype.handle);
    context.setType('http');
    const result: { value?: R; error?: unknown } = await scope.run({ result: null, context }, async () => fn()).then(
      (value) => ({ value }),
      (error: unknown) => ({ error }),
    );
    return { ...result, cookies: response.cookies };
  };
  const cookieHeader = (setCookie: string) => ({ cookie: setCookie.split(';')[0] });
  /** Asks for a reset as a browser, and returns what it got: the mail, its code and the cookie to send back. */
  const ask = async (email: string, headers: Record<string, string> = {}) => {
    const before = accounts.sent.length;
    const requested = await inRequest(headers, () => service.request(email));
    await service.onModuleDestroy();
    const mail = accounts.sent.length > before ? accounts.sent.at(-1) : undefined;
    const cookie: Record<string, string> = requested.cookies[0] ? cookieHeader(requested.cookies[0]) : {};
    return { mail, code: mail?.code as string, cookie, setCookies: requested.cookies };
  };
  /** Resets with a code as the browser holding `cookie`. */
  const withCode = (cookie: Record<string, string>, email: string, code: string, password: string, signInToo = false) =>
    inRequest(cookie, () => service.resetWithCode(email, code, password, { signIn: signInToo }));
  const tokenOf = (link: PasswordResetLink) => new URL(link.url).searchParams.get('token')!;
  /** A code of the right length that is not `code`. */
  const wrong = (code: string) => (code === '000000' ? '111111' : '000000');

  return { service, accounts, codes, emailTokens, sessions, seen, inRequest, ask, withCode, tokenOf, wrong, tick: (ms: number) => (clock += ms) };
}

describe('a code emailed with the reset link', () => {
  it('goes to the handler with the link, six digits by default, and only when `passwordReset.code` is set', async () => {
    const { mail } = await setup().ask('ada@example.com');
    expect(mail!.code).toMatch(/^\d{6}$/);
    expect(mail!.url).toMatch(/^https:\/\/app\.test\/reset\?token=[\w-]{43}$/);

    const longer = await setup({ code: { length: 8 } }).ask('ada@example.com');
    expect(longer.mail!.code).toMatch(/^\d{8}$/);

    const off = await setup({ code: false }).ask('ada@example.com');
    expect(off.mail).not.toHaveProperty('code');
    expect(off.setCookies).toEqual([]);
  });

  it('checks its options at startup', () => {
    for (const [code, message] of [
      [{ length: 5 }, '`passwordReset.code.length` must be an integer from 6 to 10, but it is 5.'],
      [{ maxAttempts: 0 }, '`passwordReset.code.maxAttempts` must be an integer of at least 1, but it is 0.'],
      [{ maxPerEmail: 1.5 }, '`passwordReset.code.maxPerEmail` must be an integer of at least 1, but it is 1.5'],
    ] as const) {
      expect(() => setup({ code })).toThrow(message);
    }
  });

  it('refuses to check a code when codes are off', async () => {
    const { service } = setup({ code: false });
    await expect(service.resetWithCode('ada@example.com', '123456', 'a new password')).rejects.toThrow(
      'codes are not enabled. Set `passwordReset.code`',
    );
  });

  it('sets the new password where it was requested, spends the link with it, and clears the cookie', async () => {
    const { accounts, sessions, seen, ask, withCode, service, tokenOf } = setup();
    const laptop = await sessions.create('u1');
    const { mail, code, cookie } = await ask('ada@example.com');

    const done = await withCode(cookie, 'ada@example.com', code, 'a new password');
    expect(done.value).toEqual({ userId: 'u1' });
    expect(accounts.rows.get('u1')!.passwordHash).toMatch(/^\$scrypt\$/);
    await expect(sessions.validate(laptop.token)).resolves.toBeNull();
    expect(seen.filter((event) => event.type === 'password-reset')).toEqual([{ type: 'password-reset', userId: 'u1' }]);
    expect(done.cookies).toEqual([expect.stringMatching(/^__Host-password_reset_tx=; .*Max-Age=0/)]);

    // One email resets once: neither the link nor the code works again.
    expect(await service.reset(tokenOf(mail!), 'another password')).toBeNull();
    expect((await withCode(cookie, 'ada@example.com', code, 'another password')).value).toBeNull();
  });

  it('signs in afterwards with `signIn`, and refuses a cross-origin request before counting a guess', async () => {
    const { codes, ask, withCode, inRequest, service } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    const crossSite = await inRequest({ ...cookie, host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' }, () =>
      service.resetWithCode('ada@example.com', code, 'a new password', { signIn: true }),
    );
    expect(crossSite.error).toEqual(new ForbiddenException('Cross-origin sign-in refused'));
    expect(attempt).not.toHaveBeenCalled();

    const done = await withCode(cookie, 'ada@example.com', code, 'a new password', true);
    expect(done.value).toMatchObject({ userId: 'u1', signedIn: { session: { userId: 'u1' } } });
  });

  it('refuses a cross-origin `request` passed outside HTTP with `signIn`, before counting a guess', async () => {
    const { service, ask, codes, accounts } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');
    const crossSite = { headers: { ...cookie, host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' } };

    await expect(service.resetWithCode('ada@example.com', code, 'a new password', { signIn: true, request: crossSite })).rejects.toEqual(
      new ForbiddenException('Cross-origin sign-in refused'),
    );
    expect(attempt).not.toHaveBeenCalled();
    expect(accounts.rows.get('u1')!.passwordHash).toBe('h1');

    const own = { headers: { ...cookie, host: 'app.test', origin: 'https://app.test', 'sec-fetch-site': 'same-origin' } };
    expect(await service.resetWithCode('ada@example.com', code, 'a new password', { signIn: true, request: own })).toMatchObject({
      userId: 'u1',
      signedIn: { session: { userId: 'u1' } },
    });
  });

  it('refuses a cross-origin request with `signIn` before the password changes, also when the handler passes a `request` with only the cookie', async () => {
    const { service, ask, inRequest, codes, accounts } = setup();
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');
    const crossSite = { ...cookie, host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' };

    const refused = await inRequest(crossSite, () =>
      service.resetWithCode('ada@example.com', code, 'a new password', { signIn: true, request: { headers: cookie } }),
    );
    expect(refused.error).toEqual(new ForbiddenException('Cross-origin sign-in refused'));
    expect(attempt).not.toHaveBeenCalled();
    expect(accounts.rows.get('u1')!.passwordHash).toBe('h1');
  });

  it('sets the transaction cookie for every well-formed address, with or without an account, and stores nothing for the unknown', async () => {
    const { ask, codes } = setup();
    const save = vi.spyOn(codes, 'saveMagicLinkCode');

    const unknown = await ask('nobody@example.com');
    expect(unknown.mail).toBeUndefined();
    expect(unknown.setCookies).toEqual([expect.stringMatching(/^__Host-password_reset_tx=[\w-]{12}\.[\w-]{43}; Max-Age=3600; Path=\/; HttpOnly; Secure; SameSite=Lax$/)]);
    expect(save).not.toHaveBeenCalled();

    const known = await ask('ada@example.com');
    expect(known.setCookies[0]!.replace(/=[^;]*/, '=')).toBe(unknown.setCookies[0]!.replace(/=[^;]*/, '='));

    const malformed = await ask('not an address');
    expect(malformed.setCookies).toEqual([]);
  });

  it('keeps the secrets of the last five resets the browser asked for: a "resend" leaves the code before it usable', async () => {
    const { ask, withCode } = setup({ code: { maxPerEmail: 10 } });
    const first = await ask('ada@example.com');
    const second = await ask('ada@example.com', first.cookie);
    expect(second.cookie.cookie.split('~')).toHaveLength(2);

    expect((await withCode(second.cookie, 'ada@example.com', first.code, 'a new password')).value).toEqual({ userId: 'u1' });
  });
});

describe('a code bound to the browser that asked', () => {
  it('throws a PasswordResetError (401, not_this_browser) without a transaction cookie, before anything is counted', async () => {
    const { ask, withCode, codes } = setup({ code: { maxAttempts: 1 } });
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    for (let i = 0; i < 3; i++) {
      const refused = await withCode({}, 'ada@example.com', code, 'a new password');
      expect(refused.error).toBeInstanceOf(PasswordResetError);
      expect(refused.error).toBeInstanceOf(AuthenticationError);
      expect(refused.error).toMatchObject({ status: 401, code: 'not_this_browser', message: expect.stringContaining('Enter the code in the browser') });
    }
    expect(attempt).not.toHaveBeenCalled();
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toEqual({ userId: 'u1' });
  });

  it('refuses a code read from the mail in another browser, whose cookie holds other secrets', async () => {
    const { ask, withCode } = setup();
    const victim = await ask('ada@example.com');
    const attacker = await ask('bob@example.com');

    expect((await withCode(attacker.cookie, 'ada@example.com', victim.code, 'a new password')).value).toBeNull();
    expect((await withCode(victim.cookie, 'ada@example.com', victim.code, 'a new password')).value).toEqual({ userId: 'u1' });
  });

  it('works on any device with `bindToBrowser: false`, which sets no cookie', async () => {
    const { ask, service } = setup({ bindToBrowser: false });
    const { code, setCookies } = await ask('ada@example.com');
    expect(setCookies).toEqual([]);

    expect(await service.resetWithCode('ada@example.com', code, 'a new password')).toEqual({ userId: 'u1' });
  });

  it('reads the cookie from `request` outside an HTTP handler', async () => {
    const { ask, service } = setup();
    const { code, cookie } = await ask('ada@example.com');

    expect(await service.resetWithCode('ada@example.com', code, 'a new password', { request: { headers: cookie } })).toEqual({ userId: 'u1' });
  });
});

describe('guessing a code', () => {
  it('takes `maxAttempts` guesses, then stops working, while the link of the same email still resets', async () => {
    const { ask, withCode, wrong, service, tokenOf } = setup({ code: { maxAttempts: 3 } });
    const { mail, code, cookie } = await ask('ada@example.com');

    for (let i = 0; i < 3; i++) {
      expect((await withCode(cookie, 'ada@example.com', wrong(code), 'a new password')).value).toBeNull();
    }
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toBeNull();
    expect(await service.reset(tokenOf(mail!), 'a new password')).toEqual({ userId: 'u1' });
  });

  it('does not count what a code could not be: another length, letters, a malformed address, a password the hasher refuses', async () => {
    const { ask, withCode, codes } = setup({ code: { maxAttempts: 1 } });
    const { code, cookie } = await ask('ada@example.com');
    const attempt = vi.spyOn(codes, 'attemptMagicLinkCodes');

    for (const [email, guess, password] of [
      ['ada@example.com', '12345', 'a new password'],
      ['ada@example.com', 'abcdef', 'a new password'],
      ['not an address', code, 'a new password'],
      ['ada@example.com', code, ''],
      ['ada@example.com', code, 'x'.repeat(4097)],
    ]) {
      expect((await withCode(cookie, email!, guess!, password!)).value).toBeNull();
    }
    expect(attempt).not.toHaveBeenCalled();
    expect((await withCode(cookie, 'ada@example.com', ` ${code.slice(0, 3)}-${code.slice(3)} `, 'a new password')).value).toEqual({ userId: 'u1' });
  });

  it('counts every guess before checking it: of parallel requests with the right code, one resets', async () => {
    const { ask, withCode } = setup({ code: { maxAttempts: 10 } });
    const { code, cookie } = await ask('ada@example.com');

    const results = await Promise.all(Array.from({ length: 5 }, () => withCode(cookie, 'ada@example.com', code, 'a new password')));
    expect(results.filter((result) => result.value)).toEqual([expect.objectContaining({ value: { userId: 'u1' } })]);
  });

  it('expires with its link', async () => {
    const { ask, withCode, tick } = setup();
    const { code, cookie } = await ask('ada@example.com');
    tick(60 * 60 * 1000);

    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toBeNull();
  });
});

describe('codes per address', () => {
  it('caps the pending codes of an address: past `maxPerEmail`, the mail carries the link alone', async () => {
    const { ask } = setup({ code: { maxPerEmail: 2 } });
    const sent = [await ask('ada@example.com'), await ask('ada@example.com'), await ask('ada@example.com')];

    expect(sent.map(({ mail }) => typeof mail!.code)).toEqual(['string', 'string', 'undefined']);
    expect(sent[2]!.mail!.url).toMatch(/\?token=/);
  });

  it('counts sign-in codes apart: an address at its cap of sign-in codes still gets a reset code, and neither finds the other', async () => {
    const { ask, codes, withCode } = setup({ code: { maxPerEmail: 1 } });
    const signInCode = { id: 's1', key: 'k', hash: 'h', linkId: 'l', email: 'ada@example.com', attempts: 0 };
    expect(await codes.saveMagicLinkCode({ ...signInCode, createdAt: new Date(1_700_000_000_000), expiresAt: new Date(1_800_000_000_000) }, 1)).toBe(true);

    const { code, cookie } = await ask('ada@example.com');
    expect(code).toMatch(/^\d{6}$/);
    expect((await codes.attemptMagicLinkCodes('k')).map((record) => record.id)).toEqual(['s1']);
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toEqual({ userId: 'u1' });
  });

  it('works with a store that keeps no `purpose`, where the two kinds share one cap', async () => {
    const { ask, withCode, codes } = setup({ code: { maxPerEmail: 2 } });
    const save = codes.saveMagicLinkCode.bind(codes);
    codes.saveMagicLinkCode = ({ purpose: _, ...record }, maxPerEmail) => save(record, maxPerEmail);
    const expiresAt = new Date(1_700_000_900_000);
    await codes.saveMagicLinkCode({ id: 's1', key: 'k', hash: 'h', linkId: 'l', email: 'ada@example.com', attempts: 0, createdAt: new Date(1_700_000_000_000), expiresAt }, 2);

    const { code, cookie } = await ask('ada@example.com');
    expect((await ask('ada@example.com')).code).toBeUndefined();
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toEqual({ userId: 'u1' });
    expect((await codes.attemptMagicLinkCodes('k')).map((record) => record.id)).toEqual(['s1']);
  });

  it('stores the code hashed, with its purpose, under the address the account has stored', async () => {
    const { ask, codes, accounts } = setup({ bindToBrowser: false });
    accounts.rows.get('u1')!.email = 'Ada@Example.com';
    const save = vi.spyOn(codes, 'saveMagicLinkCode');
    const { code } = await ask('ada@example.com');

    const [[record]] = save.mock.calls;
    expect(record).toMatchObject({ purpose: 'password-reset', email: 'ada@example.com', attempts: 0 });
    expect(JSON.stringify(record)).not.toContain(code);
  });
});

describe('a code and its link spend each other', () => {
  it('a reset with the link spends its code', async () => {
    const { ask, withCode, service, tokenOf } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');

    expect(await service.reset(tokenOf(mail!), 'a new password')).toEqual({ userId: 'u1' });
    expect((await withCode(cookie, 'ada@example.com', code, 'another password')).value).toBeNull();
  });

  it('a reset with the link frees its code\'s place under `maxPerEmail`', async () => {
    const { ask, service, tokenOf } = setup({ code: { maxPerEmail: 1 } });
    const first = await ask('ada@example.com');
    expect(await service.reset(tokenOf(first.mail!), 'a new password')).toEqual({ userId: 'u1' });

    const next = await ask('ada@example.com');
    expect(next.code).toMatch(/^\d{6}$/);
  });

  it('a password changed since the request refuses the code, as it refuses the link', async () => {
    const { ask, withCode, accounts } = setup();
    const { code, cookie } = await ask('ada@example.com');
    accounts.rows.get('u1')!.passwordHash = 'changed elsewhere';

    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toBeNull();
    expect(accounts.rows.get('u1')!.passwordHash).toBe('changed elsewhere');
  });

  it('a password validateNewPassword() refuses gives the code and its link back, without counting the guess', async () => {
    const { ask, withCode, accounts, service, tokenOf, sessions } = setup({ code: { maxAttempts: 1 } });
    accounts.validateNewPassword = (_account, password) => {
      if (password === 'the old one') {
        throw new BadRequestException('Choose a password you have not used before');
      }
    };
    const laptop = await sessions.create('u1');
    const { mail, code, cookie } = await ask('ada@example.com');

    const refused = await withCode(cookie, 'ada@example.com', code, 'the old one');
    expect(refused.error).toEqual(new BadRequestException('Choose a password you have not used before'));
    expect(accounts.rows.get('u1')!.passwordHash).toBe('h1');
    await expect(sessions.validate(laptop.token)).resolves.toMatchObject({ userId: 'u1' });

    // With one guess allowed, the code would be locked if the refused password had counted.
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).value).toEqual({ userId: 'u1' });
    expect(await service.reset(tokenOf(mail!), 'another password')).toBeNull();
  });
});

describe('a code and its link used at the same time', () => {
  /** Holds the first reset at `validateNewPassword()`, with the link taken, until `release()`; `fails` makes it throw there. */
  function holdFirst(accounts: Accounts, fails: boolean) {
    let enter!: () => void;
    let release!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const released = new Promise<void>((resolve) => (release = resolve));
    let first = true;
    accounts.validateNewPassword = async () => {
      if (!first) {
        return;
      }
      first = false;
      enter();
      await released;
      if (fails) {
        throw new Error('the database is unavailable');
      }
    };
    return { entered, release };
  }

  it('refuses the link while a code reset is running, and only the code sets a password', async () => {
    const { ask, withCode, service, tokenOf, accounts, seen } = setup();
    const { mail, code, cookie } = await ask('ada@example.com');
    const { entered, release } = holdFirst(accounts, false);
    const update = vi.spyOn(accounts, 'updatePassword');

    const running = withCode(cookie, 'ada@example.com', code, 'set with the code');
    await entered;
    expect(await service.reset(tokenOf(mail!), 'set with the link')).toBeNull();
    release();

    expect((await running).value).toEqual({ userId: 'u1' });
    expect(await service.reset(tokenOf(mail!), 'set with the link')).toBeNull();
    expect(update).toHaveBeenCalledTimes(1);
    expect(seen.filter((event) => event.type === 'password-reset')).toHaveLength(1);
  });

  it('refuses the link while a code reset is running, and gives both back when it fails', async () => {
    for (const next of ['link', 'code'] as const) {
      const { ask, withCode, service, tokenOf, accounts } = setup({ code: { maxAttempts: 1 } });
      const { mail, code, cookie } = await ask('ada@example.com');
      const { entered, release } = holdFirst(accounts, true);

      const running = withCode(cookie, 'ada@example.com', code, 'set with the code');
      await entered;
      expect(await service.reset(tokenOf(mail!), 'set with the link')).toBeNull();
      release();

      expect((await running).error).toEqual(new Error('the database is unavailable'));
      expect(accounts.rows.get('u1')!.passwordHash).toBe('h1');
      const retried = next === 'link' ? await service.reset(tokenOf(mail!), 'a retry') : (await withCode(cookie, 'ada@example.com', code, 'a retry')).value;
      expect(retried, next).toEqual({ userId: 'u1' });
    }
  });

  it('refuses the code while a link reset is running, and leaves it and its cookie for when that fails', async () => {
    for (const fails of [true, false]) {
      const { ask, withCode, service, tokenOf, accounts } = setup();
      const { mail, code, cookie } = await ask('ada@example.com');
      const { entered, release } = holdFirst(accounts, fails);

      const running = service.reset(tokenOf(mail!), 'set with the link').catch((error: Error) => error);
      await entered;
      const refused = await withCode(cookie, 'ada@example.com', code, 'set with the code');
      expect(refused).toMatchObject({ value: null, cookies: [] });
      release();

      expect(await running).toEqual(fails ? new Error('the database is unavailable') : { userId: 'u1' });
      expect((await withCode(cookie, 'ada@example.com', code, 'a retry')).value).toEqual(fails ? { userId: 'u1' } : null);
    }
  });
});

describe('requesting a code', () => {
  it('outside an HTTP handler, mails the link alone and warns: no client could hold the secret', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => {});
    try {
      const { service, accounts } = setup();
      service.request('ada@example.com');
      await service.onModuleDestroy();
      expect(accounts.sent).toHaveLength(1);
      expect(accounts.sent[0]).not.toHaveProperty('code');
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('no HTTP response to set the transaction cookie on'));

      // Unbound, there is no secret to hold: the code is mailed.
      const unbound = setup({ bindToBrowser: false });
      unbound.service.request('ada@example.com');
      await unbound.service.onModuleDestroy();
      expect(unbound.accounts.sent[0]!.code).toMatch(/^\d{6}$/);
    } finally {
      warn.mockRestore();
    }
  });

  it("refuses another site's page, whatever the address, when the code is bound; link-only and unbound apps are unchanged", async () => {
    const crossSite = { host: 'app.test', origin: 'https://evil.test', 'sec-fetch-site': 'cross-site' };
    const bound = setup();
    for (const email of ['ada@example.com', 'nobody@example.com']) {
      const refused = await bound.inRequest(crossSite, () => bound.service.request(email));
      expect(refused.error).toEqual(new ForbiddenException('Cross-origin sign-in refused'));
      expect(refused.cookies).toEqual([]);
    }
    await bound.service.onModuleDestroy();
    expect(bound.accounts.sent).toEqual([]);

    for (const options of [{ code: false }, { bindToBrowser: false }] as const) {
      const { inRequest, service, accounts } = setup(options);
      expect((await inRequest(crossSite, () => service.request('ada@example.com'))).error).toBeUndefined();
      await service.onModuleDestroy();
      expect(accounts.sent).toHaveLength(1);
    }
  });

  it('finds the code by the address typed, and caps it by the address the account has stored', async () => {
    const { ask, accounts, withCode } = setup({ code: { maxPerEmail: 1 } });
    // A lookup that ignores dots: both spellings find Ada.
    accounts.findUser = (email: string) => {
      const row = accounts.rows.get('u1')!;
      return email.replaceAll('.', '') === row.email.replaceAll('.', '') ? { ...row } : null;
    };
    const dotted = await ask('a.da@example.com');
    expect(dotted.mail!.email).toBe('ada@example.com');
    expect(dotted.code).toMatch(/^\d{6}$/);
    const plain = await ask('ada@example.com');
    expect(plain.mail!.code).toBeUndefined();

    expect((await withCode(dotted.cookie, 'ada@example.com', dotted.code, 'a new password')).value).toBeNull();
    expect((await withCode(dotted.cookie, 'a.da@example.com', dotted.code, 'a new password')).value).toEqual({ userId: 'u1' });
  });
});

describe('giving a right code back', () => {
  it('when hashPassword() throws: the code, its guess and the link all come back', async () => {
    const { ask, withCode, accounts, service, tokenOf } = setup({ code: { maxAttempts: 1 } });
    accounts.hashPassword = () => {
      throw new Error('hasher down');
    };
    const { mail, code, cookie } = await ask('ada@example.com');

    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).error).toEqual(new Error('hasher down'));
    expect((await withCode(cookie, 'ada@example.com', code, 'a new password')).error).toEqual(new Error('hasher down'));
    delete (accounts as Partial<Accounts>).hashPassword;
    expect(await service.reset(tokenOf(mail!), 'a new password')).toEqual({ userId: 'u1' });
  });

  it('takes the guess back from every code it was counted on, unbound codes of the address included', async () => {
    const { ask, accounts, service } = setup({ bindToBrowser: false, code: { maxAttempts: 1, maxPerEmail: 2 } });
    accounts.validateNewPassword = (_account, password) => {
      if (password === 'too weak') {
        throw new BadRequestException('Too weak');
      }
    };
    const first = await ask('ada@example.com');
    const second = await ask('ada@example.com');

    await expect(service.resetWithCode('ada@example.com', first.code, 'too weak')).rejects.toThrow('Too weak');
    // Unbound, both codes share a key, so the guess was counted on both: with one guess each, the second would be locked.
    expect(await service.resetWithCode('ada@example.com', second.code, 'a new password')).toEqual({ userId: 'u1' });
  });
});

describe('the password-reset-refused event', () => {
  it('says why a code set no password', async () => {
    const { ask, withCode, wrong, seen, tick, accounts } = setup({ code: { maxAttempts: 2 } });
    /** The refusals since the last call. */
    const reasons = () =>
      seen.splice(0).filter((event): event is AuthenticationPasswordResetRefusedEvent => event.type === 'password-reset-refused');
    const { code, cookie } = await ask('ada@example.com');

    await withCode({}, 'ada@example.com', code, 'a new password');
    expect(reasons()).toEqual([{ type: 'password-reset-refused', reason: 'not-this-browser' }]);
    await withCode(cookie, 'ada@example.com', '12', 'a new password');
    await withCode(cookie, 'bob@example.com', code, 'a new password');
    expect(reasons()).toEqual([
      { type: 'password-reset-refused', reason: 'unknown' },
      { type: 'password-reset-refused', reason: 'unknown' },
    ]);
    await withCode(cookie, 'ada@example.com', wrong(code), 'a new password');
    expect(reasons()).toEqual([{ type: 'password-reset-refused', reason: 'code', email: 'ada@example.com' }]);
    await withCode(cookie, 'ada@example.com', wrong(code), 'a new password');
    await withCode(cookie, 'ada@example.com', code, 'a new password');
    expect(reasons().map((event) => event.reason)).toEqual(['code', 'locked']);

    const again = await ask('ada@example.com', cookie);
    accounts.rows.get('u1')!.passwordHash = 'changed elsewhere';
    await withCode(again.cookie, 'ada@example.com', again.code, 'a new password');
    expect(reasons()).toEqual([{ type: 'password-reset-refused', reason: 'refused', email: 'ada@example.com' }]);

    const late = await ask('ada@example.com', again.cookie);
    tick(60 * 60 * 1000);
    await withCode(late.cookie, 'ada@example.com', late.code, 'a new password');
    expect(reasons()).toEqual([{ type: 'password-reset-refused', reason: 'expired', email: 'ada@example.com' }]);
  });
});

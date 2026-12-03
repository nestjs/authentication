/**
 * Passkey sign-in over HTTP, on Express and Fastify: the transaction cookie a browser receives
 * (`__Host-passkey_tx`, cleared once the challenge is settled), a challenge answered by another
 * browser or started by another site's page, a replayed counter, and the session a passkey signs in.
 */
import {
  Body,
  Controller,
  Get,
  HttpCode,
  Injectable,
  Module,
  Post,
  UnauthorizedException,
  type INestApplication,
} from '@nestjs/common';
import request from 'supertest';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';
import { adapters, createApp } from './support/adapters.js';
import {
  Authenticator,
  RP_ID,
  ORIGIN,
} from './support/webauthn-authenticator.js';
import {
  AuthenticationEvents,
  AuthenticationModule,
  AuthenticationRegistry,
  CurrentUser,
  MfaService,
  PasskeyService,
  Public,
  SessionCookieProvider,
  type AuthenticationEvent,
  type PasskeyAuthenticationResponse,
  type PasskeyOptions,
  type SessionRecord,
} from '../lib/index.js';

@Injectable()
class SessionAuth extends SessionCookieProvider<{ id: string }> {
  constructor(registry: AuthenticationRegistry) {
    super();
    registry.registerProvider(this);
  }
  validate(session: SessionRecord) {
    return { id: session.userId };
  }
}

@Public()
@Controller('auth/passkey')
class PasskeyController {
  constructor(private readonly passkeys: PasskeyService) {}

  @Post('options')
  @HttpCode(200)
  options() {
    return this.passkeys.authenticationOptions();
  }

  @Post('authenticate')
  @HttpCode(200)
  async authenticate(@Body() body: PasskeyAuthenticationResponse) {
    const issued = await this.passkeys.authenticate(body);
    if (!issued) {
      throw new UnauthorizedException('Passkey refused');
    }
    return { userId: issued.session.userId, mfa: issued.session.mfa };
  }
}

@Controller('me')
class MeController {
  @Get()
  me(@CurrentUser('id') id: string) {
    return { id };
  }
}

const user = { id: 'user-1', name: 'ada@example.com' };

function appModule(passkey: Partial<PasskeyOptions> = {}, mfa = false) {
  @Module({
    imports: [
      AuthenticationModule.forRoot({
        passkey: { rpId: RP_ID, rpName: 'App', origins: [ORIGIN], ...passkey },
        ...(mfa && { mfa: { encryption: false } }),
      }),
    ],
    controllers: [PasskeyController, MeController],
    providers: [SessionAuth],
  })
  class PasskeyAppModule {}
  return PasskeyAppModule;
}

const setCookies = (res: request.Response) =>
  ([] as string[]).concat(res.headers['set-cookie'] ?? []);
const cookieNamed = (res: request.Response, name: string) =>
  setCookies(res).find((c) => c.startsWith(`${name}=`));

/** Registering needs the signed-in user, so tests go through the service. */
async function register(
  app: INestApplication,
  userId: string,
  authenticator: Authenticator,
) {
  const service = app.get(PasskeyService);
  const options = await service.registrationOptions({
    id: userId,
    name: userId,
  });
  await service.verifyRegistration(
    userId,
    authenticator.register(options.challenge),
  );
}

describe.each(adapters.map((a) => a.name))('passkeys (%s)', (adapter) => {
  describe('bound to the browser (the default)', () => {
    let app: INestApplication;
    let authenticator: Authenticator;
    const events: AuthenticationEvent[] = [];
    const http = () => request(app.getHttpServer());

    beforeAll(async () => {
      app = await createApp(adapter, appModule());
      app
        .get(AuthenticationEvents)
        .events$.subscribe((event) => events.push(event));
    });
    afterAll(() => app.close());
    beforeEach(async () => {
      events.length = 0;
      authenticator = new Authenticator('ES256');
      await register(app, user.id, authenticator);
    });

    async function ask(cookie?: string) {
      const req = http().post('/auth/passkey/options');
      const res = await (cookie ? req.set('Cookie', cookie) : req).expect(200);
      const setCookie = cookieNamed(res, '__Host-passkey_tx')!;
      return {
        setCookie,
        tx: setCookie.split(';')[0],
        challenge: res.body.challenge as string,
      };
    }

    it('sets a __Host- transaction cookie for the challenge’s lifetime, and clears it once settled', async () => {
      const { setCookie, tx, challenge } = await ask();
      expect(setCookie).toMatch(/HttpOnly/i);
      expect(setCookie).toMatch(/SameSite=Lax/i);
      expect(setCookie).toMatch(/Max-Age=300/i);

      const signedIn = await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', tx)
        .send(authenticator.assert(challenge, null))
        .expect(200, { userId: user.id });
      expect(cookieNamed(signedIn, '__Host-passkey_tx')).toMatch(
        /^__Host-passkey_tx=;.*Max-Age=0/i,
      );
      await http()
        .get('/me')
        .set('Cookie', cookieNamed(signedIn, '__Host-sid')!.split(';')[0])
        .expect(200, { id: user.id });
      expect(events).toContainEqual(
        expect.objectContaining({
          type: 'sign-in',
          userId: user.id,
          method: 'passkey',
        }),
      );
    });

    it('refuses an assertion from another browser, and leaves the challenge for the one that asked', async () => {
      const { tx, challenge } = await ask();
      const assertion = authenticator.assert(challenge, null);

      await http()
        .post('/auth/passkey/authenticate')
        .send(assertion)
        .expect(401);
      expect(events).toContainEqual({
        type: 'passkey-refused',
        reason: 'browser',
      });
      // The cookie of another challenge does not help either.
      const other = await ask();
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', other.tx)
        .send(assertion)
        .expect(401);

      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', tx)
        .send(assertion)
        .expect(200, { userId: user.id });
    });

    it('keeps the earlier challenge usable when the browser asks again (two tabs)', async () => {
      const first = await ask();
      // The browser sends its cookie with the second request, and the response adds to it.
      const second = await ask(first.tx);
      const both = second.tx;
      expect(both).toContain('~');

      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', both)
        .send(authenticator.assert(first.challenge, null))
        .expect(200);
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', both)
        .send(authenticator.assert(second.challenge, null))
        .expect(200);
    });

    it('refuses to start a sign-in for another site’s page, and sets no cookie', async () => {
      const res = await http()
        .post('/auth/passkey/options')
        .set('Origin', 'https://evil.test')
        .expect(403);
      expect(cookieNamed(res, '__Host-passkey_tx')).toBeUndefined();
    });

    it('refuses an assertion posted from another site’s page, before the challenge is spent', async () => {
      const { tx, challenge } = await ask();
      const assertion = authenticator.assert(challenge, null);
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', tx)
        .set('Origin', 'https://evil.test')
        .send(assertion)
        .expect(403);
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', tx)
        .send(assertion)
        .expect(200);
    });

    it('refuses a challenge used twice, and a replayed counter', async () => {
      const counted = new Authenticator('ES256');
      await register(app, 'user-2', counted);

      const first = await ask();
      const assertion = counted.assert(first.challenge, null, { counter: 5 });
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', first.tx)
        .send(assertion)
        .expect(200, { userId: 'user-2' });
      // The same challenge again: it was consumed, and its cookie entry is gone.
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', first.tx)
        .send(assertion)
        .expect(401);
      // It is the challenge that refuses the replay, before the counter is looked at.
      expect(events).toContainEqual({
        type: 'passkey-refused',
        reason: 'challenge',
      });

      const second = await ask();
      await http()
        .post('/auth/passkey/authenticate')
        .set('Cookie', second.tx)
        .send(counted.assert(second.challenge, null, { counter: 5 }))
        .expect(401);
      expect(events).toContainEqual({
        type: 'passkey-refused',
        reason: 'counter',
      });
    });
  });

  describe('with a second factor configured', () => {
    it('does not skip TOTP: an enrolled user gets a pending session, anyone else a full one', async () => {
      const app = await createApp(adapter, appModule({}, true));
      const http = () => request(app.getHttpServer());
      const signIn = async (userId: string) => {
        const authenticator = new Authenticator('ES256');
        await register(app, userId, authenticator);
        const asked = await http().post('/auth/passkey/options').expect(200);
        const tx = cookieNamed(asked, '__Host-passkey_tx')!.split(';')[0];
        const res = await http()
          .post('/auth/passkey/authenticate')
          .set('Cookie', tx)
          .send(authenticator.assert(asked.body.challenge, null))
          .expect(200);
        return { body: res.body, sid: cookieNamed(res, '__Host-sid')!.split(';')[0] };
      };

      const mfa = app.get(MfaService);
      const { secret } = await mfa.enroll('enrolled', 'enrolled@example.com');
      await mfa.confirm('enrolled', hotp(base32Decode(secret), Math.floor(Date.now() / 30_000)));

      const enrolled = await signIn('enrolled');
      expect(enrolled.body).toEqual({ userId: 'enrolled', mfa: 'pending' });
      await http().get('/me').set('Cookie', enrolled.sid).expect(401);

      const plain = await signIn('not-enrolled');
      expect(plain.body).toEqual({ userId: 'not-enrolled' });
      await http().get('/me').set('Cookie', plain.sid).expect(200, { id: 'not-enrolled' });
      await app.close();
    });
  });

  describe('with a cookie Domain', () => {
    it('is named passkey_tx, without the __Host- prefix its attributes rule out', async () => {
      const app = await createApp(
        adapter,
        appModule({ cookie: { domain: 'example.com' } }),
      );
      const res = await request(app.getHttpServer())
        .post('/auth/passkey/options')
        .expect(200);
      expect(cookieNamed(res, 'passkey_tx')).toMatch(/Domain=example\.com/i);
      await app.close();
    });
  });

  describe('bindToBrowser: false', () => {
    it('sets no cookie, and signs in whichever browser answers', async () => {
      const app = await createApp(adapter, appModule({ bindToBrowser: false }));
      const authenticator = new Authenticator('ES256');
      await register(app, user.id, authenticator);

      const res = await request(app.getHttpServer())
        .post('/auth/passkey/options')
        .expect(200);
      expect(setCookies(res)).toEqual([]);
      await request(app.getHttpServer())
        .post('/auth/passkey/authenticate')
        .send(authenticator.assert(res.body.challenge, null))
        .expect(200, { userId: user.id });
      await app.close();
    });
  });
});

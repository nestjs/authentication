/**
 * The code emailed with a magic link over HTTP, on Express and Fastify: a browser that types it
 * gets a session, a token client that sends it (with the transaction cookie it was given, and its
 * second factor) gets tokens, and each is refused where the other browser or a wrong code tries.
 */
import { Body, Controller, Get, HttpCode, Injectable, Module, Post, UnauthorizedException, type INestApplication } from '@nestjs/common';
import request from 'supertest';
import { adapters, createApp } from './support/adapters.js';
import {
  AuthenticationModule,
  AuthenticationRegistry,
  CurrentUser,
  JwtBearerProvider,
  MagicLinkHandler,
  MagicLinkService,
  MfaService,
  Public,
  SessionCookieProvider,
  type JwtClaims,
  type MagicLink,
  type SessionRecord,
} from '../lib/index.js';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';

let clock = Date.UTC(2026, 0, 1);
const outbox: MagicLink[] = [];

@Injectable()
class LinkMailer extends MagicLinkHandler {
  constructor(registry: AuthenticationRegistry) {
    super();
    registry.registerHandler('magicLink', this);
  }
  send(link: MagicLink) {
    outbox.push(link);
  }
  resolveUser(email: string) {
    return { id: email.split('@')[0], email };
  }
}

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

@Injectable()
class BearerAuth extends JwtBearerProvider<{ id: string }> {
  constructor(registry: AuthenticationRegistry) {
    super();
    registry.registerProvider(this, { order: 1 });
  }
  validate(claims: JwtClaims) {
    return { id: claims.sub! };
  }
}

@Public()
@Controller('auth/magic')
class MagicLinkController {
  constructor(private readonly magicLinkService: MagicLinkService) {}

  @Post()
  @HttpCode(202)
  async request(@Body('email') email: string) {
    await this.magicLinkService.create(email);
  }

  /** A browser: the code becomes a session. */
  @Post('code')
  @HttpCode(200)
  async code(@Body() body: { email: string; code: string }) {
    if (!(await this.magicLinkService.consumeCode(body.email, body.code))) {
      throw new UnauthorizedException('Invalid or expired code');
    }
  }

  /** A token client: the code and the second factor, in one call, become tokens. */
  @Post('token')
  @HttpCode(200)
  async token(@Body() body: { email: string; code: string; totp?: string }) {
    const tokens = await this.magicLinkService.exchangeCode(body.email, body.code, { secondFactor: { code: body.totp } });
    if (!tokens) {
      throw new UnauthorizedException('Invalid or expired code');
    }
    return tokens;
  }
}

@Controller('me')
class MeController {
  @Get()
  me(@CurrentUser('id') id: string) {
    return { id };
  }
}

@Module({
  imports: [
    AuthenticationModule.forRoot({
      magicLink: { url: 'https://example.com/magic', code: true, now: () => clock },
      accessToken: { key: 'k'.repeat(32) },
      mfa: { encryption: false, now: () => clock },
    }),
  ],
  controllers: [MagicLinkController, MeController],
  providers: [LinkMailer, SessionAuth, BearerAuth],
})
class AppModule {}

const setCookies = (res: request.Response) => ([] as string[]).concat(res.headers['set-cookie'] ?? []);
const cookieNamed = (res: request.Response, name: string) => setCookies(res).find((c) => c.startsWith(`${name}=`));

describe.each(adapters.map((a) => a.name))('magic link codes (%s)', (adapter) => {
  let app: INestApplication;
  const http = () => request(app.getHttpServer());

  beforeAll(async () => {
    app = await createApp(adapter, AppModule);
  });
  afterAll(() => app.close());

  /** Asks for a link as one client, and returns what its mail carried and the cookie it keeps. */
  async function ask(email: string) {
    const res = await http().post('/auth/magic').send({ email }).expect(202);
    return { tx: cookieNamed(res, '__Host-magic_link_tx')!.split(';')[0], code: outbox.at(-1)!.code! };
  }

  it('emails a code with the link, and signs the browser that asked in with it', async () => {
    const { tx, code } = await ask('ada@example.com');
    expect(code).toMatch(/^\d{6}$/);

    const signedIn = await http().post('/auth/magic/code').set('Cookie', tx).send({ email: 'Ada@Example.com', code }).expect(200);
    expect(cookieNamed(signedIn, '__Host-magic_link_tx')).toMatch(/^__Host-magic_link_tx=;.*Max-Age=0/i);
    await http().get('/me').set('Cookie', cookieNamed(signedIn, '__Host-sid')!.split(';')[0]).expect(200, { id: 'ada' });

    await http().post('/auth/magic/code').set('Cookie', tx).send({ email: 'ada@example.com', code }).expect(401);
  });

  it('gives a token client that sends its transaction cookie back a token pair, once', async () => {
    const { tx, code } = await ask('grace@example.com');

    const issued = await http().post('/auth/magic/token').set('Cookie', tx).send({ email: 'grace@example.com', code }).expect(200);
    expect(issued.body).toEqual({ accessToken: expect.any(String), refreshToken: expect.stringMatching(/^[\w-]{43}$/), expiresIn: 900 });
    expect(cookieNamed(issued, '__Host-sid')).toBeUndefined();
    await http().get('/me').set('Authorization', `Bearer ${issued.body.accessToken}`).expect(200, { id: 'grace' });

    await http().post('/auth/magic/token').set('Cookie', tx).send({ email: 'grace@example.com', code }).expect(401);
  });

  it('answers a client that did not ask with `not_this_browser`, and a wrong code with a plain 401', async () => {
    const { tx, code } = await ask('linus@example.com');
    const wrong = code === '000000' ? '111111' : '000000';

    const stranger = await http().post('/auth/magic/token').send({ email: 'linus@example.com', code }).expect(401);
    expect(stranger.body).toMatchObject({ errorCode: 'not_this_browser' });
    const guess = await http().post('/auth/magic/token').set('Cookie', tx).send({ email: 'linus@example.com', code: wrong }).expect(401);
    expect(guess.body).toEqual({ message: 'Invalid or expired code', error: 'Unauthorized', statusCode: 401 });

    await http().post('/auth/magic/token').set('Cookie', tx).send({ email: 'linus@example.com', code }).expect(200);
  });

  it('asks a user with an authenticator for the second factor, and takes it with the same code', async () => {
    const mfa = app.get(MfaService);
    const { secret } = await mfa.enroll('margaret', 'margaret@example.com');
    const totp = (offset = 0) => hotp(base32Decode(secret), Math.floor(clock / 30_000) + offset);
    await mfa.confirm('margaret', totp());
    clock += 30_000;

    const { tx, code } = await ask('margaret@example.com');
    const body = { email: 'margaret@example.com', code };

    const missing = await http().post('/auth/magic/token').set('Cookie', tx).send(body).expect(401);
    expect(missing.body).toEqual({ message: 'Second factor required', error: 'mfa_required', errorCode: 'mfa_required', statusCode: 401 });

    const issued = await http().post('/auth/magic/token').set('Cookie', tx).send({ ...body, totp: totp() }).expect(200);
    await http().get('/me').set('Authorization', `Bearer ${issued.body.accessToken}`).expect(200, { id: 'margaret' });
  });
});

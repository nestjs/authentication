/**
 * A magic link handed to a token client over HTTP, on Express and Fastify: the app asks with its
 * redirect URI and PKCE challenge, the page the link opens posts what the link carries, and the
 * app exchanges the code it was redirected with, its verifier and its second factor for tokens.
 */
import { Body, Controller, Get, HttpCode, Injectable, Module, Post, UnauthorizedException, type INestApplication } from '@nestjs/common';
import request from 'supertest';
import { adapters, createApp } from './support/adapters.js';
import {
  AuthenticationModule,
  AuthenticationRegistry,
  CurrentUser,
  HandoffService,
  JwtBearerProvider,
  MagicLinkHandler,
  MagicLinkService,
  MfaService,
  Public,
  type HandoffRequest,
  type JwtClaims,
  type MagicLink,
} from '../lib/index.js';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';
import { randomToken, sha256 } from '../lib/utils/crypto.util.js';

const APP = 'com.example.app:/callback';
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
class BearerAuth extends JwtBearerProvider<{ id: string }> {
  constructor(registry: AuthenticationRegistry) {
    super();
    registry.registerProvider(this);
  }
  validate(claims: JwtClaims) {
    return { id: claims.sub! };
  }
}

@Public()
@Controller('auth')
class AuthController {
  constructor(
    private readonly magicLinkService: MagicLinkService,
    private readonly handoffService: HandoffService,
  ) {}

  /** The app asks for a link, with where to hand the sign-in back and its PKCE challenge. */
  @Post('magic')
  @HttpCode(202)
  async request(@Body() body: { email: string; handoff: HandoffRequest }) {
    await this.magicLinkService.create(body.email, { handoff: body.handoff });
  }

  /** The page the link opens posts what its URL carries, and sends the browser where this says. */
  @Post('magic/hand-off')
  @HttpCode(200)
  async handOff(@Body() body: { token: string } & HandoffRequest) {
    const { token, ...handoff } = body;
    const result = await this.magicLinkService.handOff(token, handoff);
    if (!result) {
      throw new UnauthorizedException('Invalid or expired link');
    }
    return { redirectTo: result.redirectUri };
  }

  /** The app exchanges the code it was opened with. */
  @Post('token')
  @HttpCode(200)
  async token(@Body() body: { code: string; codeVerifier: string; totp?: string }) {
    const tokens = await this.handoffService.exchange(body.code, body.codeVerifier, { secondFactor: { code: body.totp } });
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
      magicLink: { url: 'https://example.com/magic', now: () => clock },
      handoff: { redirectUris: [APP], now: () => clock },
      accessToken: { key: 'k'.repeat(32) },
      mfa: { encryption: false, now: () => clock },
    }),
  ],
  controllers: [AuthController, MeController],
  providers: [LinkMailer, BearerAuth],
})
class AppModule {}

describe.each(adapters.map((a) => a.name))('magic link handoff (%s)', (adapter) => {
  let app: INestApplication;
  const http = () => request(app.getHttpServer());

  beforeAll(async () => {
    app = await createApp(adapter, AppModule);
  });
  afterAll(() => app.close());

  /** The app's side: asks for a link, and keeps its verifier. */
  async function ask(email: string) {
    const verifier = randomToken();
    const handoff = { redirectUri: APP, codeChallenge: sha256(verifier), state: 's1' };
    const res = await http().post('/auth/magic').send({ email, handoff }).expect(202);
    expect(res.headers['set-cookie']).toBeUndefined();
    return { verifier, link: new URL(outbox.at(-1)!.url) };
  }

  /** The page's side: posts what the link carries, and returns the code the app is opened with. */
  async function open(link: URL) {
    const body = {
      token: link.searchParams.get('token'),
      redirectUri: link.searchParams.get('redirect_uri'),
      codeChallenge: link.searchParams.get('code_challenge'),
      state: link.searchParams.get('state'),
    };
    const res = await http().post('/auth/magic/hand-off').send(body).expect(200);
    expect(res.headers['set-cookie']).toBeUndefined();
    const redirect = new URL(res.body.redirectTo);
    expect(`${redirect.protocol}${redirect.pathname}`).toBe(APP);
    expect(redirect.searchParams.get('state')).toBe('s1');
    return redirect.searchParams.get('code')!;
  }

  it('hands a link opened in any browser to the app that asked, which gets its tokens once', async () => {
    const { verifier, link } = await ask('ada@example.com');
    const code = await open(link);

    const issued = await http().post('/auth/token').send({ code, codeVerifier: verifier }).expect(200);
    expect(issued.body).toEqual({ accessToken: expect.any(String), refreshToken: expect.stringMatching(/^[\w-]{43}$/), expiresIn: 900 });
    await http().get('/me').set('Authorization', `Bearer ${issued.body.accessToken}`).expect(200, { id: 'ada' });

    await http().post('/auth/token').send({ code, codeVerifier: verifier }).expect(401);
  });

  it('gives nothing to whoever has the code without the verifier, and the code is gone', async () => {
    const { verifier, link } = await ask('grace@example.com');
    const code = await open(link);

    await http().post('/auth/token').send({ code, codeVerifier: randomToken() }).expect(401);
    await http().post('/auth/token').send({ code, codeVerifier: verifier }).expect(401);
  });

  it('answers 400 to a redirect URI that is not listed, when asking and when opening', async () => {
    const handoff = { redirectUri: 'https://evil.test/callback', codeChallenge: sha256(randomToken()) };
    const refused = await http().post('/auth/magic').send({ email: 'linus@example.com', handoff }).expect(400);
    expect(refused.body).toMatchObject({ message: 'Unknown redirect URI' });

    const { link } = await ask('linus@example.com');
    await http()
      .post('/auth/magic/hand-off')
      .send({ token: link.searchParams.get('token'), redirectUri: 'https://evil.test/callback', codeChallenge: link.searchParams.get('code_challenge') })
      .expect(400);
    // The link was not looked at: it still works.
    await open(link);
  });

  it('asks a user with an authenticator for the second factor at the exchange, and takes it with the same code', async () => {
    const mfa = app.get(MfaService);
    const { secret } = await mfa.enroll('margaret', 'margaret@example.com');
    const totp = (offset = 0) => hotp(base32Decode(secret), Math.floor(clock / 30_000) + offset);
    await mfa.confirm('margaret', totp());
    clock += 30_000;

    const { verifier, link } = await ask('margaret@example.com');
    const code = await open(link);

    const missing = await http().post('/auth/token').send({ code, codeVerifier: verifier }).expect(401);
    expect(missing.body).toEqual({ message: 'Second factor required', error: 'mfa_required', errorCode: 'mfa_required', statusCode: 401 });

    const issued = await http().post('/auth/token').send({ code, codeVerifier: verifier, totp: totp() }).expect(200);
    await http().get('/me').set('Authorization', `Bearer ${issued.body.accessToken}`).expect(200, { id: 'margaret' });
  });
});

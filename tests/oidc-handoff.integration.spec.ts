/**
 * A provider's login handed to a token client over HTTP, on Express and Fastify: the app opens the
 * login in the system browser with its redirect URI and PKCE challenge, the callback sends the
 * browser back to it with a code, and the app exchanges the code for tokens.
 */
import {
  Body,
  Controller,
  Get,
  HttpCode,
  Injectable,
  Module,
  Param,
  Post,
  Query,
  Redirect,
  UnauthorizedException,
  type INestApplication,
} from '@nestjs/common';
import request from 'supertest';
import { adapters, createApp } from './support/adapters.js';
import {
  AuthenticationEvents,
  AuthenticationModule,
  AuthenticationRegistry,
  CurrentUser,
  HandoffService,
  JwtBearerProvider,
  MfaService,
  OidcAccountResolver,
  OidcService,
  Public,
  type AuthenticationEvent,
  type JwtClaims,
  type OidcProfile,
} from '../lib/index.js';
import { base32Decode, hotp } from '../lib/mfa/otp.util.js';
import { randomToken, sha256 } from '../lib/utils/crypto.util.js';
import { MockOidcProvider } from './mock-oidc.js';

const APP = 'com.example.app:/callback';
const idp = new MockOidcProvider();
let clock = Date.now();

@Injectable()
class Identities extends OidcAccountResolver {
  constructor(registry: AuthenticationRegistry) {
    super();
    registry.registerHandler('oidc', this);
  }
  resolveUser(profile: OidcProfile) {
    return profile.subject === 'banned' ? null : { id: profile.subject };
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
    private readonly oidcService: OidcService,
    private readonly handoffService: HandoffService,
  ) {}

  @Get('oidc/:provider/login')
  @Redirect()
  login(@Param('provider') provider: string, @Query() query: Record<string, string>) {
    const handoff = query.redirect_uri
      ? { redirectUri: query.redirect_uri, codeChallenge: query.code_challenge, state: query.state }
      : undefined;
    return this.oidcService.start(provider, { redirectTo: query.redirectTo, link: query.link === 'true', handoff });
  }

  @Get('oidc/:provider/callback')
  @Redirect()
  callback(@Param('provider') provider: string, @Query() query: Record<string, string>) {
    return this.oidcService.finish(provider, query);
  }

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

function appModule() {
  @Module({
    imports: [
      AuthenticationModule.forRootAsync({
        useFactory: () => ({
          oidc: {
            callbackUrl: 'https://app.test/auth/oidc/:provider/callback',
            providers: { mock: { issuer: idp.issuer, clientId: idp.clientId, clientSecret: idp.clientSecret } },
          },
          handoff: { redirectUris: [APP] },
          accessToken: { key: 'k'.repeat(32) },
          mfa: { encryption: false, now: () => clock },
        }),
      }),
    ],
    controllers: [AuthController, MeController],
    providers: [Identities, BearerAuth],
  })
  class AppModule {}
  return AppModule;
}

const cookiesOf = (res: request.Response) => ([] as string[]).concat(res.headers['set-cookie'] ?? []);

beforeAll(() => idp.start());
afterAll(() => idp.stop());

describe.each(adapters.map((a) => a.name))('provider login handoff (%s)', (adapter) => {
  let app: INestApplication;
  const http = () => request(app.getHttpServer());

  beforeAll(async () => {
    app = await createApp(adapter, appModule());
  });
  afterAll(() => app.close());

  /** The app's side: opens the login in the system browser, and keeps its verifier. */
  async function open(state?: string) {
    const verifier = randomToken();
    const login = await http()
      .get('/auth/oidc/mock/login')
      .query({ redirect_uri: APP, code_challenge: sha256(verifier), ...(state && { state }), redirectTo: '/orders' })
      .expect(302);
    return { verifier, location: login.headers.location as string, cookie: cookiesOf(login)[0].split(';')[0] };
  }

  /** The browser's side: the user signs in at the provider, which sends them to the callback. */
  function callback({ location, cookie }: { location: string; cookie: string }, sub: string) {
    const code = idp.approve(location, { sub });
    return http()
      .get('/auth/oidc/mock/callback')
      .query({ code, state: new URL(location).searchParams.get('state')! })
      .set('Cookie', cookie);
  }

  const exchange = (body: { code: string | null; codeVerifier: string; totp?: string }) => http().post('/auth/token').send(body);

  it('sends the browser back to the app with a code, which gets its tokens once, and starts no session', async () => {
    const events: AuthenticationEvent[] = [];
    const subscription = app.get(AuthenticationEvents).events$.subscribe((event) => events.push(event));
    const login = await open('s/1+2=&3');
    const finished = await callback(login, 'ada').expect(302);

    const redirect = new URL(finished.headers.location);
    expect(`${redirect.protocol}${redirect.pathname}`).toBe(APP);
    expect(redirect.searchParams.get('state')).toBe('s/1+2=&3');
    expect(finished.headers['cache-control']).toBe('no-store');
    expect(cookiesOf(finished)).toEqual([expect.stringMatching(/^__Host-oidc_tx=; Max-Age=0/)]);
    expect(events).toEqual([]);

    const code = redirect.searchParams.get('code');
    const issued = await exchange({ code, codeVerifier: login.verifier }).expect(200);
    await http().get('/me').set('Authorization', `Bearer ${issued.body.accessToken}`).expect(200, { id: 'ada' });
    expect(events).toContainEqual(expect.objectContaining({ type: 'sign-in', userId: 'ada', method: 'oidc:mock' }));
    await exchange({ code, codeVerifier: login.verifier }).expect(401);
    subscription.unsubscribe();
  });

  it('gives nothing to whoever catches the redirect without the verifier', async () => {
    const finished = await callback(await open(), 'grace').expect(302);
    const redirect = new URL(finished.headers.location);

    expect(redirect.searchParams.has('state')).toBe(false);
    await exchange({ code: redirect.searchParams.get('code'), codeVerifier: randomToken() }).expect(401);
  });

  it('asks a user with an authenticator for the second factor at the exchange', async () => {
    const mfa = app.get(MfaService);
    const { secret } = await mfa.enroll('margaret', 'margaret@example.com');
    const totp = () => hotp(base32Decode(secret), Math.floor(clock / 30_000));
    await mfa.confirm('margaret', totp());
    clock += 30_000;

    const login = await open();
    const finished = await callback(login, 'margaret').expect(302);
    const code = new URL(finished.headers.location).searchParams.get('code');

    const missing = await exchange({ code, codeVerifier: login.verifier }).expect(401);
    expect(missing.body).toMatchObject({ error: 'mfa_required' });
    await exchange({ code, codeVerifier: login.verifier, totp: totp() }).expect(200);
  });

  it('answers 400, before the provider is asked, to a client that is not listed or a link flow', async () => {
    const query = { redirect_uri: APP, code_challenge: sha256(randomToken()) };
    for (const refused of [
      { ...query, redirect_uri: 'https://evil.test/callback' },
      { ...query, code_challenge: 'plain' },
      { ...query, link: 'true' },
    ]) {
      const res = await http().get('/auth/oidc/mock/login').query(refused).expect(400);
      expect(cookiesOf(res)).toEqual([]);
    }
  });

  it('refuses a callback whose cookie names another client than the login did', async () => {
    const login = await open();
    const [secret] = login.cookie.split('.');
    const other = Buffer.from(JSON.stringify({ redirectUri: APP, codeChallenge: sha256('mine') })).toString('base64url');

    await callback({ ...login, cookie: `${secret}.${other}` }, 'ada').expect(400);
    // Nor does it become a session in this browser.
    await callback({ ...login, cookie: secret }, 'ada').expect(400);
    await callback(login, 'ada').expect(302);
  });

  it("tells the client when the user cancels at the provider, and a browser's own login with a 400", async () => {
    const cancel = ({ location, cookie }: { location: string; cookie: string }) =>
      http()
        .get('/auth/oidc/mock/callback')
        .query({ error: 'access_denied', state: new URL(location).searchParams.get('state')! })
        .set('Cookie', cookie);

    const cancelled = await cancel(await open('s1')).expect(302);
    expect(cancelled.headers.location).toBe(`${APP}?error=access_denied&state=s1`);
    expect(cookiesOf(cancelled)).toEqual([expect.stringMatching(/^__Host-oidc_tx=; Max-Age=0/)]);

    const own = await http().get('/auth/oidc/mock/login').expect(302);
    await cancel({ location: own.headers.location, cookie: cookiesOf(own)[0].split(';')[0] }).expect(400);
  });

  it('hands nothing over for an account the resolver refuses', async () => {
    const refused = await callback(await open(), 'banned').expect(403);
    expect(refused.headers.location).toBeUndefined();
  });

  it('still starts a session for a login without a client', async () => {
    const login = await http().get('/auth/oidc/mock/login').query({ redirectTo: '/orders' }).expect(302);
    const cookie = cookiesOf(login)[0].split(';')[0];
    const finished = await callback({ location: login.headers.location, cookie }, 'ada').expect(302);

    expect(finished.headers.location).toBe('/orders');
    expect(cookiesOf(finished)).toContainEqual(expect.stringMatching(/^__Host-sid=[\w-]{43};/));
  });
});

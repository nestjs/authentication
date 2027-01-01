import {
  CurrentUser,
  type AuthenticatedSession,
  type AuthenticatedUser,
  type AuthenticationEvents,
  type AuthenticationModuleExtras,
  type AuthenticationModuleForRootOptions,
  type AuthenticationRegistry,
  type AuthenticationSessionTouchFailedEvent,
  type AuthenticationStorage,
  type ClaimRules,
  type CookieAttributes,
  type OidcClientOptions,
  type OidcProfileContext,
  type ProviderClass,
  type RefreshTokenFailure,
  type SecretEncryptionOptions,
  type SessionRequest,
  type SessionService,
  type SignInService,
} from '@nestjs/authentication';
import type { PipeTransform } from '@nestjs/common';

// Compile-time checks against the built declarations in `dist`, as a consumer
// sees them. Verified by `tsc -p tests/declarations` after `npm run build`.

declare module '@nestjs/authentication' {
  interface AuthenticationTypes {
    user: { id: string; email: string };
  }
}

class TrimPipe implements PipeTransform {
  transform(value: unknown) {
    return value;
  }
}

export class Handlers {
  user(@CurrentUser() user: unknown) {
    return user;
  }

  id(@CurrentUser('id') id: string) {
    return id;
  }

  email(@CurrentUser('email', TrimPipe) email: string) {
    return email;
  }

  // @ts-expect-error 'notAUserKey' is not a key of the augmented user
  typo(@CurrentUser('notAUserKey') value: unknown) {
    return value;
  }
}

// The types that public signatures name are exported, so an app can name them too.
export type Named = [
  AuthenticatedSession,
  AuthenticatedUser,
  AuthenticationModuleExtras,
  AuthenticationModuleForRootOptions,
  AuthenticationSessionTouchFailedEvent,
  ClaimRules,
  CookieAttributes,
  OidcClientOptions,
  OidcProfileContext,
  ProviderClass,
  RefreshTokenFailure,
  SecretEncryptionOptions,
  SessionRequest,
];

// What the package marks `@internal` is not in its declarations.
export function internals(
  sessions: SessionService,
  signIn: SignInService,
  events: AuthenticationEvents,
  registry: AuthenticationRegistry,
  storage: AuthenticationStorage,
) {
  // @ts-expect-error internal: how the services read the session token
  sessions.tokenFrom(undefined);
  // @ts-expect-error internal
  sessions.isCrossOriginWrite({ headers: {} });
  // @ts-expect-error internal
  sessions.metadataFor(undefined);
  // @ts-expect-error internal
  sessions.clearCookie();
  // @ts-expect-error internal
  sessions.discard('id');
  // @ts-expect-error internal
  signIn.refuseCrossOrigin(undefined);
  // @ts-expect-error internal: only the package's services publish events
  events.emit({ type: 'mfa-disabled', userId: 'u1' });
  // What stays public still type-checks.
  void sessions.revokeAll('u1');
  void signIn.signOut();
  events.events$.subscribe();
  registry.registerProvider;
  storage.registerSource;
}

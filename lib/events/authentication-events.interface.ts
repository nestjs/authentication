import type { PasskeyFailure } from '../interfaces/passkey.interface.js';
import type { MfaState } from '../interfaces/authentication-result.interface.js';

/**
 * A first factor signed a user in: a cookie session (`SignInService`), or a
 * refresh-token family for a token client (`TokenService.issue()`).
 */
export interface AuthenticationSignInEvent {
  type: 'sign-in';
  userId: string;
  /** The new cookie session. */
  sessionId?: string;
  /** The new refresh-token family. */
  tokenFamilyId?: string;
  /** How the user proved who they are, when the caller said: `password`, `magic-link`, `oidc:google`. */
  method?: string;
  /**
   * `pending` while the session still needs its second factor; `verified`
   * for tokens issued with one (`TokenService.issue()`).
   */
  mfa?: MfaState;
  /** What the session stores next to the user (`session.metadata`). */
  metadata?: Record<string, unknown>;
}

/** A TOTP or recovery code was accepted, at sign-in or for a token client. */
export interface AuthenticationMfaVerifiedEvent {
  type: 'mfa-verified';
  userId: string;
  method: 'totp' | 'recovery-code';
}

/** A code was refused. `locked` once the user reached `mfa.maxAttempts`. */
export interface AuthenticationMfaFailedEvent {
  type: 'mfa-failed';
  userId: string;
  method: 'totp' | 'recovery-code';
  /** Failures within `mfa.lockoutWindow`, this one included. */
  failures: number;
  locked: boolean;
}

/** An authenticator was confirmed: a first one, or a replacement (`replaced`). */
export interface AuthenticationMfaEnabledEvent {
  type: 'mfa-enabled';
  userId: string;
  replaced: boolean;
}

/** The authenticator and the recovery codes were removed. */
export interface AuthenticationMfaDisabledEvent {
  type: 'mfa-disabled';
  userId: string;
}

/** A new batch of recovery codes replaced the previous one. */
export interface AuthenticationRecoveryCodesGeneratedEvent {
  type: 'recovery-codes-generated';
  userId: string;
  count: number;
}

/**
 * A spent refresh token came back, so two parties hold it: the family was
 * revoked. A signal of token theft.
 */
export interface AuthenticationRefreshTokenReusedEvent {
  type: 'refresh-token-reused';
  userId: string;
  tokenFamilyId: string;
}

/**
 * A session or a token client was signed out: one session
 * (`SignInService.signOut()`, `SessionService.revoke()`), one refresh-token
 * family (`TokenService.revoke()`), or all of them (`everywhere`,
 * `SignInService.signOutEverywhere()`).
 */
export interface AuthenticationSignOutEvent {
  type: 'sign-out';
  userId: string;
  sessionId?: string;
  tokenFamilyId?: string;
  /** Every session and refresh-token family of the user. */
  everywhere?: true;
}

/**
 * Someone asked for a password reset link. `userId` is missing when no
 * account has the address: nothing was sent. Many of those from one
 * source is someone probing which addresses are registered.
 */
export interface AuthenticationPasswordResetRequestedEvent {
  type: 'password-reset-requested';
  /** Trimmed and lowercased. */
  email: string;
  userId?: string;
}

/**
 * A reset link set a new password. Every session and refresh-token family
 * of the user was ended, and the address counts as verified. Passkeys and
 * API keys still work: review or remove them here.
 */
export interface AuthenticationPasswordResetEvent {
  type: 'password-reset';
  userId: string;
}

/**
 * A password reset code (`passwordReset.code`) set no password.
 * `not-this-browser`: the browser or client holds no transaction cookie (see
 * `passwordReset.bindToBrowser`), and `resetWithCode()` threw a
 * `PasswordResetError`. The others are its `null`: `unknown`: malformed, or
 * no code pending for the address here, or the code's link was used
 * already; `expired`: past `passwordReset.ttl`; `code`: a wrong code;
 * `locked`: every pending code of the address used up its guesses
 * (`code.maxAttempts`); `refused`: the account is gone, or changed its
 * address or password since the code was sent. Many `code` and `locked`
 * from one source is someone guessing.
 */
export interface AuthenticationPasswordResetRefusedEvent {
  type: 'password-reset-refused';
  reason: 'not-this-browser' | 'unknown' | 'expired' | 'refused' | 'code' | 'locked';
  /** The address asked with, once codes were found for it, or the address of the code that matched. */
  email?: string;
}

/** A verification link proved the user's address. */
export interface AuthenticationEmailVerifiedEvent {
  type: 'email-verified';
  userId: string;
  email: string;
}

/**
 * A magic link came back and signed nobody in. `not-this-browser`: the
 * browser holds no transaction cookie for this link (`MagicLinkService`
 * sets one when the link is requested), so the link was opened somewhere
 * else, on another device, or planted by whoever requested it (login CSRF);
 * it stays usable where it was requested, and `consume()` threw a
 * `MagicLinkError`. The others are its `null`: `unknown`: malformed, used,
 * never issued, or presented with a cookie whose secret is not the link's.
 * `expired`: past `magicLink.ttl`. `refused`:
 * `MagicLinkHandler.resolveUser()` returned `null`, or an account whose
 * stored address is not the one the link was sent to.
 *
 * A code (`magicLink.code`) is refused for the same reasons, and two of its
 * own: `code`: a wrong code for an address that has one pending here;
 * `locked`: every pending code of the address used up its guesses
 * (`code.maxAttempts`).
 */
export interface AuthenticationMagicLinkRefusedEvent {
  type: 'magic-link-refused';
  reason: 'not-this-browser' | 'unknown' | 'expired' | 'refused' | 'code' | 'locked';
  /** The address the link was sent to, once the link or code was looked up (`expired`, `refused`, `code`, `locked`). */
  email?: string;
}

/**
 * A passkey was registered (`PasskeyService.verifyRegistration()`): one more
 * way into the account. Tell its owner, who may not be the one who added it.
 */
export interface AuthenticationPasskeyAddedEvent {
  type: 'passkey-added';
  userId: string;
  /** The passkey's id, as `PasskeyService.listPasskeys()` returns it. */
  credentialId: string;
}

/**
 * One of the user's passkeys was removed (`PasskeyService.removePasskey()`).
 * Sessions it signed in go on until they are revoked.
 */
export interface AuthenticationPasskeyRemovedEvent {
  type: 'passkey-removed';
  userId: string;
  credentialId: string;
}

/**
 * An assertion signed nobody in. `reason` is the `PasskeyFailure`:
 * `browser` is an assertion whose browser holds no transaction cookie for the
 * challenge (answered elsewhere, or started by another site's page: nothing
 * was consumed); `challenge`: unknown, used or expired; `credential`,
 * `user`, `signature`, `counter` and the rest say what did not check out
 * (`user` also covers a passkey of another user than the `userId` passed to
 * `verifyAuthentication()`). `refused`: the assertion was good, but
 * `PasskeyHandler.resolveUser()` returned `null`, or another account.
 * `PasskeyService` answers all of them with `null`.
 */
export interface AuthenticationPasskeyRefusedEvent {
  type: 'passkey-refused';
  reason: PasskeyFailure;
}

/**
 * A request's session was valid, but recording its activity
 * (`SessionStore.touchSession()`) failed: a lock timeout, a read-only
 * replica, an outage. The request went on with the session as read, and
 * its idle timeout did not move: unless a later request records activity,
 * the session ends at its previous idle deadline. Each request in a spell
 * of failures publishes one, though `SessionService` logs only the first.
 */
export interface AuthenticationSessionTouchFailedEvent {
  type: 'session-touch-failed';
  userId: string;
  sessionId: string;
  /** What `touchSession()` rejected with. */
  error: unknown;
}

/**
 * A handoff code came back and issued no tokens (`HandoffService.exchange()`
 * answered `null`). `unknown`: malformed, used, or never issued. `expired`:
 * past `handoff.ttl`. `verifier`: the PKCE verifier is not the one the
 * sign-in started with, so whoever presented the code is not the client it
 * was made for; the code is gone.
 */
export interface AuthenticationHandoffRefusedEvent {
  type: 'handoff-refused';
  reason: 'unknown' | 'expired' | 'verifier';
  /** The user the code was made for, once it was looked up. */
  userId?: string;
}

export type AuthenticationEvent =
  | AuthenticationSignInEvent
  | AuthenticationSignOutEvent
  | AuthenticationMfaVerifiedEvent
  | AuthenticationMfaFailedEvent
  | AuthenticationMfaEnabledEvent
  | AuthenticationMfaDisabledEvent
  | AuthenticationRecoveryCodesGeneratedEvent
  | AuthenticationRefreshTokenReusedEvent
  | AuthenticationPasswordResetRequestedEvent
  | AuthenticationPasswordResetEvent
  | AuthenticationPasswordResetRefusedEvent
  | AuthenticationEmailVerifiedEvent
  | AuthenticationMagicLinkRefusedEvent
  | AuthenticationPasskeyAddedEvent
  | AuthenticationPasskeyRemovedEvent
  | AuthenticationPasskeyRefusedEvent
  | AuthenticationHandoffRefusedEvent
  | AuthenticationSessionTouchFailedEvent;

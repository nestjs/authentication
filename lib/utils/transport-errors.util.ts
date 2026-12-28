import { ConflictException, ForbiddenException, UnauthorizedException, type ExecutionContext } from '@nestjs/common';
import type { HttpAdapterHost } from '@nestjs/core';
import type { AuthenticationError } from '../errors/authentication.error.js';

type ErrorCtor = new (error: string | object) => Error;
type ErrorLoader = () => Promise<ErrorCtor | undefined>;
const loaded = new Map<ErrorLoader, ReturnType<ErrorLoader>>();

// Literal imports, so that bundlers include the peer; each in a `try`, so that they accept it missing.
async function importWsException(): Promise<ErrorCtor | undefined> {
  try {
    return (await import('@nestjs/websockets')).WsException;
  } catch {
    return undefined;
  }
}

async function importRpcException(): Promise<ErrorCtor | undefined> {
  try {
    return (await import('@nestjs/microservices')).RpcException;
  } catch {
    return undefined;
  }
}

/** Lazily loads an optional peer's exception class, once. */
function once(load: ErrorLoader): ReturnType<ErrorLoader> {
  const pending = loaded.get(load) ?? load();
  loaded.set(load, pending);
  return pending;
}

export interface Refusal {
  /** Default 401. 403 for a user the route refuses (an unverified address), 409 for a conflict (`MfaAlreadyEnrolledError`). */
  status?: 401 | 403 | 409;
  /**
   * Without one, Nest's bare body (`new UnauthorizedException()`): the status
   * phrase as `message`, and no `error`.
   */
  message?: string;
  /** Machine-readable reason (`mfa_required`): Nest's `errorCode`, and the body's `error` when there is a message. */
  code?: string;
  /** Machine-readable data the app chose to send (`AuthenticationError`'s `details`): the body's `details`. */
  details?: Record<string, unknown>;
  /** The error behind the refusal, kept as the exception's `cause` for logs. */
  cause?: unknown;
}

const DEFAULT_MESSAGE = 'Unauthorized';

const PHRASES = { 401: 'Unauthorized', 403: 'Forbidden', 409: 'Conflict' } as const;

/** The refusal for an `AuthenticationError` a provider or a handler threw. */
export function refusalOf(error: AuthenticationError): Refusal {
  const { status, message, code, details } = error;
  return { status, message, code, details, cause: error };
}

/**
 * The one place this package's refusals become responses, for the guard and
 * for `AuthenticationError`s thrown by handlers: the error each transport's
 * exception filter understands, for the refusal's status.
 *
 * - HTTP, GraphQL and MCP: Nest's own `UnauthorizedException` (or
 *   `ForbiddenException` for a 403, `ConflictException` for a 409), with
 *   Nest's own body: `{"message":"Unauthorized","statusCode":401}`, or with a
 *   message, `{"message":"Refresh token reused","error":"Unauthorized","statusCode":401}`.
 *   A `code` is Nest's `errorCode` (on the exception, and in the body), and
 *   the description in `error` when there is a message; `details` follow.
 *   Over HTTP, `challenge` becomes the `WWW-Authenticate` header of a 401.
 *   `@nestjs/mcp` answers a tool call's exception with a tool error carrying
 *   its message, and a resource's or prompt's with a JSON-RPC error.
 * - ws and rpc: a `WsException` / `RpcException` carrying
 *   `{ statusCode, message }` (plus `status: 'error'` for ws, and `error`,
 *   `errorCode` and `details` as above). Those filters report
 *   `HttpException`s as "Internal server error", hence their own classes,
 *   loaded only when the packages are installed.
 *
 * Nothing else reaches the body: `cause` stays on the exception, for logs.
 */
export async function refusal(
  context: ExecutionContext,
  { status = 401, message, code, details, cause }: Refusal = {},
  { challenge, adapterHost }: { challenge?: string; adapterHost?: HttpAdapterHost } = {},
): Promise<Error> {
  // The default message without a code gives the body of a bare `new UnauthorizedException()`.
  const bare = message === undefined || (status === 401 && message === DEFAULT_MESSAGE && !code);
  const payload = {
    statusCode: status,
    ...(!bare && code && { error: code }),
    message: message ?? PHRASES[status],
    ...(code && { errorCode: code }),
    ...(details !== undefined && { details }),
  };

  switch (context.getType<string>()) {
    case 'ws': {
      const WsException = await once(importWsException);
      if (WsException) {
        return withCause(new WsException({ status: 'error', ...payload }), cause);
      }
      break;
    }
    case 'rpc': {
      const RpcException = await once(importRpcException);
      if (RpcException) {
        return withCause(new RpcException(payload), cause);
      }
      break;
    }
    case 'http':
      if (challenge && status === 401) {
        adapterHost?.httpAdapter?.setHeader(context.switchToHttp().getResponse(), 'WWW-Authenticate', challenge);
      }
      break;
    case 'mcp':
      // Nest's own exception, as for HTTP, which `@nestjs/mcp` answers with: a tool result with `isError: true` and
      // the message, for a tool; a JSON-RPC error with the message and the status, for a resource or a prompt. The
      // MCP SDK writes the HTTP response, so no challenge goes with it: an MCP client learns where to sign in from
      // the endpoint's own 401 (`@nestjs/mcp`'s `auth` option).
      break;
    case 'ai':
      // Nest's own exception too, which `@nestjs/ai` gives the model as the function's error. The route that runs
      // the agent owns the HTTP response, so no challenge goes with it.
      break;
  }

  const Exception = status === 409 ? ConflictException : status === 403 ? ForbiddenException : UnauthorizedException;
  // Nest builds the body: `error` is the code (the description) or the status phrase, then `errorCode`.
  const options = { cause, ...(code && { errorCode: code, ...(!bare && { description: code }) }) };
  const exception = new Exception(bare ? undefined : message, options);
  // `details` are not Nest's: its body, with them.
  return details === undefined ? exception : new Exception({ ...(exception.getResponse() as object), details }, options);
}

function withCause(error: Error, cause: unknown): Error {
  if (cause !== undefined) {
    error.cause = cause;
  }
  return error;
}

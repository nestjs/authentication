/** A software WebAuthn authenticator: builds the bytes a browser would send, for the passkey tests. */
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject,
} from 'node:crypto';
import type {
  PasskeyAuthenticationResponse,
  PasskeyRegistrationResponse,
} from '../../lib/index.js';

export const ORIGIN = 'https://app.test';
export const RP_ID = 'app.test';
export const sha = (data: Buffer | string) =>
  createHash('sha256').update(data).digest();

// A CBOR encoder for what a COSE key and an attestation object hold.
function cbor(value: unknown): Buffer {
  const head = (major: number, n: number) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
  };
  if (typeof value === 'number')
    return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'string')
    return Buffer.concat([
      head(3, Buffer.byteLength(value)),
      Buffer.from(value),
    ]);
  if (Buffer.isBuffer(value))
    return Buffer.concat([head(2, value.length), value]);
  const entries = [...(value as Map<unknown, unknown>)];
  return Buffer.concat([
    head(5, entries.length),
    ...entries.flatMap(([k, v]) => [cbor(k), cbor(v)]),
  ]);
}

type Kind = 'ES256' | 'RS256' | 'EdDSA';

export class Authenticator {
  readonly id = randomBytes(32);
  counter = 0;
  private readonly privateKey: KeyObject;
  private readonly cose: Buffer;

  constructor(readonly kind: Kind) {
    if (kind === 'ES256') {
      const { publicKey, privateKey } = generateKeyPairSync('ec', {
        namedCurve: 'P-256',
      });
      const jwk = publicKey.export({ format: 'jwk' });
      this.privateKey = privateKey;
      this.cose = cbor(
        new Map<unknown, unknown>([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, Buffer.from(jwk.x!, 'base64url')],
          [-3, Buffer.from(jwk.y!, 'base64url')],
        ]),
      );
    } else if (kind === 'RS256') {
      const { publicKey, privateKey } = generateKeyPairSync('rsa', {
        modulusLength: 2048,
      });
      const jwk = publicKey.export({ format: 'jwk' });
      this.privateKey = privateKey;
      this.cose = cbor(
        new Map<unknown, unknown>([
          [1, 3],
          [3, -257],
          [-1, Buffer.from(jwk.n!, 'base64url')],
          [-2, Buffer.from(jwk.e!, 'base64url')],
        ]),
      );
    } else {
      const { publicKey, privateKey } = generateKeyPairSync('ed25519');
      const jwk = publicKey.export({ format: 'jwk' });
      this.privateKey = privateKey;
      this.cose = cbor(
        new Map<unknown, unknown>([
          [1, 1],
          [3, -8],
          [-1, 6],
          [-2, Buffer.from(jwk.x!, 'base64url')],
        ]),
      );
    }
  }

  private authData(flags: number, { rpId = RP_ID, attested = false } = {}) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(this.counter);
    const base = Buffer.concat([
      sha(rpId),
      Buffer.from([flags | (attested ? 0x40 : 0)]),
      counter,
    ]);
    if (!attested) return base;
    const length = Buffer.alloc(2);
    length.writeUInt16BE(this.id.length);
    return Buffer.concat([base, Buffer.alloc(16), length, this.id, this.cose]);
  }

  register(
    challenge: string,
    {
      origin = ORIGIN,
      flags = 0x05,
      rpId = RP_ID,
      fmt = 'none',
      statement,
    }: {
      origin?: string;
      flags?: number;
      rpId?: string;
      fmt?: string;
      /** A `packed` statement: signed by the credential key, signed over other data, or with a certificate. */
      statement?: 'self' | 'forged' | 'chain';
    } = {},
  ): PasskeyRegistrationResponse {
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.create', challenge, origin }),
    );
    const authData = this.authData(flags, { rpId, attested: true });
    const attStmt = new Map<unknown, unknown>();
    if (statement) {
      const signed =
        statement === 'forged'
          ? Buffer.from('something else')
          : Buffer.concat([authData, sha(clientDataJSON)]);
      attStmt.set('alg', { ES256: -7, RS256: -257, EdDSA: -8 }[this.kind]);
      attStmt.set(
        'sig',
        sign(this.kind === 'EdDSA' ? null : 'sha256', signed, this.privateKey),
      );
      if (statement === 'chain') attStmt.set('x5c', Buffer.alloc(1));
    }
    const attestationObject = cbor(
      new Map<unknown, unknown>([
        ['fmt', fmt],
        ['attStmt', attStmt],
        ['authData', authData],
      ]),
    );
    return {
      id: this.id.toString('base64url'),
      rawId: this.id.toString('base64url'),
      type: 'public-key',
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        attestationObject: attestationObject.toString('base64url'),
        transports: ['internal'],
      },
    };
  }

  assert(
    challenge: string,
    userHandle: string | null,
    {
      origin = ORIGIN,
      flags = 0x05,
      rpId = RP_ID,
      counter,
    }: {
      origin?: string;
      flags?: number;
      rpId?: string;
      counter?: number;
    } = {},
  ): PasskeyAuthenticationResponse {
    this.counter = counter ?? this.counter;
    const clientDataJSON = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge, origin }),
    );
    const authenticatorData = this.authData(flags, { rpId });
    const signature = sign(
      this.kind === 'EdDSA' ? null : 'sha256',
      Buffer.concat([authenticatorData, sha(clientDataJSON)]),
      this.privateKey,
    );
    return {
      id: this.id.toString('base64url'),
      rawId: this.id.toString('base64url'),
      type: 'public-key',
      response: {
        clientDataJSON: clientDataJSON.toString('base64url'),
        authenticatorData: authenticatorData.toString('base64url'),
        signature: signature.toString('base64url'),
        userHandle,
      },
    };
  }
}

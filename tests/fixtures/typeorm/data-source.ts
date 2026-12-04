import { DataSource, type DataSourceOptions } from 'typeorm';
import {
  EmailTokenEntity,
  MagicLinkCodeEntity,
  MagicLinkEntity,
  MfaAuthenticatorEntity,
  MfaFailureEntity,
  MfaRecoveryCodeEntity,
  OidcLoginEntity,
  PasskeyChallengeEntity,
  PasskeyEntity,
  RefreshTokenEntity,
  SessionEntity,
} from './authentication.entities.js';
import { Authentication1790235914534 } from './migrations/1790235914534-Authentication.js';
import { Passkeys1790322000000 } from './migrations/1790322000000-Passkeys.js';
import { MagicLinkCodes1790668800000 } from './migrations/1790668800000-MagicLinkCodes.js';

/** What the application's TypeOrmModule and the TypeORM CLI share. */
export const dataSourceOptions = {
  type: 'postgres',
  url: process.env.DATABASE_URL,
  entities: [
    SessionEntity,
    RefreshTokenEntity,
    MfaAuthenticatorEntity,
    MfaRecoveryCodeEntity,
    MfaFailureEntity,
    MagicLinkEntity,
    MagicLinkCodeEntity,
    OidcLoginEntity,
    PasskeyEntity,
    PasskeyChallengeEntity,
    EmailTokenEntity,
  ],
  migrations: [Authentication1790235914534, Passkeys1790322000000, MagicLinkCodes1790668800000],
} satisfies DataSourceOptions;

// The TypeORM CLI's data source: `migration:generate` compares the entities with this database.
export default new DataSource(dataSourceOptions);

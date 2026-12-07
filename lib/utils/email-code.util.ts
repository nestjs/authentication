import { randomInt } from 'node:crypto';
import { requireIntegerOption } from './options.util.js';

/** What a `code` option resolves to: `magicLink.code` and `passwordReset.code` take the same settings. */
export interface EmailCodeSettings {
  length: number;
  maxAttempts: number;
  maxPerEmail: number;
}

/**
 * The settings of a `code` option (`true` or an object), checked, with the
 * defaults filled in: 6 digits, 5 guesses a code, 3 codes pending per
 * address. `undefined` when the option is off.
 */
export function emailCodeSettings(
  option: boolean | Partial<EmailCodeSettings> | undefined,
  name: string,
): EmailCodeSettings | undefined {
  if (!option) {
    return undefined;
  }
  const { length, maxAttempts, maxPerEmail } = option === true ? {} : option;
  requireIntegerOption(length, `${name}.length`, { min: 6, max: 10 });
  requireIntegerOption(maxAttempts, `${name}.maxAttempts`, { min: 1 });
  requireIntegerOption(maxPerEmail, `${name}.maxPerEmail`, { min: 1 });
  return { length: length ?? 6, maxAttempts: maxAttempts ?? 5, maxPerEmail: maxPerEmail ?? 3 };
}

/** `length` random digits, leading zeros kept. */
export function randomCode(length: number): string {
  return randomInt(0, 10 ** length)
    .toString()
    .padStart(length, '0');
}

/**
 * The digits of a typed code (spaces and hyphens are ignored), or
 * `undefined` for anything a code of `length` digits could not be: not a
 * guess, so not counted.
 */
export function codeDigits(code: unknown, length: number): string | undefined {
  const digits = typeof code === 'string' ? code.replace(/[\s-]/g, '') : '';
  return digits.length === length && /^\d+$/.test(digits) ? digits : undefined;
}

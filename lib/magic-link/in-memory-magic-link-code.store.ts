import { Injectable } from '@nestjs/common';
import type { MagicLinkCodeRecord, MagicLinkCodeStore } from '../interfaces/magic-link-code-store.interface.js';

const MAX_PENDING = 10_000;

/**
 * Process-local store: the default when no source is registered, and a
 * test double. Drops expired codes as new ones are saved, and holds at most
 * 10,000, dropping the one that expires soonest: anyone can request codes,
 * so the store must not grow with them.
 */
@Injectable()
export class InMemoryMagicLinkCodeStore implements MagicLinkCodeStore {
  private readonly codes = new Map<string, MagicLinkCodeRecord>();
  /** The ids of each address's codes per purpose, and of each key's: what the cap counts, and what a guess finds. */
  private readonly byEmail = new Map<string, Set<string>>();
  private readonly byKey = new Map<string, Set<string>>();

  async saveMagicLinkCode(record: MagicLinkCodeRecord, maxPerEmail: number) {
    const now = record.createdAt.getTime();
    // Sign-in and reset codes live for different times, and a code given
    // back is saved again: insertion order is not expiry order, so look at
    // every entry (at most MAX_PENDING).
    for (const [id, code] of this.codes) {
      if (code.expiresAt.getTime() <= now) {
        this.remove(id);
      }
    }

    this.codes.set(record.id, { ...record });
    this.index(this.byEmail, capOf(record)).add(record.id);
    this.index(this.byKey, record.key).add(record.id);
    if (this.codes.size > MAX_PENDING) {
      this.remove(this.soonestExpiring(record.id)!);
    }

    if ((this.byEmail.get(capOf(record))?.size ?? 0) > maxPerEmail) {
      this.remove(record.id);
      return false;
    }
    return true;
  }

  async attemptMagicLinkCodes(key: string) {
    const found: MagicLinkCodeRecord[] = [];
    for (const id of this.byKey.get(key) ?? []) {
      const code = this.codes.get(id)!;
      code.attempts++;
      found.push({ ...code });
    }
    return found;
  }

  async deleteMagicLinkCode(id: string) {
    this.remove(id);
  }

  /** The pending code, other than `except`, that expires first. */
  private soonestExpiring(except: string): string | undefined {
    let soonest: MagicLinkCodeRecord | undefined;
    for (const code of this.codes.values()) {
      if (code.id !== except && (!soonest || code.expiresAt < soonest.expiresAt)) {
        soonest = code;
      }
    }
    return soonest?.id;
  }

  private index(map: Map<string, Set<string>>, value: string): Set<string> {
    let ids = map.get(value);
    if (!ids) {
      map.set(value, (ids = new Set()));
    }
    return ids;
  }

  private remove(id: string) {
    const code = this.codes.get(id);
    if (!code) {
      return;
    }
    this.codes.delete(id);
    for (const [map, value] of [
      [this.byEmail, capOf(code)],
      [this.byKey, code.key],
    ] as const) {
      const ids = map.get(value);
      ids?.delete(id);
      if (ids?.size === 0) {
        map.delete(value);
      }
    }
  }
}

/** What the cap counts codes by: the address, for one purpose. */
function capOf({ purpose, email }: MagicLinkCodeRecord): string {
  return `${purpose} ${email}`;
}

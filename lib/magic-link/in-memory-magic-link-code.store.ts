import { Injectable } from '@nestjs/common';
import type { MagicLinkCodeRecord, MagicLinkCodeStore } from '../interfaces/magic-link-code-store.interface.js';

const MAX_PENDING = 10_000;

/**
 * Process-local store: the default when no source is registered, and a
 * test double. Drops expired codes as new ones are saved, and holds at most
 * 10,000, dropping the oldest: anyone can request codes, so the store must
 * not grow with them.
 */
@Injectable()
export class InMemoryMagicLinkCodeStore implements MagicLinkCodeStore {
  private readonly codes = new Map<string, MagicLinkCodeRecord>();
  /** The ids of each address's codes, and of each key's: what the cap counts, and what a guess finds. */
  private readonly byEmail = new Map<string, Set<string>>();
  private readonly byKey = new Map<string, Set<string>>();

  async saveMagicLinkCode(record: MagicLinkCodeRecord, maxPerEmail: number) {
    const now = record.createdAt.getTime();
    // Insertion order is expiry order (one lifetime per service): stop at the first live entry.
    for (const [id, code] of this.codes) {
      if (code.expiresAt.getTime() > now) {
        break;
      }
      this.remove(id);
    }

    this.codes.set(record.id, { ...record });
    this.index(this.byEmail, record.email).add(record.id);
    this.index(this.byKey, record.key).add(record.id);
    for (const id of this.codes.keys()) {
      if (this.codes.size <= MAX_PENDING) {
        break;
      }
      this.remove(id); // insertion order: the oldest first
    }

    if ((this.byEmail.get(record.email)?.size ?? 0) > maxPerEmail) {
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
      [this.byEmail, code.email],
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

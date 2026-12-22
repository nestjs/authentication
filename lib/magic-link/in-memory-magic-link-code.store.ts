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
  /**
   * Sign-in and reset codes live for different times, and a code given back
   * is saved again, so insertion order is not expiry order: the codes are
   * also kept in a min-heap by expiry, which finds the next to go in
   * O(log n). Deleting a code leaves its entry behind; entries whose code is
   * gone are skipped when they reach the top.
   */
  private readonly expiries = new ExpiryHeap();

  async saveMagicLinkCode(record: MagicLinkCodeRecord, maxPerEmail: number) {
    const now = record.createdAt.getTime();
    for (let next = this.expiries.peek(); next && next.expiresAt <= now; next = this.expiries.peek()) {
      this.expiries.pop();
      this.removeIfExpiring(next);
    }

    this.codes.set(record.id, { ...record });
    this.index(this.byEmail, capOf(record)).add(record.id);
    this.index(this.byKey, record.key).add(record.id);
    this.expiries.push({ expiresAt: record.expiresAt.getTime(), id: record.id });
    if (this.codes.size > MAX_PENDING) {
      this.dropSoonestExpiring(record.id);
    }
    if (this.expiries.size > 2 * this.codes.size + 1024) {
      this.expiries.rebuild([...this.codes.values()].map(({ id, expiresAt }) => ({ id, expiresAt: expiresAt.getTime() })));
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

  /** Drops the pending code, other than `except`, that expires first. */
  private dropSoonestExpiring(except: string) {
    const kept: Expiry[] = [];
    for (let next = this.expiries.pop(); next; next = this.expiries.pop()) {
      if (next.id === except) {
        kept.push(next);
      } else if (this.removeIfExpiring(next)) {
        break;
      }
    }
    kept.forEach((entry) => this.expiries.push(entry));
  }

  /** Removes the code an entry points to, if it is still there with that expiry: false for a leftover entry. */
  private removeIfExpiring({ id, expiresAt }: Expiry): boolean {
    if (this.codes.get(id)?.expiresAt.getTime() !== expiresAt) {
      return false;
    }
    this.remove(id);
    return true;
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

interface Expiry {
  expiresAt: number;
  id: string;
}

/** A binary min-heap of expiries, soonest first. */
class ExpiryHeap {
  private entries: Expiry[] = [];

  get size() {
    return this.entries.length;
  }

  peek(): Expiry | undefined {
    return this.entries[0];
  }

  push(entry: Expiry) {
    const entries = this.entries;
    let i = entries.push(entry) - 1;
    while (i > 0) {
      const parent = (i - 1) >> 1;
      if (entries[parent].expiresAt <= entry.expiresAt) {
        break;
      }
      entries[i] = entries[parent];
      i = parent;
    }
    entries[i] = entry;
  }

  pop(): Expiry | undefined {
    const entries = this.entries;
    const top = entries[0];
    const last = entries.pop();
    if (entries.length && last) {
      entries[0] = last;
      this.siftDown(0);
    }
    return top;
  }

  /** Replaces the entries, in O(n). */
  rebuild(entries: Expiry[]) {
    this.entries = entries;
    for (let i = (entries.length >> 1) - 1; i >= 0; i--) {
      this.siftDown(i);
    }
  }

  private siftDown(i: number) {
    const entries = this.entries;
    const entry = entries[i];
    for (;;) {
      let child = 2 * i + 1;
      if (child >= entries.length) {
        break;
      }
      if (child + 1 < entries.length && entries[child + 1].expiresAt < entries[child].expiresAt) {
        child++;
      }
      if (entries[child].expiresAt >= entry.expiresAt) {
        break;
      }
      entries[i] = entries[child];
      i = child;
    }
    entries[i] = entry;
  }
}

/** What the cap counts codes by: the address, for sign-in codes (no purpose) and for reset codes apart. */
function capOf({ purpose, email }: MagicLinkCodeRecord): string {
  return `${purpose ?? ''} ${email}`;
}

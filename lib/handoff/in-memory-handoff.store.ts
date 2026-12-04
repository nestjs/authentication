import { Injectable } from '@nestjs/common';
import type { HandoffRecord, HandoffStore } from '../interfaces/handoff-store.interface.js';

const MAX_PENDING = 10_000;

/**
 * Process-local store: the default when no source is registered, and a
 * test double. Drops expired handoffs as new ones are saved, and holds at
 * most 10,000, dropping the oldest.
 */
@Injectable()
export class InMemoryHandoffStore implements HandoffStore {
  private readonly handoffs = new Map<string, HandoffRecord>();

  async saveHandoff(record: HandoffRecord) {
    const now = record.createdAt.getTime();
    // Insertion order is expiry order (one lifetime per service): stop at the first live entry.
    for (const [id, handoff] of this.handoffs) {
      if (handoff.expiresAt.getTime() > now) {
        break;
      }
      this.handoffs.delete(id);
    }

    this.handoffs.set(record.id, { ...record });
    for (const id of this.handoffs.keys()) {
      if (this.handoffs.size <= MAX_PENDING) {
        break;
      }
      this.handoffs.delete(id); // insertion order: the oldest first
    }
  }

  async getHandoff(id: string) {
    const record = this.handoffs.get(id);
    return record && { ...record };
  }

  async consumeHandoff(id: string) {
    const record = this.handoffs.get(id);
    this.handoffs.delete(id);
    return record;
  }
}

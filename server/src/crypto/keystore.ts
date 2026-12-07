// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { KEY_BYTES, keyIdOf } from "./cipher.js";

/** How long a key is held after the last contact: two hours. */
export const KEY_IDLE_MS = 2 * 60 * 60 * 1000;

/**
 * A key held by the store. The `key` buffer is owned by the store and is only
 * valid until the next `await`: it is zero-filled when the key is forgotten,
 * replaced or swept. Use it synchronously and never keep it.
 */
export interface HeldKey {
  userId: string;
  key: Buffer;
  keyId: string;
}

interface Entry extends HeldKey {
  expiresAt: number;
}

/**
 * Holds each user's key in memory, and only in memory, for a limited idle time.
 *
 * Only `put` and `touch` extend the time; `get` and `byKeyId` never do. An entry
 * that has run out is treated as absent at once, even before `sweep` removes it.
 * Whenever a key leaves the store (`forget`, replacement by `put`, expiry in
 * `sweep`) its buffer is zero-filled. `put` keeps its own copy of the key it is
 * given, so the caller's buffer is never wiped.
 *
 * The time is always passed in, so callers and tests choose the clock.
 */
export class KeyStore {
  private readonly byUser = new Map<string, Entry>();
  private readonly userByKeyId = new Map<string, string>();

  /** Holds a copy of `key` for `userId`, replacing any key held before. Restarts the idle time.
   *  Throws, and changes nothing, when the key is not 32 bytes. */
  put(userId: string, key: Buffer, now: Date): HeldKey {
    if (key.length !== KEY_BYTES) throw new Error(`Key must be ${KEY_BYTES} bytes`);
    // Copy before forgetting: the caller may be passing the very buffer held for this user.
    const own = Buffer.from(key);
    this.forget(userId);
    const keyId = keyIdOf(own);
    this.byUser.set(userId, { userId, key: own, keyId, expiresAt: now.getTime() + KEY_IDLE_MS });
    this.userByKeyId.set(keyId, userId);
    return { userId, key: own, keyId };
  }

  /** Restarts the idle time of a key that is still held. Does nothing for an unknown or expired one. */
  touch(userId: string, now: Date): void {
    const entry = this.byUser.get(userId);
    if (!entry) return;
    if (this.expired(entry, now)) {
      this.forget(userId);
      return;
    }
    entry.expiresAt = now.getTime() + KEY_IDLE_MS;
  }

  /** The held key, or null when none is held or it has run out. Does not extend the time. */
  get(userId: string, now: Date): HeldKey | null {
    const entry = this.byUser.get(userId);
    return entry && !this.expired(entry, now) ? this.view(entry) : null;
  }

  /** The held key with this key id, or null. Does not extend the time. */
  byKeyId(keyId: string, now: Date): HeldKey | null {
    const userId = this.userByKeyId.get(keyId);
    return userId === undefined ? null : this.get(userId, now);
  }

  /** Drops the user's key and zero-fills it. */
  forget(userId: string): void {
    const entry = this.byUser.get(userId);
    if (!entry) return;
    this.byUser.delete(userId);
    if (this.userByKeyId.get(entry.keyId) === userId) this.userByKeyId.delete(entry.keyId);
    entry.key.fill(0);
  }

  /** Drops every key that has run out and returns the user ids it dropped. */
  sweep(now: Date): string[] {
    const expired: string[] = [];
    for (const entry of this.byUser.values()) {
      if (this.expired(entry, now)) expired.push(entry.userId);
    }
    for (const userId of expired) this.forget(userId);
    return expired;
  }

  private expired(entry: Entry, now: Date): boolean {
    return now.getTime() >= entry.expiresAt;
  }

  private view(entry: Entry): HeldKey {
    return { userId: entry.userId, key: entry.key, keyId: entry.keyId };
  }
}

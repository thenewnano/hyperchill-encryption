// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { timingSafeEqual } from "node:crypto";

/** How long a pairing waits to be used: five minutes. */
export const PAIRING_TTL_MS = 5 * 60 * 1000;
/** How many wrong verifiers destroy a pairing. */
export const PAIRING_MAX_WRONG = 5;

interface Pairing {
  verifier: Buffer;
  blob: Buffer;
  expiresAt: number;
  wrongTries: number;
}

/**
 * The answer to a redeem. `ok: true` carries the blob, once. `ok: false` is the same for every reason a pairing cannot be used;
 * `triesLeft` is a number only for a wrong verifier against a pairing that is still there (0 when that wrong one destroyed it) and
 * null for every other reason, so a caller that is not the person who made the pairing learns nothing.
 */
export type Redeemed = { ok: true; blob: Buffer } | { ok: false; triesLeft: number | null };

/**
 * Pairing a new device with a one-time code, the server's part. The unlocked device derives two values from the code and posts only
 * the verifier (one of them) and the key encrypted with the other; the code itself never reaches the server. This store keeps that
 * pair for one person at a time, in memory only, for five minutes. It is used once, and five wrong verifiers destroy it. Whenever a
 * pairing leaves the store — a successful `redeem`, the last wrong try, an expiry met by `redeem`, a replacement by `create`, `forget`,
 * `sweep` — both of its buffers are zero-filled, as in the key store; a `redeem` that succeeds hands out its own copy of the blob.
 *
 * The time is always passed in, so callers and tests choose the clock.
 */
export class PairingStore {
  private readonly byUser = new Map<string, Pairing>();

  /** Keeps a pairing for `userId`, replacing the one they had (and its count of wrong tries). */
  create(userId: string, verifier: Buffer, blob: Buffer, now: Date): void {
    // drop theirs first, so the buffers of the pairing being replaced are written over before the new one takes its place
    this.drop(userId);
    // own copies: the caller's buffers are not ours to keep
    this.byUser.set(userId, { verifier: Buffer.from(verifier), blob: Buffer.from(blob), expiresAt: now.getTime() + PAIRING_TTL_MS, wrongTries: 0 });
  }

  /** Takes the pairing when the verifier is the right one. A wrong verifier counts, and the fifth one destroys the pairing. */
  redeem(userId: string, verifier: Buffer, now: Date): Redeemed {
    const pairing = this.byUser.get(userId);
    if (!pairing) return { ok: false, triesLeft: null };
    if (now.getTime() >= pairing.expiresAt) {
      this.drop(userId);
      return { ok: false, triesLeft: null };
    }
    // both are 32 bytes when they come through the route; a different length can never be equal
    if (verifier.length === pairing.verifier.length && timingSafeEqual(verifier, pairing.verifier)) {
      // copy before dropping: the caller gets the blob, ours is written over like on every other way out
      const blob = Buffer.from(pairing.blob);
      this.drop(userId);
      return { ok: true, blob };
    }
    pairing.wrongTries++;
    const triesLeft = Math.max(0, PAIRING_MAX_WRONG - pairing.wrongTries);
    if (triesLeft === 0) this.drop(userId);
    return { ok: false, triesLeft };
  }

  /** Drops the person's pairing, if any: the key it carries is no longer theirs (turned off, started over, changed). */
  forget(userId: string): void {
    this.drop(userId);
  }

  /** Drops every pairing that has run out and returns the user ids it dropped. */
  sweep(now: Date): string[] {
    const dropped: string[] = [];
    for (const [userId, pairing] of this.byUser) {
      if (now.getTime() >= pairing.expiresAt) dropped.push(userId);
    }
    for (const userId of dropped) this.drop(userId);
    return dropped;
  }

  /** Removes a pairing and writes over what it held: the blob is an encrypted key and the verifier a secret, so neither stays in
   *  memory once the pairing is gone. Every way a pairing leaves the store goes through here, the same as the key store does it. */
  private drop(userId: string): void {
    const pairing = this.byUser.get(userId);
    if (!pairing) return;
    this.byUser.delete(userId);
    pairing.verifier.fill(0);
    pairing.blob.fill(0);
  }
}

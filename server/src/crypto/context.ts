// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { AsyncLocalStorage } from "node:async_hooks";
import type { HeldKey, KeyStore } from "./keystore.js";

/**
 * Which key, if any, the code running right now may use.
 *
 * - `user`: work done for one user. `encryption` says whether that user has
 *   encryption switched on, and `key` is their key when it is held. `sawLocked`
 *   starts false and is set to true by a reader that met text it could not
 *   decrypt, so the caller can tell the user that something is locked.
 * - `system`: work done for no one in particular (a scheduler, a background
 *   job). It looks keys up in `store` as of `now()`.
 */
export type KeyCtx =
  | { kind: "user"; userId: string; encryption: boolean; key: HeldKey | null; sawLocked: boolean }
  | { kind: "system"; store: KeyStore; now: () => Date };

const storage = new AsyncLocalStorage<KeyCtx>();

/** Runs `fn` with `ctx` as the current context, through every await inside it. Nested calls shadow and then restore. */
export function runWithKey<T>(ctx: KeyCtx, fn: () => Promise<T>): Promise<T> {
  return storage.run(ctx, fn);
}

/** The current context, or undefined when called outside `runWithKey`. */
export function currentKeyCtx(): KeyCtx | undefined {
  return storage.getStore();
}

/** True when text may be written: there is no context, the user has encryption off,
 *  the user's key is held, or the work is a system context. */
export function hasKey(): boolean {
  const ctx = storage.getStore();
  if (!ctx || ctx.kind === "system") return true;
  return !ctx.encryption || ctx.key !== null;
}

/** Thrown when text must be written for a user whose encryption is on but whose key is not held. */
export class KeyNeeded extends Error {
  constructor(message = "The encryption key is needed for this") {
    super(message);
    this.name = "KeyNeeded";
  }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { customType } from "drizzle-orm/pg-core";
import { LOCKED_TEXT, decryptText, encryptText, parseStored } from "../crypto/cipher.js";
import { KeyNeeded, currentKeyCtx } from "../crypto/context.js";
import type { HeldKey } from "../crypto/keystore.js";

/*
 * Drizzle column types that encrypt text on the way into the database and decrypt it on the way out,
 * using the key of the current key context (see crypto/context.ts).
 *
 * Write: the locked marker is refused. Inside a user context with encryption on, the text is encrypted with the
 * user's key, and a missing key throws `KeyNeeded`. In a user context with encryption off, in a system context
 * and outside any context the text is written as it is.
 *
 * Read: a value that is not in `hc1:` form is returned as it is, so plain and encrypted rows can sit side by side.
 * An encrypted value is decrypted when the context holds the key that wrote it, and otherwise read as `LOCKED_TEXT`
 * (a user context also records that on `sawLocked`). A user context with encryption off returns every value as stored.
 */

/** The keys of a JSON document whose string values `secretJson` encrypts by default. */
export const SECRET_KEYS: ReadonlySet<string> = new Set([
  "title",
  "notes",
  "backlogNote",
  "firstStep",
  "careLabel",
  "note",
  "name",
  "nickname",
  "code",
  "keywords",
  "text",
  "cue",
  "whereStopped",
  "nextStep",
  "careMenu",
  "assistantName",
  "assistantUrl",
  "reason",
  "tags",
  "needs",
]);

/**
 * Thrown when the locked marker is about to be written as text. The marker stands for text that could not be read, so writing it
 * back would replace the real text with a placeholder; the write is refused instead. The message stays `locked_text_write`.
 */
export class LockedTextWrite extends Error {
  constructor() {
    super("locked_text_write");
    this.name = "LockedTextWrite";
  }
}

/** A key that was forgotten is zero-filled in place; such a key can neither write nor read. */
function usable(held: HeldKey | null): held is HeldKey {
  return held !== null && held.key.some((b) => b !== 0);
}

/** The stored form of `plain` for the current context. */
function seal(plain: string): string {
  if (plain === LOCKED_TEXT) throw new LockedTextWrite();
  const ctx = currentKeyCtx();
  if (!ctx || ctx.kind === "system" || !ctx.encryption) return plain;
  if (!usable(ctx.key)) throw new KeyNeeded();
  return encryptText(ctx.key.key, plain);
}

/** The text of a stored value for the current context: plain, or `LOCKED_TEXT` when it cannot be read. */
function unseal(stored: string): string {
  const parsed = parseStored(stored);
  if (!parsed) return stored;
  const ctx = currentKeyCtx();
  if (!ctx) return LOCKED_TEXT;
  let held: HeldKey | null;
  if (ctx.kind === "user") {
    if (!ctx.encryption) return stored;
    held = ctx.key;
  } else {
    held = ctx.store.byKeyId(parsed.keyId, ctx.now());
  }
  if (usable(held) && held.keyId === parsed.keyId) {
    const plain = decryptText(held.key, stored);
    if (plain !== null) return plain;
  }
  if (ctx.kind === "user") ctx.sawLocked = true;
  return LOCKED_TEXT;
}

/** Refuses the locked marker in text that is stored as it is. */
function refuseLocked(text: string): string {
  if (text === LOCKED_TEXT) throw new LockedTextWrite();
  return text;
}

export interface SecretJsonOptions {
  /** The keys whose string values are secret. Default: `SECRET_KEYS`. */
  keys?: Iterable<string>;
  /** Treat every string in the document as secret, whatever key it sits under (for an array of bare strings). */
  allStrings?: boolean;
  /** With `allStrings`: keys of the document's top-level object whose strings stay plain (such as a message id). Deeper keys of that name are not spared. */
  plainAtTop?: Iterable<string>;
}

interface Walk {
  keys: ReadonlySet<string>;
  all: boolean;
  plainAtTop: ReadonlySet<string>;
  onSecret: (text: string) => string;
  onOther: (text: string) => string;
}

/**
 * Applies `onSecret` to every string under a secret key, at any depth, and `onOther` to the rest. A string in an
 * array is secret when the array sits under a secret key. An object found under a secret key decides for itself:
 * only its own secret keys count. Numbers, booleans and null are left alone.
 */
function walk(value: unknown, secret: boolean, w: Walk, top = false): unknown {
  if (typeof value === "string") return secret ? w.onSecret(value) : w.onOther(value);
  if (Array.isArray(value)) return value.map((v) => walk(v, secret, w));
  if (value !== null && typeof value === "object") {
    // Object.fromEntries defines each key as an own property, so a document key named `__proto__` is kept.
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, walk(v, !(top && w.plainAtTop.has(k)) && (w.all || w.keys.has(k)), w)]));
  }
  return value;
}

/** A text column that is encrypted when the user has encryption on. */
export const secretText = customType<{ data: string; driverData: string }>({
  dataType: () => "text",
  toDriver: (value) => seal(value),
  fromDriver: (value) => unseal(value),
});

/** The strings of a document that `secretJson` with these options encrypts, in document order (for an audit of what is left plain). */
export function secretStrings(doc: unknown, options: SecretJsonOptions = {}): string[] {
  const out: string[] = [];
  const keys: ReadonlySet<string> = options.keys ? new Set(options.keys) : SECRET_KEYS;
  const all = options.allStrings === true;
  const plainAtTop: ReadonlySet<string> = new Set(options.plainAtTop ?? []);
  walk(doc, all, { keys, all, plainAtTop, onSecret: (text) => (out.push(text), text), onOther: (text) => text }, true);
  return out;
}

/** A copy of a document with `fn` applied to each string that `secretJson` with these options encrypts; every other value is kept. */
export function mapSecretStrings(doc: unknown, options: SecretJsonOptions, fn: (text: string) => string): unknown {
  const keys: ReadonlySet<string> = options.keys ? new Set(options.keys) : SECRET_KEYS;
  const all = options.allStrings === true;
  const plainAtTop: ReadonlySet<string> = new Set(options.plainAtTop ?? []);
  return walk(doc, all, { keys, all, plainAtTop, onSecret: fn, onOther: (text) => text }, true);
}

/**
 * A jsonb column whose secret strings are encrypted one by one: the keys of the document, its ids, dates and
 * numbers stay readable, so SQL such as `payload->>'taskId'` keeps working.
 */
export function secretJson<T = unknown>(name: string, options: SecretJsonOptions = {}) {
  const keys: ReadonlySet<string> = options.keys ? new Set(options.keys) : SECRET_KEYS;
  const all = options.allStrings === true;
  const plainAtTop: ReadonlySet<string> = new Set(options.plainAtTop ?? []);
  const column = customType<{ data: T; driverData: unknown }>({
    dataType: () => "jsonb",
    toDriver: (value) => {
      // Go through JSON first: that is what jsonb stores (dates become text, undefined drops out).
      const text = JSON.stringify(value);
      if (text === undefined) return text;
      const sealed = walk(JSON.parse(text), all, { keys, all, plainAtTop, onSecret: seal, onOther: refuseLocked }, true);
      return JSON.stringify(sealed);
    },
    fromDriver: (value) => {
      let doc: unknown = value;
      if (typeof doc === "string") {
        try {
          doc = JSON.parse(doc);
        } catch {
          // a plain string value
        }
      }
      return walk(doc, all, { keys, all, plainAtTop, onSecret: unseal, onOther: (text) => text }, true) as T;
    },
  });
  return column(name);
}

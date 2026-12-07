// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

/*
 * Text cipher: AES-256-GCM with a fresh 12-byte IV per value and a 16-byte tag.
 *
 * A stored value reads `hc1:<keyId>:<base64(iv | ciphertext | tag)>`, where keyId
 * is the first 8 hex characters of the SHA-256 of the key. The key id lets a
 * reader tell which key wrote a value without trying to decrypt it.
 */

const PREFIX = "hc1";
const IV_BYTES = 12;
const TAG_BYTES = 16;
/** The length of a key in bytes. */
export const KEY_BYTES = 32;
const KEY_ID_PATTERN = /^[0-9a-f]{8}$/;
const BASE64_PATTERN = /^[A-Za-z0-9+/]*={0,2}$/;

/** Shown in place of text that cannot be read while the key is not held.
 *  It contains a NUL character, which Postgres text and jsonb cannot store, so
 *  it can never be written back to the database by mistake. */
export const LOCKED_TEXT = "\u0000locked";

export function isLocked(v: unknown): boolean {
  return v === LOCKED_TEXT;
}

/** First 8 hex characters of the SHA-256 of the key. */
export function keyIdOf(key: Buffer): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 8);
}

function assertKey(key: Buffer): void {
  if (key.length !== KEY_BYTES) throw new Error(`Encryption key must be ${KEY_BYTES} bytes`);
  // A zeroed buffer is a key that was forgotten. It must never be used to encrypt.
  if (key.every((b) => b === 0)) throw new Error("Encryption key is all zeros");
}

/** Encrypts `plain` into the stored form. A new IV is drawn on every call. */
export function encryptText(key: Buffer, plain: string): string {
  assertKey(key);
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
  const body = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const packed = Buffer.concat([iv, body, cipher.getAuthTag()]);
  return `${PREFIX}:${keyIdOf(key)}:${packed.toString("base64")}`;
}

/** Splits a stored value into its parts, or returns null when it is not in `hc1:` form. */
function split(v: string): { keyId: string; packed: Buffer } | null {
  if (typeof v !== "string") return null;
  const parts = v.split(":");
  if (parts.length !== 3 || parts[0] !== PREFIX) return null;
  const [, keyId, body] = parts as [string, string, string];
  if (!KEY_ID_PATTERN.test(keyId) || body === "" || !BASE64_PATTERN.test(body)) return null;
  const packed = Buffer.from(body, "base64");
  // Node's decoder is lenient (stray padding bits, missing padding). Accept only the one canonical spelling.
  if (packed.toString("base64") !== body) return null;
  return { keyId, packed };
}

/** The key id of a stored value, or null when the value is not in `hc1:` form. */
export function parseStored(v: string): { keyId: string } | null {
  const s = split(v);
  return s ? { keyId: s.keyId } : null;
}

/** Decrypts a stored value. Returns null for a wrong key, a different key id,
 *  a damaged value or a value that is not in `hc1:` form. */
export function decryptText(key: Buffer, stored: string): string | null {
  if (key.length !== KEY_BYTES) return null;
  const s = split(stored);
  if (!s || s.keyId !== keyIdOf(key)) return null;
  if (s.packed.length < IV_BYTES + TAG_BYTES) return null;
  try {
    const iv = s.packed.subarray(0, IV_BYTES);
    const tag = s.packed.subarray(s.packed.length - TAG_BYTES);
    const body = s.packed.subarray(IV_BYTES, s.packed.length - TAG_BYTES);
    const decipher = createDecipheriv("aes-256-gcm", key, iv, { authTagLength: TAG_BYTES });
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(body), decipher.final()]).toString("utf8");
  } catch {
    return null;
  }
}

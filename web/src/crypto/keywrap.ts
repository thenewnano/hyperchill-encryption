// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

// Protects a 32-byte data key with a passphrase, using only the WebCrypto API of the platform.
//
// The data key is what encrypts a person's text. It is made in the browser and the passphrase never leaves it. What can be
// stored elsewhere is a "wrap": the data key encrypted under a key derived from the passphrase.
//
//   wrapping key = PBKDF2-HMAC-SHA-256(NFKC(passphrase), salt, iterations)    (32 bytes)
//   wrapped      = IV (12 bytes) | AES-256-GCM(data key) (32 bytes) | tag (16 bytes)   = 60 bytes
//   the GCM additional data is the UTF-8 text "hc-wrap-1", so a wrap cannot be mistaken for any other sealed value
//
// Salt and wrapped are written as base64url without padding. The passphrase is normalised (NFKC) but not trimmed, so the same
// characters typed on another device or keyboard open the same wrap.

/** What is stored for a passphrase: everything needed to open it again, except the passphrase. */
export type Wrap = {
  /** 16 random bytes, base64url without padding. */
  salt: string;
  params: { kdf: "PBKDF2"; hash: "SHA-256"; iterations: number };
  /** IV (12 bytes) | ciphertext (32 bytes) | tag (16 bytes), base64url without padding. */
  wrapped: string;
};

const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const WRAPPED_BYTES = IV_BYTES + KEY_BYTES + 16;
/** The number of PBKDF2 rounds for a new wrap. */
const ITERATIONS = 600_000;
/** A wrap asking for fewer or more rounds than this is refused when opened (too weak, or a way to stall the page). */
const MIN_ITERATIONS = 600_000;
const MAX_ITERATIONS = 10_000_000;
// "hc" is the product's old name, kept on purpose: changing the label would break every stored wrap.
const ADDITIONAL_DATA = new TextEncoder().encode("hc-wrap-1");

/** A generated passphrase uses these 32 characters: lower case letters and digits without l, o, 0 and 1 (easy to misread). */
export const PASSPHRASE_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789";
const MIN_PASSPHRASE_LENGTH = 16;

/** 32 random bytes from the platform's random source. */
export function newDataKey(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(KEY_BYTES));
}

/** Bytes as base64url without padding. */
export function toBase64Url(b: Uint8Array): string {
  let binary = "";
  for (const byte of b) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The bytes of a base64url text without padding, or null when it is anything else (other characters, padding, a stray tail). */
export function fromBase64Url(s: string): Uint8Array | null {
  if (typeof s !== "string" || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) return null;
  try {
    const binary = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const out = Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
    // only the one canonical text decodes to these bytes (the last character carries no stray bits)
    return toBase64Url(out) === s ? out : null;
  } catch {
    return null;
  }
}

/** The id of a key: the first 8 hex characters of the SHA-256 of its 32 bytes. It tells keys apart; it does not reveal the key. */
export async function keyIdOf(dk: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", dk as BufferSource));
  return Array.from(digest.slice(0, 4), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** The key that wraps the data key, derived from the passphrase. It cannot be exported. */
async function wrappingKey(passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(passphrase.normalize("NFKC")), "PBKDF2", false, [
    "deriveKey",
  ]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: salt as BufferSource, iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Encrypts the data key under the passphrase, with a fresh salt and IV each time. */
export async function wrapKey(dk: Uint8Array, passphrase: string): Promise<Wrap> {
  return wrapKeyWith(dk, passphrase, crypto.getRandomValues(new Uint8Array(SALT_BYTES)), crypto.getRandomValues(new Uint8Array(IV_BYTES)));
}

/**
 * The same as `wrapKey` with the salt (16 bytes) and the IV (12 bytes) given. Only for tests that pin the exact output: a real
 * wrap must always use a fresh random salt and IV, because an IV must never be used twice with the same wrapping key.
 */
export async function wrapKeyWith(dk: Uint8Array, passphrase: string, salt: Uint8Array, iv: Uint8Array): Promise<Wrap> {
  if (dk.length !== KEY_BYTES) throw new Error(`The data key must be ${KEY_BYTES} bytes`); // i18n-ignore: a developer error, never shown
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) throw new Error("The salt must be 16 bytes and the IV 12 bytes"); // i18n-ignore: a developer error, never shown
  const key = await wrappingKey(passphrase, salt, ITERATIONS);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: ADDITIONAL_DATA, tagLength: 128 }, key, dk as BufferSource),
  );
  const wrapped = new Uint8Array(IV_BYTES + sealed.length);
  wrapped.set(iv, 0);
  wrapped.set(sealed, IV_BYTES);
  return { salt: toBase64Url(salt), params: { kdf: "PBKDF2", hash: "SHA-256", iterations: ITERATIONS }, wrapped: toBase64Url(wrapped) };
}

/** The data key a wrap holds, or null when the passphrase is wrong or the wrap is damaged or not of the known form. */
export async function unwrapKey(wrap: Wrap, passphrase: string): Promise<Uint8Array | null> {
  try {
    const { kdf, hash, iterations } = wrap.params;
    if (kdf !== "PBKDF2" || hash !== "SHA-256") return null;
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) return null;
    const salt = fromBase64Url(wrap.salt);
    const wrapped = fromBase64Url(wrap.wrapped);
    if (!salt || salt.length !== SALT_BYTES || !wrapped || wrapped.length !== WRAPPED_BYTES) return null;
    const key = await wrappingKey(passphrase, salt, iterations);
    const iv = wrapped.slice(0, IV_BYTES);
    const sealed = wrapped.slice(IV_BYTES);
    const dk = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: ADDITIONAL_DATA, tagLength: 128 }, key, sealed as BufferSource),
    );
    return dk.length === KEY_BYTES ? dk : null;
  } catch {
    return null;
  }
}

/** A passphrase of 25 random characters in five groups, such as "k3x9m-4pqrt-...". About 125 bits. */
export function generatePassphrase(): string {
  // 256 is a multiple of the 32 characters, so taking a byte modulo 32 is not biased
  const bytes = crypto.getRandomValues(new Uint8Array(25));
  const chars = Array.from(bytes, (b) => PASSPHRASE_ALPHABET[b % PASSPHRASE_ALPHABET.length]);
  return [0, 5, 10, 15, 20].map((i) => chars.slice(i, i + 5).join("")).join("-");
}

/** Why a chosen passphrase is not accepted, or null when it is. */
export function passphraseProblem(p: string): "too_short" | null {
  return p.normalize("NFKC").length < MIN_PASSPHRASE_LENGTH ? "too_short" : null;
}

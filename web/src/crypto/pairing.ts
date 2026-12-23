// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

// Hands the 32-byte data key from a device that has it to a new device, using a short code and only the WebCrypto API of the platform.
//
// The device that has the key shows a code. The person types it (or scans it) on the new device. The two devices never talk to
// each other: the server passes on one encrypted blob, and never sees the code, so it cannot open the blob.
//
//   code      = 10 characters from the 32-character alphabet of generated passphrases (keywrap.ts), shown as "abcde-fghjk"
//   secrets   = PBKDF2-HMAC-SHA-256(code, salt = UTF-8 user id, 100 000 rounds)   (64 bytes)
//   first 32  = the AES-256-GCM key that encrypts the data key
//   last 32   = the verifier (base64url): what the new device shows the server to ask for the blob, so the server can refuse a
//               wrong code without being able to open anything
//   blob      = IV (12 bytes) | AES-256-GCM(data key) (32 bytes) | tag (16 bytes)   = 60 bytes, base64url without padding
//   the GCM additional data is the UTF-8 text "hc-pair-1", so a blob cannot be mistaken for any other sealed value
//
// The code is only 50 bits, so it is short-lived and single-use on the server, which counts wrong verifiers and drops the pairing
// after a few. The PBKDF2 rounds make guessing slow for anyone who did get hold of the blob.

import { fromBase64Url, PASSPHRASE_ALPHABET, toBase64Url } from "./keywrap.ts";

const KEY_BYTES = 32;
const IV_BYTES = 12;
const BLOB_BYTES = IV_BYTES + KEY_BYTES + 16;
const CODE_LENGTH = 10;
const GROUP = 5;
const ITERATIONS = 100_000;
// "hc" is the product's old name, kept on purpose: it is part of the format both devices must agree on.
const ADDITIONAL_DATA = new TextEncoder().encode("hc-pair-1");

/** A new code: 10 random characters (lower case letters and digits without l, o, 0 and 1), without the dash. */
export function newPairingCode(): string {
  // 256 is a multiple of the 32 characters, so taking a byte modulo 32 is not biased
  const bytes = crypto.getRandomValues(new Uint8Array(CODE_LENGTH));
  return Array.from(bytes, (b) => PASSPHRASE_ALPHABET[b % PASSPHRASE_ALPHABET.length]).join("");
}

/** The code as shown to the person: two groups of five, "abcde-fghjk". */
export function formatCode(code: string): string {
  return `${code.slice(0, GROUP)}-${code.slice(GROUP)}`;
}

/** Strips what a person adds when typing a code: spaces and dashes, and any case. What is left is not checked. */
function strip(typed: string): string {
  return typed.trim().toLowerCase().replace(/[\s-]/g, "");
}

/**
 * Why a typed code is not one: "letters" when it has a character the codes never use (that includes the look-alikes l, o, 0 and 1,
 * which a generated code never holds), "length" when it is too short or too long, or null when it is fine.
 */
export function codeProblem(typed: string): "length" | "letters" | null {
  const code = strip(typed);
  if ([...code].some((ch) => !PASSPHRASE_ALPHABET.includes(ch))) return "letters";
  return code.length === CODE_LENGTH ? null : "length";
}

/**
 * The code in the form `pairingSecrets` takes (10 lower case characters, no dash) from what a person typed: upper case, spaces and a
 * missing dash are accepted. Null when the length is wrong or a character is outside the alphabet (the look-alikes l, o, 0 and 1 are
 * refused, not guessed at). `codeProblem` says which.
 */
export function normaliseCode(typed: string): string | null {
  return codeProblem(typed) === null ? strip(typed) : null;
}

/**
 * From the code, the key that encrypts the data key (it cannot be exported) and the verifier the server compares (base64url).
 * Takes the code in canonical form (see `normaliseCode`); the person's user id is the PBKDF2 salt.
 */
export async function pairingSecrets(code: string, userId: string): Promise<{ encKey: CryptoKey; verifier: string }> {
  if (code.length !== CODE_LENGTH || [...code].some((ch) => !PASSPHRASE_ALPHABET.includes(ch))) throw new Error("The pairing code is not a code"); // i18n-ignore: a developer error, never shown
  const material = await crypto.subtle.importKey("raw", new TextEncoder().encode(code), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(userId) as BufferSource, iterations: ITERATIONS }, material, 512),
  );
  try {
    const encKey = await crypto.subtle.importKey("raw", bits.slice(0, KEY_BYTES) as BufferSource, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    return { encKey, verifier: toBase64Url(bits.slice(KEY_BYTES)) };
  } finally {
    bits.fill(0);
  }
}

/** Encrypts the data key for the other device, with a fresh IV each time. */
export async function sealForPairing(dk: Uint8Array, encKey: CryptoKey): Promise<string> {
  return sealForPairingWith(dk, encKey, crypto.getRandomValues(new Uint8Array(IV_BYTES)));
}

/**
 * The same as `sealForPairing` with the IV (12 bytes) given. Only for tests that pin the exact output: a real blob must always use
 * a fresh random IV, because an IV must never be used twice with the same key.
 */
export async function sealForPairingWith(dk: Uint8Array, encKey: CryptoKey, iv: Uint8Array): Promise<string> {
  if (dk.length !== KEY_BYTES) throw new Error(`The data key must be ${KEY_BYTES} bytes`); // i18n-ignore: a developer error, never shown
  if (iv.length !== IV_BYTES) throw new Error("The IV must be 12 bytes"); // i18n-ignore: a developer error, never shown
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: ADDITIONAL_DATA, tagLength: 128 }, encKey, dk as BufferSource),
  );
  const blob = new Uint8Array(IV_BYTES + sealed.length);
  blob.set(iv, 0);
  blob.set(sealed, IV_BYTES);
  return toBase64Url(blob);
}

/** The data key a blob holds, or null when the code was wrong or the blob is damaged or not of the known form. */
export async function openPairing(blob: string, encKey: CryptoKey): Promise<Uint8Array | null> {
  try {
    const bytes = fromBase64Url(blob);
    if (!bytes || bytes.length !== BLOB_BYTES) return null;
    const dk = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv: bytes.slice(0, IV_BYTES) as BufferSource, additionalData: ADDITIONAL_DATA, tagLength: 128 },
        encKey,
        bytes.slice(IV_BYTES) as BufferSource,
      ),
    );
    return dk.length === KEY_BYTES ? dk : null;
  } catch {
    return null;
  }
}

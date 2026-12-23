// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

// Protects the 32-byte data key with a passkey, using only the WebCrypto API of the platform.
//
// A passkey that supports the WebAuthn "prf" extension can turn a fixed input into 32 secret bytes that only that passkey on its
// authenticator can make. Those bytes (the "PRF output") never leave the device. Here they open a wrap of the data key, in the same
// form as the passphrase wrap in keywrap.ts, except for how the wrapping key is made:
//
//   PRF input    = SHA-256("hyperchill-prf-1")                     (32 bytes, the same for every passkey)
//   wrapping key = HKDF-SHA-256(PRF output, salt = the wrap's own 16 random bytes, info = "hc-passkey-wrap-1")   (256-bit AES-GCM key)
//   wrapped      = IV (12 bytes) | AES-256-GCM(data key) (32 bytes) | tag (16 bytes)   = 60 bytes
//   the GCM additional data is the UTF-8 text "hc-wrap-1", the same as a passphrase wrap
//
// Salt and wrapped are written as base64url without padding. `params` names the derivation, so a wrap says how it was made.

import { fromBase64Url, toBase64Url } from "./keywrap.ts";

/** What is stored for a passkey: the same fields as a passphrase wrap, with the derivation named in `params`. */
export type PasskeyWrap = {
  /** 16 random bytes, base64url without padding. */
  salt: string;
  params: { kdf: "HKDF"; hash: "SHA-256"; prf: "hyperchill-prf-1" };
  /** IV (12 bytes) | ciphertext (32 bytes) | tag (16 bytes), base64url without padding. */
  wrapped: string;
};

const KEY_BYTES = 32;
const PRF_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const WRAPPED_BYTES = IV_BYTES + KEY_BYTES + 16;
// The hc-* labels and "hyperchill-prf-1" keep the product's old name on purpose: changing one would break every stored wrap.
const ADDITIONAL_DATA = new TextEncoder().encode("hc-wrap-1");
const HKDF_INFO = new TextEncoder().encode("hc-passkey-wrap-1");
const PARAMS = { kdf: "HKDF", hash: "SHA-256", prf: "hyperchill-prf-1" } as const;

/** SHA-256 of the UTF-8 text "hyperchill-prf-1": the input every passkey is asked to evaluate. Fixed, because sign-in cannot pick one per passkey. */
export const PRF_INPUT: Uint8Array = Uint8Array.from(
  "74e31c39dba680e99a5fa052db05cb6f3b8e5394998efcd772006b1cbad9cb78".match(/../g)!.map((h) => parseInt(h, 16)),
);

/** The key that wraps the data key, derived from the PRF output. It cannot be exported. */
async function wrappingKey(prfOutput: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey("raw", prfOutput as BufferSource, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: salt as BufferSource, info: HKDF_INFO as BufferSource },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

/** Encrypts the data key under the passkey's PRF output (32 bytes), with a fresh salt and IV each time. */
export async function wrapWithPrf(dk: Uint8Array, prfOutput: Uint8Array): Promise<PasskeyWrap> {
  return wrapWithPrfWith(dk, prfOutput, crypto.getRandomValues(new Uint8Array(SALT_BYTES)), crypto.getRandomValues(new Uint8Array(IV_BYTES)));
}

/**
 * The same as `wrapWithPrf` with the salt (16 bytes) and the IV (12 bytes) given. Only for tests that pin the exact output: a real
 * wrap must always use a fresh random salt and IV, because an IV must never be used twice with the same wrapping key.
 */
export async function wrapWithPrfWith(dk: Uint8Array, prfOutput: Uint8Array, salt: Uint8Array, iv: Uint8Array): Promise<PasskeyWrap> {
  if (dk.length !== KEY_BYTES) throw new Error(`The data key must be ${KEY_BYTES} bytes`); // i18n-ignore: a developer error, never shown
  if (prfOutput.length !== PRF_BYTES) throw new Error(`The PRF output must be ${PRF_BYTES} bytes`); // i18n-ignore: a developer error, never shown
  if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) throw new Error("The salt must be 16 bytes and the IV 12 bytes"); // i18n-ignore: a developer error, never shown
  const key = await wrappingKey(prfOutput, salt);
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource, additionalData: ADDITIONAL_DATA, tagLength: 128 }, key, dk as BufferSource),
  );
  const wrapped = new Uint8Array(IV_BYTES + sealed.length);
  wrapped.set(iv, 0);
  wrapped.set(sealed, IV_BYTES);
  return { salt: toBase64Url(salt), params: { ...PARAMS }, wrapped: toBase64Url(wrapped) };
}

/** The data key a wrap holds, or null when the PRF output is wrong or the wrap is damaged or not of the known form. */
export async function unwrapWithPrf(wrap: PasskeyWrap, prfOutput: Uint8Array): Promise<Uint8Array | null> {
  try {
    const { kdf, hash, prf } = wrap.params;
    if (kdf !== PARAMS.kdf || hash !== PARAMS.hash || prf !== PARAMS.prf) return null;
    if (prfOutput.length !== PRF_BYTES) return null;
    const salt = fromBase64Url(wrap.salt);
    const wrapped = fromBase64Url(wrap.wrapped);
    if (!salt || salt.length !== SALT_BYTES || !wrapped || wrapped.length !== WRAPPED_BYTES) return null;
    const key = await wrappingKey(prfOutput, salt);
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

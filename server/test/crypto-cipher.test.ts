// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { LOCKED_TEXT, decryptText, encryptText, isLocked, keyIdOf, parseStored } from "../src/crypto/cipher.js";

const key = randomBytes(32);
const otherKey = randomBytes(32);

describe("cipher", () => {
  it("round trips, and two encryptions of one text differ", () => {
    const plain = "Write report ✓";
    const a = encryptText(key, plain);
    const b = encryptText(key, plain);
    expect(decryptText(key, a)).toBe(plain);
    expect(decryptText(key, b)).toBe(plain);
    expect(a).not.toBe(b);
  });

  it("has the hc1 form and names the key", () => {
    const out = encryptText(key, "x");
    expect(out).toMatch(/^hc1:[0-9a-f]{8}:[A-Za-z0-9+/=]+$/);
    expect(parseStored(out)!.keyId).toBe(keyIdOf(key));
  });

  it("names the bytes 0..31 as the page does (the web test hard-codes the same value)", () => {
    expect(keyIdOf(Buffer.from(Array.from({ length: 32 }, (_, i) => i)))).toBe("630dcd29");
  });

  it("returns null on a wrong key or a damaged value", () => {
    const out = encryptText(key, "x");
    expect(decryptText(otherKey, out)).toBeNull();

    const [prefix, id, body] = out.split(":");
    const bytes = Buffer.from(body!, "base64");
    bytes[12] = bytes[12]! ^ 0xff; // the first ciphertext byte, right after the 12-byte IV
    expect(decryptText(key, `${prefix}:${id}:${bytes.toString("base64")}`)).toBeNull();
  });

  it("returns null when a tag byte or an IV byte is flipped", () => {
    const out = encryptText(key, "hello");
    const [prefix, id, body] = out.split(":");
    const flip = (index: number) => {
      const bytes = Buffer.from(body!, "base64");
      bytes[index] = bytes[index]! ^ 0x01;
      return `${prefix}:${id}:${bytes.toString("base64")}`;
    };
    const length = Buffer.from(body!, "base64").length;
    expect(decryptText(key, flip(length - 1))).toBeNull(); // last tag byte
    expect(decryptText(key, flip(0))).toBeNull(); // first IV byte
    expect(decryptText(key, flip(11))).toBeNull(); // last IV byte
    expect(decryptText(key, out)).toBe("hello");
  });

  it("rejects base64 that is not in its canonical spelling", () => {
    const out = encryptText(key, "x");
    const [prefix, id, body] = out.split(":");
    const unpadded = body!.replace(/=+$/, "");
    expect(unpadded).not.toBe(body); // 12 + 1 + 16 = 29 bytes, so the body ends in "="
    expect(parseStored(`${prefix}:${id}:${unpadded}`)).toBeNull();
    expect(decryptText(key, `${prefix}:${id}:${unpadded}`)).toBeNull();

    // Same bytes, different last character: flip an unused low bit of the final base64 digit.
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const last = alphabet.indexOf(unpadded.at(-1)!);
    const altered = unpadded.slice(0, -1) + alphabet[last ^ 1] + body!.slice(unpadded.length);
    expect(Buffer.from(altered, "base64").equals(Buffer.from(body!, "base64"))).toBe(true);
    expect(parseStored(`${prefix}:${id}:${altered}`)).toBeNull();
    expect(decryptText(key, `${prefix}:${id}:${altered}`)).toBeNull();
    expect(decryptText(key, out)).toBe("x");
  });

  it("returns null when the key id does not match, or the value is too short", () => {
    const out = encryptText(key, "x");
    const swapped = out.replace(/^hc1:[0-9a-f]{8}:/, "hc1:00000000:");
    expect(decryptText(key, swapped)).toBeNull();
    expect(decryptText(key, `hc1:${keyIdOf(key)}:AAAA`)).toBeNull();
  });

  it("does not take plain text for a stored value", () => {
    expect(parseStored("hello")).toBeNull();
    expect(parseStored("hc1:nothex:abc")).toBeNull();
    expect(decryptText(key, "hello")).toBeNull();
  });

  it("refuses to encrypt with an all-zero key, or a key of the wrong size", () => {
    expect(() => encryptText(Buffer.alloc(32), "x")).toThrow();
    const wiped = Buffer.from(key);
    wiped.fill(0); // what a forgotten key looks like
    expect(() => encryptText(wiped, "x")).toThrow();
    expect(() => encryptText(randomBytes(16), "x")).toThrow();
  });

  it("round trips the empty string", () => {
    expect(decryptText(key, encryptText(key, ""))).toBe("");
  });

  it("marks locked text", () => {
    expect(isLocked(LOCKED_TEXT)).toBe(true);
    expect(isLocked("locked")).toBe(false);
    expect(isLocked(null)).toBe(false);
    expect(LOCKED_TEXT).toBe("\u0000locked");
  });
});

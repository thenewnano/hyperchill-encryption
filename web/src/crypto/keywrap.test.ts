// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { describe, expect, it } from "vitest";
import {
  fromBase64Url,
  generatePassphrase,
  keyIdOf,
  newDataKey,
  passphraseProblem,
  toBase64Url,
  unwrapKey,
  wrapKey,
  wrapKeyWith,
} from "./keywrap";

const bytes0to31 = Uint8Array.from({ length: 32 }, (_, i) => i);

// A wrap pinned byte for byte: key = bytes 0..31, salt = bytes 0xa0.., IV = bytes 0xc0.., this passphrase. It was made once and
// checked against node:crypto (PBKDF2 + AES-256-GCM with additional data "hc-wrap-1"). The server's wrap test pins the same
// literal, and checks the server accepts it. If this test fails, wraps already stored can no longer be opened: do not "fix" the
// literal, fix the code.
// It holds a ligature (U+FB01) and a superscript two (U+00B2): NFKC turns them into "fi" and "2", NFC leaves them, so the vector
// also proves the passphrase is normalised with NFKC and not only NFC.
const PASSPHRASE_NFC = "Ärende ☕ ö ﬁ ² hc-vector";
const PINNED_WRAP = {
  salt: "oKGio6SlpqeoqaqrrK2urw",
  params: { kdf: "PBKDF2", hash: "SHA-256", iterations: 600_000 },
  wrapped: "wMHCw8TFxsfIycrLRex8T-4VxeJkla9tpZ9_xofPwGQbn4UWtlXG7RaHb4jooRJDzzTgxINDBX4o2yXb",
} as const;

describe("keywrap known answer", () => {
  it("uses a passphrase whose NFC and NFKC forms differ, so the pin tells the two apart", () => {
    expect(PASSPHRASE_NFC.normalize("NFC")).not.toBe(PASSPHRASE_NFC.normalize("NFKC"));
    expect(PASSPHRASE_NFC.normalize("NFKC")).toContain("fi");
  });

  it("makes exactly the pinned wrap from the pinned inputs", async () => {
    const salt = Uint8Array.from({ length: 16 }, (_, i) => 0xa0 + i);
    const iv = Uint8Array.from({ length: 12 }, (_, i) => 0xc0 + i);
    expect(await wrapKeyWith(bytes0to31, PASSPHRASE_NFC, salt, iv)).toEqual(PINNED_WRAP);
  });

  it("opens the pinned wrap, with the passphrase typed in either normalisation form", async () => {
    expect(await unwrapKey(PINNED_WRAP, PASSPHRASE_NFC)).toEqual(bytes0to31);
    expect(await unwrapKey(PINNED_WRAP, PASSPHRASE_NFC.normalize("NFD"))).toEqual(bytes0to31);
  });
});

describe("keywrap", () => {
  it("makes a 32-byte data key, different every time", () => {
    const a = newDataKey();
    expect(a).toHaveLength(32);
    expect(toBase64Url(a)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(toBase64Url(newDataKey())).not.toBe(toBase64Url(a));
  });

  it("wraps and unwraps, in the documented shape (the server's own test checks it accepts it); a wrong passphrase gives null", async () => {
    const dk = newDataKey();
    const wrap = await wrapKey(dk, "correct horse battery staple");
    expect(Object.keys(wrap).sort()).toEqual(["params", "salt", "wrapped"]);
    expect(wrap.params).toEqual({ kdf: "PBKDF2", hash: "SHA-256", iterations: 600_000 });
    expect(fromBase64Url(wrap.salt)).toHaveLength(16);
    expect(fromBase64Url(wrap.wrapped)).toHaveLength(60);
    expect(wrap.salt).not.toMatch(/[=+/]/);
    expect(wrap.wrapped).not.toMatch(/[=+/]/);

    expect(await unwrapKey(wrap, "correct horse battery staple")).toEqual(dk);
    expect(await unwrapKey(wrap, "correct horse battery stapl3")).toBeNull();
  });

  it("two wraps of the same key differ (fresh salt and IV)", async () => {
    const dk = newDataKey();
    const a = await wrapKey(dk, "the same passphrase");
    const b = await wrapKey(dk, "the same passphrase");
    expect(a.salt).not.toBe(b.salt);
    expect(a.wrapped).not.toBe(b.wrapped);
  });

  it("opens with the passphrase typed in another normalisation form", async () => {
    const dk = newDataKey();
    const nfc = "Ärende ☕ ö".normalize("NFC");
    const nfd = "Ärende ☕ ö".normalize("NFD");
    expect(nfc).not.toBe(nfd);
    const wrap = await wrapKey(dk, nfc);
    expect(await unwrapKey(wrap, nfd)).toEqual(dk);
  });

  it("does not trim the passphrase", async () => {
    const dk = newDataKey();
    const wrap = await wrapKey(dk, "a passphrase with a space ");
    expect(await unwrapKey(wrap, "a passphrase with a space")).toBeNull();
  });

  it("returns null for a damaged or malformed wrap instead of throwing", async () => {
    const wrap = await wrapKey(newDataKey(), "damage test passphrase");
    expect(await unwrapKey({ ...wrap, wrapped: "AAAA" }, "damage test passphrase")).toBeNull();
    expect(await unwrapKey({ ...wrap, salt: "!!" }, "damage test passphrase")).toBeNull();
    expect(await unwrapKey({ ...wrap, params: { ...wrap.params, iterations: 0 } }, "damage test passphrase")).toBeNull();
  });

  it("names a key like the server does (first 8 hex of SHA-256 of bytes 0..31)", async () => {
    expect(await keyIdOf(bytes0to31)).toBe("630dcd29");
  });

  it("generates passphrases of five groups of five without look-alike characters", () => {
    const a = generatePassphrase();
    expect(a).toMatch(/^([a-z2-9]{5}-){4}[a-z2-9]{5}$/);
    expect(a).not.toMatch(/[lo01]/);
    expect(generatePassphrase()).not.toBe(a);
    expect(passphraseProblem(a)).toBeNull();
  });

  it("asks for at least 16 characters", () => {
    expect(passphraseProblem("a".repeat(15))).toBe("too_short");
    expect(passphraseProblem("a".repeat(16))).toBeNull();
  });

  it("round trips base64url and refuses what is not", () => {
    const b = Uint8Array.from([0, 250, 251, 252, 253, 254, 255, 1]);
    const text = toBase64Url(b);
    expect(text).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(fromBase64Url(text)).toEqual(b);
    expect(fromBase64Url("!!")).toBeNull();
    expect(fromBase64Url("abc=")).toBeNull();
  });
});

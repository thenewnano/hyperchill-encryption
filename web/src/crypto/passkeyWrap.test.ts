// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fromBase64Url, newDataKey, wrapKey } from "./keywrap";
import { PRF_INPUT, unwrapWithPrf, wrapWithPrf, wrapWithPrfWith, type PasskeyWrap } from "./passkeyWrap";

const bytes = (n: number, start: number) => Uint8Array.from({ length: n }, (_, i) => start + i);
const DK = bytes(32, 0);
const PRF = bytes(32, 0x40);

// A wrap pinned byte for byte: key = bytes 0..31, PRF output = bytes 0x40.., salt = bytes 0xa0.., IV = bytes 0xc0... It was made once
// with node:crypto (HKDF-SHA-256 with info "hc-passkey-wrap-1", then AES-256-GCM with additional data "hc-wrap-1"). Wraps already
// stored can no longer be opened if this changes: do not "fix" the literal, fix the code.
const PINNED_WRAP: PasskeyWrap = {
  salt: "oKGio6SlpqeoqaqrrK2urw",
  params: { kdf: "HKDF", hash: "SHA-256", prf: "hyperchill-prf-1" },
  wrapped: "wMHCw8TFxsfIycrLjeUzdEt6jQh5rnq3dPl2EWTMa3-wMYkpbhFZXJFxCCtYh6dGuwiE83bT6pG5pFaE",
};

describe("passkey wrap known answer", () => {
  it("makes exactly the pinned wrap from the pinned inputs", async () => {
    expect(await wrapWithPrfWith(DK, PRF, bytes(16, 0xa0), bytes(12, 0xc0))).toEqual(PINNED_WRAP);
  });

  it("opens the pinned wrap", async () => {
    expect(await unwrapWithPrf(PINNED_WRAP, PRF)).toEqual(DK);
  });

  it("has the fixed PRF input: SHA-256 of the text hyperchill-prf-1", async () => {
    expect(PRF_INPUT).toHaveLength(32);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("hyperchill-prf-1")));
    expect(Array.from(PRF_INPUT)).toEqual(Array.from(digest));
  });
});

describe("passkey wrap", () => {
  it("wraps and unwraps; a different PRF output gives null", async () => {
    const dk = newDataKey();
    const wrap = await wrapWithPrf(dk, PRF);
    expect(await unwrapWithPrf(wrap, PRF)).toEqual(dk);
    const other = PRF.slice();
    other[0] = other[0]! ^ 1;
    expect(await unwrapWithPrf(wrap, other)).toBeNull();
  });

  it("has the shape of a passphrase wrap with other params, and the sizes the server checks", async () => {
    const wrap = await wrapWithPrf(newDataKey(), PRF);
    const passphraseWrap = await wrapKey(newDataKey(), "correct horse battery staple");
    expect(Object.keys(wrap).sort()).toEqual(Object.keys(passphraseWrap).sort());
    expect(wrap.params).toEqual({ kdf: "HKDF", hash: "SHA-256", prf: "hyperchill-prf-1" });
    expect(wrap.params).not.toEqual(passphraseWrap.params);
    expect(fromBase64Url(wrap.salt)).toHaveLength(16);
    expect(fromBase64Url(wrap.wrapped)).toHaveLength(60);
    expect(wrap.salt).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(wrap.wrapped).toMatch(/^[A-Za-z0-9_-]+$/);
  });

  it("uses a fresh salt and IV each time", async () => {
    const a = await wrapWithPrf(DK, PRF);
    const b = await wrapWithPrf(DK, PRF);
    expect(a.salt).not.toBe(b.salt);
    expect(a.wrapped).not.toBe(b.wrapped);
  });

  it("refuses a wrap with other params, another size, or damage", async () => {
    const wrap = await wrapWithPrf(DK, PRF);
    expect(await unwrapWithPrf({ ...wrap, params: { ...wrap.params, kdf: "PBKDF2" } } as unknown as PasskeyWrap, PRF)).toBeNull();
    expect(await unwrapWithPrf({ ...wrap, params: { ...wrap.params, prf: "other" } } as unknown as PasskeyWrap, PRF)).toBeNull();
    expect(await unwrapWithPrf({ ...wrap, wrapped: wrap.wrapped.slice(4) }, PRF)).toBeNull();
    expect(await unwrapWithPrf({ ...wrap, salt: wrap.salt.slice(2) }, PRF)).toBeNull();
    expect(await unwrapWithPrf({ ...wrap, salt: "!!" }, PRF)).toBeNull();
    const flipped = fromBase64Url(wrap.wrapped)!;
    flipped[20] = flipped[20]! ^ 1;
    expect(await unwrapWithPrf({ ...wrap, wrapped: Buffer.from(flipped).toString("base64url") }, PRF)).toBeNull();
    expect(await unwrapWithPrf(wrap, PRF.slice(0, 31))).toBeNull();
  });

  it("refuses to wrap a key or a PRF output of the wrong size", async () => {
    await expect(wrapWithPrf(new Uint8Array(31), PRF)).rejects.toThrow();
    await expect(wrapWithPrf(DK, new Uint8Array(16))).rejects.toThrow();
  });
});

/** Every module a file imports or re-exports from, including a bare `import "x"`. */
const modulesOf = (text: string) => [...text.matchAll(/^\s*(?:import|export)\b(?:[^;"']*?\bfrom\s*)?\s*["']([^"']+)["']/gm)].map((m) => m[1]);

describe("published module", () => {
  it("starts with the SPDX header and the copyright line, and imports only ./keywrap.ts", () => {
    const text = readFileSync(new URL("./passkeyWrap.ts", import.meta.url), "utf8");
    const keywrap = readFileSync(new URL("./keywrap.ts", import.meta.url), "utf8").split("\n");
    const lines = text.split("\n");
    expect(lines[0]).toBe("// SPDX-License-Identifier: Apache-2.0");
    expect(lines[1]).toBe(keywrap[1]);
    expect(modulesOf(text)).toEqual(["./keywrap.ts"]);
    // the check sees a bare side-effect import too
    expect(modulesOf('import "./x.ts";\nimport { a } from "./y.ts";\nexport { b } from "./z.ts";')).toEqual(["./x.ts", "./y.ts", "./z.ts"]);
    expect(text).not.toMatch(/\brequire\(|\bimport\(/);
  });
});

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { fromBase64Url, newDataKey, PASSPHRASE_ALPHABET } from "./keywrap";
import { codeProblem, formatCode, newPairingCode, normaliseCode, openPairing, pairingSecrets, sealForPairing, sealForPairingWith } from "./pairing";

const bytes = (n: number, start: number) => Uint8Array.from({ length: n }, (_, i) => start + i);
const DK = bytes(32, 0);
const USER = "0b1e7d5c-3f6a-4c6e-9a8b-1d2e3f4a5b6c";

// Pinned byte for byte, made once with node:crypto: code "k3x9m4pqrt", the user id above as the PBKDF2 salt (100 000 rounds,
// SHA-256, 64 bytes), key = bytes 0..31, IV = bytes 0xc0.. and additional data "hc-pair-1". The server compares the verifier and
// stores the blob as it is: if this fails, a code shown by one version could not be used on another. Fix the code, not the literal.
const CODE = "k3x9m4pqrt";
const PINNED_VERIFIER = "ahPhSwC7xLcslEwiMER2OFNZ44CNyCNZWS7AkDgbEOg";
const PINNED_BLOB = "wMHCw8TFxsfIycrLm4T7jwGcRusQIuy7UYbFRQmfWhc1YEzsOd5yjAkloNi23vcdMc5p7Jk9I1gTaBbR";

describe("pairing known answer", () => {
  it("makes the pinned verifier and the pinned blob from the pinned inputs", async () => {
    const { encKey, verifier } = await pairingSecrets(CODE, USER);
    expect(verifier).toBe(PINNED_VERIFIER);
    expect(await sealForPairingWith(DK, encKey, bytes(12, 0xc0))).toBe(PINNED_BLOB);
  });

  it("opens the pinned blob with the code", async () => {
    const { encKey } = await pairingSecrets(CODE, USER);
    expect(await openPairing(PINNED_BLOB, encKey)).toEqual(DK);
  });
});

describe("pairing code", () => {
  it("is 10 characters from the passphrase alphabet, different every time", () => {
    const code = newPairingCode();
    expect(code).toHaveLength(10);
    for (const ch of code) expect(PASSPHRASE_ALPHABET).toContain(ch);
    expect(newPairingCode()).not.toBe(code);
  });

  it("is shown as two groups of five", () => {
    expect(formatCode("abcdefghjk")).toBe("abcde-fghjk");
  });

  it("is accepted typed in upper case, with spaces, and without the dash", () => {
    expect(normaliseCode("abcde-fghjk")).toBe("abcdefghjk");
    expect(normaliseCode("ABCDE-FGHJK")).toBe("abcdefghjk");
    expect(normaliseCode("  abcde fghjk  ")).toBe("abcdefghjk");
    expect(normaliseCode("abcdefghjk")).toBe("abcdefghjk");
    expect(normaliseCode("AB CD-EF GH-JK")).toBe("abcdefghjk");
  });

  it("is refused with the look-alike letters, other characters, or the wrong length, and says which", () => {
    for (const bad of ["abcde-fghjl", "abcde-fgh0k", "abcde-fgh1k", "Obcde-fghjk"]) {
      expect(normaliseCode(bad)).toBeNull();
      expect(codeProblem(bad)).toBe("letters");
    }
    expect(normaliseCode("abcde-fgh_k")).toBeNull();
    expect(codeProblem("abcde-fgh_k")).toBe("letters");
    for (const bad of ["", "abcde-fghj", "abcde-fghjkm", "abcdefghjkmn"]) {
      expect(normaliseCode(bad)).toBeNull();
      expect(codeProblem(bad)).toBe("length");
    }
    expect(codeProblem("abcde-fghjk")).toBeNull();
  });

  it("round-trips: what is shown is accepted again as the same code", () => {
    const code = newPairingCode();
    expect(normaliseCode(formatCode(code))).toBe(code);
  });
});

describe("pairing", () => {
  it("hands the key over with the right code and the right person", async () => {
    const dk = newDataKey();
    const mine = await pairingSecrets(CODE, USER);
    const blob = await sealForPairing(dk, mine.encKey);
    const theirs = await pairingSecrets(CODE, USER);
    expect(theirs.verifier).toBe(mine.verifier);
    expect(await openPairing(blob, theirs.encKey)).toEqual(dk);
  });

  it("makes a 60-byte blob and a 32-byte verifier, in base64url", async () => {
    const { encKey, verifier } = await pairingSecrets(CODE, USER);
    expect(fromBase64Url(await sealForPairing(DK, encKey))).toHaveLength(60);
    expect(fromBase64Url(verifier)).toHaveLength(32);
  });

  it("gives other secrets for another code or another person, and does not open", async () => {
    const mine = await pairingSecrets(CODE, USER);
    const blob = await sealForPairing(DK, mine.encKey);
    for (const other of [await pairingSecrets("k3x9m4pqrs", USER), await pairingSecrets(CODE, "someone-else")]) {
      expect(other.verifier).not.toBe(mine.verifier);
      expect(await openPairing(blob, other.encKey)).toBeNull();
    }
  });

  it("uses a fresh IV each time", async () => {
    const { encKey } = await pairingSecrets(CODE, USER);
    expect(await sealForPairing(DK, encKey)).not.toBe(await sealForPairing(DK, encKey));
  });

  it("keeps the encryption half non-extractable", async () => {
    const { encKey } = await pairingSecrets(CODE, USER);
    expect(encKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("raw", encKey)).rejects.toThrow();
  });

  it("refuses a damaged or foreign blob", async () => {
    const { encKey } = await pairingSecrets(CODE, USER);
    expect(await openPairing(PINNED_BLOB.slice(4), encKey)).toBeNull();
    expect(await openPairing("", encKey)).toBeNull();
    expect(await openPairing("!!", encKey)).toBeNull();
    const flipped = fromBase64Url(PINNED_BLOB)!;
    flipped[30] = flipped[30]! ^ 1;
    expect(await openPairing(Buffer.from(flipped).toString("base64url"), encKey)).toBeNull();
  });

  it("is not given a code that is not canonical", async () => {
    await expect(pairingSecrets("abcde-fghjk", USER)).rejects.toThrow();
    await expect(pairingSecrets("ABCDEFGHJK", USER)).rejects.toThrow();
    await expect(pairingSecrets("short", USER)).rejects.toThrow();
  });
});

/** Every module a file imports or re-exports from, including a bare `import "x"`. */
const modulesOf = (text: string) => [...text.matchAll(/^\s*(?:import|export)\b(?:[^;"']*?\bfrom\s*)?\s*["']([^"']+)["']/gm)].map((m) => m[1]);

describe("published module", () => {
  it("starts with the SPDX header and the copyright line, and imports only ./keywrap.ts", () => {
    const text = readFileSync(new URL("./pairing.ts", import.meta.url), "utf8");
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

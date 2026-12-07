// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { keyIdOf } from "../src/crypto/cipher.js";
import { KEY_IDLE_MS, KeyStore } from "../src/crypto/keystore.js";

const T0 = new Date("2026-03-02T08:00:00.000Z");
const at = (ms: number) => new Date(T0.getTime() + ms);
const HOUR = 60 * 60 * 1000;
const isZero = (b: Buffer) => b.every((x) => x === 0);

describe("key store", () => {
  it("holds the key for two hours", () => {
    expect(KEY_IDLE_MS).toBe(2 * HOUR);
  });

  it("holds a key right after put, with its key id", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    const held = store.put("u1", key, T0);
    expect(held.userId).toBe("u1");
    expect(held.keyId).toBe(keyIdOf(key));
    expect(held.key.equals(key)).toBe(true);
    expect(store.get("u1", T0)?.key.equals(key)).toBe(true);
    expect(store.byKeyId(keyIdOf(key), T0)?.userId).toBe("u1");
  });

  it("refuses a key that is not 32 bytes, and keeps the key already held", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    store.put("u1", key, T0);
    expect(() => store.put("u1", randomBytes(31), T0)).toThrow();
    expect(() => store.put("u1", Buffer.alloc(0), T0)).toThrow();
    expect(() => store.put("u2", randomBytes(33), T0)).toThrow();
    expect(store.get("u1", T0)?.key.equals(key)).toBe(true);
    expect(store.get("u2", T0)).toBeNull();
  });

  it("returns the key up to 2h - 1ms and null from 2h", () => {
    const store = new KeyStore();
    store.put("u1", randomBytes(32), T0);
    expect(store.get("u1", at(KEY_IDLE_MS - 1))).not.toBeNull();
    expect(store.get("u1", at(KEY_IDLE_MS))).toBeNull();
  });

  it("treats an expired entry as absent by key id too, before any sweep", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    store.put("u1", key, T0);
    expect(store.byKeyId(keyIdOf(key), at(KEY_IDLE_MS - 1))).not.toBeNull();
    expect(store.byKeyId(keyIdOf(key), at(KEY_IDLE_MS))).toBeNull();
  });

  it("touch at +1h keeps the key until +3h", () => {
    const store = new KeyStore();
    store.put("u1", randomBytes(32), T0);
    store.touch("u1", at(HOUR));
    expect(store.get("u1", at(3 * HOUR - 1))).not.toBeNull();
    expect(store.get("u1", at(3 * HOUR))).toBeNull();
  });

  it("get and byKeyId do not extend the time", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    store.put("u1", key, T0);
    expect(store.get("u1", at(HOUR))).not.toBeNull();
    expect(store.byKeyId(keyIdOf(key), at(HOUR))).not.toBeNull();
    expect(store.get("u1", at(KEY_IDLE_MS))).toBeNull();
  });

  it("touch does not bring back an expired key, and ignores an unknown user", () => {
    const store = new KeyStore();
    store.put("u1", randomBytes(32), T0);
    store.touch("u1", at(KEY_IDLE_MS + 1));
    expect(store.get("u1", at(KEY_IDLE_MS + 2))).toBeNull();
    expect(() => store.touch("nobody", T0)).not.toThrow();
  });

  it("forget removes the key and its key id", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    store.put("u1", key, T0);
    store.forget("u1");
    expect(store.get("u1", T0)).toBeNull();
    expect(store.byKeyId(keyIdOf(key), T0)).toBeNull();
    expect(() => store.forget("u1")).not.toThrow();
  });

  it("sweep returns the expired user ids and removes them", () => {
    const store = new KeyStore();
    store.put("old", randomBytes(32), T0);
    store.put("fresh", randomBytes(32), at(HOUR));
    const forgotten = store.sweep(at(KEY_IDLE_MS));
    expect(forgotten).toEqual(["old"]);
    expect(store.get("fresh", at(KEY_IDLE_MS))).not.toBeNull();
    expect(store.sweep(at(KEY_IDLE_MS))).toEqual([]);
    expect(store.sweep(at(3 * HOUR))).toEqual(["fresh"]);
  });

  it("put of a new key replaces the old one", () => {
    const store = new KeyStore();
    const first = randomBytes(32);
    const second = randomBytes(32);
    store.put("u1", first, T0);
    store.put("u1", second, at(1000));
    expect(store.byKeyId(keyIdOf(first), at(1000))).toBeNull();
    expect(store.byKeyId(keyIdOf(second), at(1000))?.userId).toBe("u1");
    expect(store.get("u1", at(1000))?.key.equals(second)).toBe(true);
  });

  it("put restarts the clock", () => {
    const store = new KeyStore();
    const key = randomBytes(32);
    store.put("u1", key, T0);
    store.put("u1", key, at(HOUR));
    expect(store.get("u1", at(3 * HOUR - 1))).not.toBeNull();
  });
});

describe("key store zero-fill", () => {
  it("copies the key on put, so the caller's buffer is never wiped", () => {
    const store = new KeyStore();
    const mine = randomBytes(32);
    const copy = Buffer.from(mine);
    const held = store.put("u1", mine, T0);
    expect(held.key).not.toBe(mine);
    mine.fill(7); // changing the caller's buffer must not change the held key
    expect(held.key.equals(copy)).toBe(true);
    store.forget("u1");
    expect(mine.every((x) => x === 7)).toBe(true);
  });

  it("keeps the key when the caller re-puts the buffer it was just given", () => {
    const store = new KeyStore();
    const original = randomBytes(32);
    const copy = Buffer.from(original);
    const first = store.put("u1", original, T0);
    const again = store.put("u1", store.get("u1", at(1000))!.key, at(1000));
    expect(again.key.equals(copy)).toBe(true);
    expect(again.keyId).toBe(first.keyId);
    const held = store.get("u1", at(1000))!;
    expect(held.key.equals(copy)).toBe(true);
    expect(held.keyId).toBe(keyIdOf(copy));
    expect(store.byKeyId(keyIdOf(copy), at(1000))?.userId).toBe("u1");
  });

  it("forget zero-fills the held key", () => {
    const store = new KeyStore();
    const held = store.put("u1", randomBytes(32), T0);
    expect(isZero(held.key)).toBe(false);
    store.forget("u1");
    expect(isZero(held.key)).toBe(true);
  });

  it("replacing a key on put zero-fills the old one only", () => {
    const store = new KeyStore();
    const old = store.put("u1", randomBytes(32), T0);
    const next = store.put("u1", randomBytes(32), at(1000));
    expect(isZero(old.key)).toBe(true);
    expect(isZero(next.key)).toBe(false);
  });

  it("sweep zero-fills expired keys and leaves live ones", () => {
    const store = new KeyStore();
    const expired = store.put("old", randomBytes(32), T0);
    const live = store.put("fresh", randomBytes(32), at(HOUR));
    store.sweep(at(KEY_IDLE_MS));
    expect(isZero(expired.key)).toBe(true);
    expect(isZero(live.key)).toBe(false);
  });
});

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { pbkdf2Sync, randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { PAIRING_MAX_WRONG, PAIRING_TTL_MS, PairingStore } from "../src/crypto/pairing.js";

/*
 * The server's part of pairing, on its own: one pairing per person, in memory only, handed out once, five minutes old at most,
 * destroyed by five wrong verifiers, and holding only what the page posts. No routes, no database, no clock but the one passed in.
 */

const T0 = new Date("2026-03-02T08:00:00.000Z");
const at = (ms: number) => new Date(T0.getTime() + ms);

/** What a person is shown. The store is never given it, only the two values below. */
const CODE = "abcde-fghjk";

/** What the new device posts, derived from the code exactly as the page derives it (PBKDF2-HMAC-SHA-256, salt = the user id,
 *  100 000 rounds, 64 bytes: the first half is the key that seals the data key, the second half the verifier). The blob stands in
 *  for that sealed key: 12 bytes IV + 32 bytes + 16 bytes tag. */
function posted(code: string, userId: string) {
  const bits = pbkdf2Sync(code.replace("-", ""), userId, 100_000, 64, "sha256");
  return { wrapKey: bits.subarray(0, 32), verifier: bits.subarray(32), blob: randomBytes(60) };
}

/** One entry, as the store keeps it. Only a test looks inside the private map. */
type Entry = { verifier: Buffer; blob: Buffer; expiresAt: number; wrongTries: number };
const entryOf = (store: PairingStore, userId: string): Entry | undefined =>
  (store as unknown as { byUser: Map<string, Entry> }).byUser.get(userId);

const isZero = (b: Buffer) => b.every((x) => x === 0);

/** The entry is out of the map and both of its buffers are written over: asked of every way a pairing leaves the store. */
const goneAndZeroed = (store: PairingStore, userId: string, e: Entry) => {
  expect(entryOf(store, userId)).toBeUndefined();
  expect(isZero(e.verifier)).toBe(true);
  expect(isZero(e.blob)).toBe(true);
};

describe("PairingStore", () => {
  it("hands the blob out once, to the right verifier only", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const first = store.redeem("u1", p.verifier, T0);
    expect(first.ok).toBe(true);
    expect(first.ok === true && first.blob.equals(p.blob)).toBe(true);
    // the pairing is gone with it: the same verifier again learns nothing
    expect(store.redeem("u1", p.verifier, at(1))).toEqual({ ok: false, triesLeft: null });
    expect(entryOf(store, "u1")).toBeUndefined();
  });

  it("counts wrong verifiers and destroys the pairing on the last one", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const wrong = posted("zzzzz-yyyyy", "u1");
    for (let try_ = 1; try_ < PAIRING_MAX_WRONG; try_++) {
      const r = store.redeem("u1", wrong.verifier, at(try_));
      expect(r).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - try_ });
    }
    // the last wrong one is answered the same way, and takes the pairing with it
    expect(store.redeem("u1", wrong.verifier, at(PAIRING_MAX_WRONG))).toEqual({ ok: false, triesLeft: 0 });
    expect(entryOf(store, "u1")).toBeUndefined();
    // from here the answer is the one for a pairing that is not there at all
    expect(store.redeem("u1", p.verifier, at(PAIRING_MAX_WRONG + 1))).toEqual({ ok: false, triesLeft: null });
  });

  it("still redeems while the wrong tries have not run out, and not after", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    const wrong = posted("zzzzz-yyyyy", "u1");
    store.create("u1", p.verifier, p.blob, T0);
    for (let try_ = 1; try_ < PAIRING_MAX_WRONG; try_++) store.redeem("u1", wrong.verifier, T0);
    expect(store.redeem("u1", p.verifier, T0).ok).toBe(true); // one try left, and it was the right one
    store.create("u1", p.verifier, p.blob, T0);
    for (let try_ = 1; try_ <= PAIRING_MAX_WRONG; try_++) store.redeem("u1", wrong.verifier, T0);
    expect(entryOf(store, "u1")).toBeUndefined();
    expect(store.redeem("u1", p.verifier, T0).ok).toBe(false);
  });

  it("a new pairing replaces the old one, count included", () => {
    const store = new PairingStore();
    const first = posted("aaaaa-bbbbb", "u1");
    const second = posted(CODE, "u1");
    store.create("u1", first.verifier, first.blob, T0);
    store.redeem("u1", randomBytes(32), T0);
    store.redeem("u1", randomBytes(32), T0);
    expect(entryOf(store, "u1")!.wrongTries).toBe(2);
    store.create("u1", second.verifier, second.blob, at(10));
    const e = entryOf(store, "u1")!;
    expect(e.wrongTries).toBe(0);
    expect(e.expiresAt).toBe(at(10).getTime() + PAIRING_TTL_MS);
    // the old verifier is not the new one's, and the old pairing is not there to answer it
    expect(store.redeem("u1", first.verifier, at(11))).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - 1 });
    const r = store.redeem("u1", second.verifier, at(12));
    expect(r.ok === true && r.blob.equals(second.blob)).toBe(true);
  });

  it("runs out after the time it was made for", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    expect(store.redeem("u1", p.verifier, at(PAIRING_TTL_MS - 1)).ok).toBe(true);
    store.create("u1", p.verifier, p.blob, T0);
    expect(store.redeem("u1", p.verifier, at(PAIRING_TTL_MS))).toEqual({ ok: false, triesLeft: null });
    expect(entryOf(store, "u1")).toBeUndefined(); // an expired pairing is dropped when it is met
  });

  it("sweeps the ones that ran out and names them", () => {
    const store = new PairingStore();
    store.create("old", posted("aaaaa-bbbbb", "old").verifier, randomBytes(60), T0);
    store.create("gone", posted("ccccc-ddddd", "gone").verifier, randomBytes(60), T0);
    store.create("live", posted("eeeee-fffff", "live").verifier, randomBytes(60), at(1));
    expect(store.sweep(at(PAIRING_TTL_MS))).toEqual(["old", "gone"]);
    expect(entryOf(store, "old")).toBeUndefined();
    expect(entryOf(store, "gone")).toBeUndefined();
    expect(store.sweep(at(PAIRING_TTL_MS))).toEqual([]); // swept once is swept enough
    expect(entryOf(store, "live")!.expiresAt).toBe(at(1).getTime() + PAIRING_TTL_MS);
    expect(store.sweep(at(PAIRING_TTL_MS + 1))).toEqual(["live"]);
  });

  it("forget drops the pairing and zeroes what it held", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const e = entryOf(store, "u1")!;
    expect(e.verifier.length).toBe(32);
    expect(e.verifier.some((b) => b !== 0)).toBe(true);
    expect(e.blob.some((b) => b !== 0)).toBe(true);
    store.forget("u1");
    expect(entryOf(store, "u1")).toBeUndefined();
    // the memory it held for the person is written over, not only dropped
    expect(e.verifier.every((b) => b === 0)).toBe(true);
    expect(e.blob.every((b) => b === 0)).toBe(true);
    expect(store.redeem("u1", p.verifier, T0)).toEqual({ ok: false, triesLeft: null });
    store.forget("u1"); // forgetting twice, or a person who never paired, is not an error
    store.forget("nobody");
  });

  it("a successful redeem writes over the pairing it hands out", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const e = entryOf(store, "u1")!;
    const r = store.redeem("u1", p.verifier, T0);
    expect(r.ok).toBe(true);
    // the caller gets the blob as its own copy, so writing over the store's copy cannot empty the answer
    expect(r.ok === true && r.blob.equals(p.blob)).toBe(true);
    expect(r.ok === true && r.blob === e.blob).toBe(false);
    goneAndZeroed(store, "u1", e);
  });

  it("the last wrong verifier writes over the pairing it destroys", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const e = entryOf(store, "u1")!;
    const wrong = posted("zzzzz-yyyyy", "u1");
    for (let try_ = 1; try_ <= PAIRING_MAX_WRONG; try_++) expect(store.redeem("u1", wrong.verifier, at(try_)).ok).toBe(false);
    goneAndZeroed(store, "u1", e);
  });

  it("a pairing that has run out is written over when a redeem meets it", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const e = entryOf(store, "u1")!;
    expect(store.redeem("u1", p.verifier, at(PAIRING_TTL_MS))).toEqual({ ok: false, triesLeft: null });
    goneAndZeroed(store, "u1", e);
  });

  it("sweep writes over what it drops and leaves a live pairing alone", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const expired = entryOf(store, "u1")!;
    const fresh = posted("eeeee-fffff", "u2");
    store.create("u2", fresh.verifier, fresh.blob, at(1));
    const live = entryOf(store, "u2")!;
    expect(store.sweep(at(PAIRING_TTL_MS))).toEqual(["u1"]);
    goneAndZeroed(store, "u1", expired);
    expect(isZero(live.verifier)).toBe(false);
    expect(isZero(live.blob)).toBe(false);
  });

  it("a new pairing writes over the one it replaces", () => {
    const store = new PairingStore();
    const first = posted("aaaaa-bbbbb", "u1");
    store.create("u1", first.verifier, first.blob, T0);
    const old = entryOf(store, "u1")!;
    const second = posted(CODE, "u1");
    store.create("u1", second.verifier, second.blob, at(1));
    // the replaced entry's buffers are written over; the new pairing is whole and answers its own verifier
    expect(isZero(old.verifier)).toBe(true);
    expect(isZero(old.blob)).toBe(true);
    const e = entryOf(store, "u1")!;
    expect(e).not.toBe(old);
    expect(e.verifier.equals(second.verifier)).toBe(true);
    expect(e.blob.equals(second.blob)).toBe(true);
    expect(store.redeem("u1", second.verifier, at(2)).ok).toBe(true);
  });

  it("keeps its own copies, so the page can wipe what it handed over", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    const mine = Buffer.from(p.verifier);
    const theirs = Buffer.from(p.blob);
    store.create("u1", mine, theirs, T0);
    mine.fill(0);
    theirs.fill(0); // what the device does with its own buffers after the post
    const r = store.redeem("u1", p.verifier, T0);
    expect(r.ok).toBe(true); // the verifier it kept is its own, not the wiped one
    expect(r.ok === true && r.blob.equals(p.blob)).toBe(true);
    expect(r.ok === true && r.blob.equals(theirs)).toBe(false);
  });

  it("holds only a verifier and a blob: not the code, not the key that opens the blob", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    const e = entryOf(store, "u1")!;
    // nothing else is kept, and no part of what is kept is the code or the half of the derivation that seals the key
    expect(Object.keys(e).sort()).toEqual(["blob", "expiresAt", "verifier", "wrongTries"]);
    for (const held of [e.verifier, e.blob]) {
      expect(held.includes(CODE)).toBe(false);
      expect(held.includes(CODE.replace("-", ""))).toBe(false);
      expect(held.equals(p.wrapKey)).toBe(false);
    }
    expect(JSON.stringify({ verifier: e.verifier.toString("base64url"), blob: e.blob.toString("base64url") })).not.toContain(CODE);
    // so a wrong code is refused without anything being opened: the store cannot tell what the blob holds
    expect(store.redeem("u1", posted("zzzzz-yyyyy", "u1").verifier, T0).ok).toBe(false);
    expect(store.redeem("u1", p.verifier, T0).ok).toBe(true);
  });

  it("answers the same for a person who never paired, whatever it is asked", () => {
    const store = new PairingStore();
    expect(store.redeem("nobody", randomBytes(32), T0)).toEqual({ ok: false, triesLeft: null });
    expect(store.sweep(T0)).toEqual([]);
  });

  it("does not throw on a verifier of another length than the one it holds", () => {
    const store = new PairingStore();
    const p = posted(CODE, "u1");
    store.create("u1", p.verifier, p.blob, T0);
    // 0, 16 or 33 bytes can never be equal to the 32 it holds: each is a wrong try, and only a wrong try
    expect(store.redeem("u1", Buffer.alloc(0), T0)).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - 1 });
    expect(store.redeem("u1", Buffer.alloc(16), T0)).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - 2 });
    expect(store.redeem("u1", Buffer.alloc(33), T0)).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - 3 });
    // the right length with other bytes counts the same way
    expect(store.redeem("u1", Buffer.from(p.verifier).reverse(), T0)).toEqual({ ok: false, triesLeft: PAIRING_MAX_WRONG - 4 });
    expect(store.redeem("u1", p.verifier, T0).ok).toBe(true); // the pairing is still there to be redeemed
  });

  it("keeps the two numbers the security page quotes", () => {
    expect(PAIRING_TTL_MS).toBe(5 * 60 * 1000);
    expect(PAIRING_MAX_WRONG).toBe(5);
  });
});

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { randomBytes } from "node:crypto";
import { pgTable, text } from "drizzle-orm/pg-core";
import { describe, expect, it } from "vitest";
import { LOCKED_TEXT, encryptText, keyIdOf, parseStored } from "../src/crypto/cipher.js";
import { KeyNeeded, runWithKey, type KeyCtx } from "../src/crypto/context.js";
import { KeyStore, type HeldKey } from "../src/crypto/keystore.js";
import { LockedTextWrite, SECRET_KEYS, mapSecretStrings, secretJson, secretStrings, secretText } from "../src/db/secret.js";

/*
 * What the two column types do at the database boundary, without a database: mapToDriverValue is the write (the value handed to
 * Postgres) and mapFromDriverValue is the read (the value coming out of it). The key they work with comes from the context in
 * crypto/context.ts, so a context is all a test needs. The app has the same columns covered against real Postgres.
 */

const T0 = new Date("2026-03-02T08:00:00.000Z");
const key = randomBytes(32);
const store = new KeyStore();
const held: HeldKey = store.put("u1", key, T0);
/** A key that was forgotten: zero-filled, so neither a write nor a read can use it. */
const zeroed = (): HeldKey => ({ userId: "u1", key: Buffer.alloc(32), keyId: keyIdOf(key) });

const notes = pgTable("note", {
  id: text("id"),
  title: secretText("title"),
  note: secretText("note"),
  doc: secretJson("doc"),
  needs: secretJson<string[]>("needs", { allStrings: true }),
});
const chosen = pgTable("chosen", { own: secretJson("own", { keys: ["kind"] }) });

/** A document as the app stores one: ids, dates and numbers beside the text a person wrote. */
const doc = { taskId: "t1", title: "Call mum", count: 3, when: "2026-03-02", tasks: [{ id: "x", notes: "Buy soil" }], careMenu: ["tea", "walk"] };

const user = (over: Partial<Extract<KeyCtx, { kind: "user" }>> = {}): KeyCtx => ({
  kind: "user",
  userId: "u1",
  encryption: true,
  key: held,
  sawLocked: false,
  ...over,
});
const system = (keys: KeyStore = store): KeyCtx => ({ kind: "system", store: keys, now: () => T0 });
/** Runs a mapping the way a request does, with its context in place. */
const within = <T>(ctx: KeyCtx, fn: () => T): Promise<T> => runWithKey(ctx, async () => fn());

describe("secretText: the write", () => {
  it("seals the text with the key of the context, and calls it by name", async () => {
    const raw = (await within(user(), () => notes.title.mapToDriverValue("Write the report ✓"))) as string;
    expect(raw).toMatch(/^hc1:[0-9a-f]{8}:[A-Za-z0-9+/=]+$/);
    expect(parseStored(raw)!.keyId).toBe(keyIdOf(key));
    expect(raw).not.toContain("report");
    expect(await within(user(), () => notes.title.mapFromDriverValue(raw))).toBe("Write the report ✓");
  });

  it("draws a fresh IV per value, so two writes of one text differ", async () => {
    const both = (await within(user(), () => [notes.title.mapToDriverValue("same"), notes.title.mapToDriverValue("same")])) as string[];
    expect(both[0]).not.toBe(both[1]);
    expect(await within(user(), () => both.map((v) => notes.title.mapFromDriverValue(v)))).toEqual(["same", "same"]);
  });

  it("seals the empty string, and a long one", async () => {
    for (const sample of ["", "x".repeat(200), "Write ✓\nnewline"]) {
      const raw = (await within(user(), () => notes.note.mapToDriverValue(sample))) as string;
      expect(raw.startsWith("hc1:")).toBe(true);
      expect(await within(user(), () => notes.note.mapFromDriverValue(raw))).toBe(sample);
    }
  });

  it("needs the key when the person has encryption on", async () => {
    await expect(within(user({ key: null }), () => notes.title.mapToDriverValue("New"))).rejects.toBeInstanceOf(KeyNeeded);
    await expect(within(user({ key: zeroed() }), () => notes.title.mapToDriverValue("New"))).rejects.toBeInstanceOf(KeyNeeded);
  });

  it("writes as it is with no key in the picture: no context, a system context, encryption off", async () => {
    expect(notes.title.mapToDriverValue("Plain")).toBe("Plain");
    expect(await within(system(), () => notes.title.mapToDriverValue("Plain"))).toBe("Plain");
    expect(await within(user({ encryption: false, key: null }), () => notes.title.mapToDriverValue("Plain"))).toBe("Plain");
  });

  it("refuses to write the locked marker, in any context", async () => {
    expect(() => notes.title.mapToDriverValue(LOCKED_TEXT)).toThrow("locked_text_write");
    await expect(within(user(), () => notes.title.mapToDriverValue(LOCKED_TEXT))).rejects.toBeInstanceOf(LockedTextWrite);
    await expect(within(user({ encryption: false, key: null }), () => notes.note.mapToDriverValue(LOCKED_TEXT))).rejects.toThrow("locked_text_write");
  });
});

describe("secretText: the read", () => {
  it("reads text that was stored plain as it is", async () => {
    expect(await within(user(), () => notes.title.mapFromDriverValue("From before encryption"))).toBe("From before encryption");
    expect(await within(user({ key: null }), () => notes.title.mapFromDriverValue("Still readable"))).toBe("Still readable");
    expect(await within(system(), () => notes.title.mapFromDriverValue("Still readable"))).toBe("Still readable");
  });

  it("gives the locked marker for a sealed value when the key is not held, and says so on the context", async () => {
    const raw = await within(user(), () => notes.title.mapToDriverValue("Sealed"));
    const ctx = user({ key: null });
    expect(await within(ctx, () => notes.title.mapFromDriverValue(raw))).toBe(LOCKED_TEXT);
    expect(ctx.kind === "user" && ctx.sawLocked).toBe(true);
  });

  it("reads a sealed value as locked with no context at all", async () => {
    const raw = await within(user(), () => notes.title.mapToDriverValue("Sealed"));
    expect(notes.title.mapFromDriverValue(raw)).toBe(LOCKED_TEXT);
  });

  it("opens only the value that key wrote", async () => {
    const someoneElse = encryptText(randomBytes(32), "Not yours");
    const ctx = user();
    expect(await within(ctx, () => notes.title.mapFromDriverValue(someoneElse))).toBe(LOCKED_TEXT);
    expect(ctx.kind === "user" && ctx.sawLocked).toBe(true);
  });

  it("a system context reads through the key store, and stops when the key is forgotten", async () => {
    const sys = new KeyStore();
    const theirs = sys.put("someone", randomBytes(32), T0);
    const stored = encryptText(theirs.key, "Seen by the scheduler");
    expect(await within(system(sys), () => notes.title.mapFromDriverValue(stored))).toBe("Seen by the scheduler");
    sys.forget("someone");
    expect(await within(system(sys), () => notes.title.mapFromDriverValue(stored))).toBe(LOCKED_TEXT);
  });

  it("returns the stored value untouched when the person has encryption off", async () => {
    const raw = await within(user(), () => notes.title.mapToDriverValue("Sealed"));
    expect(await within(user({ encryption: false, key: null }), () => notes.title.mapFromDriverValue(raw))).toBe(raw);
  });

  it("a zero-filled key reads locked too", async () => {
    const raw = await within(user(), () => notes.title.mapToDriverValue("Sealed"));
    expect(await within(user({ key: zeroed() }), () => notes.title.mapFromDriverValue(raw))).toBe(LOCKED_TEXT);
  });
});

describe("secretJson", () => {
  it("seals the strings under secret keys and leaves ids, dates and numbers readable", async () => {
    const written = (await within(user(), () => notes.doc.mapToDriverValue(doc))) as string;
    const raw = JSON.parse(written);
    expect(Object.keys(raw).sort()).toEqual(Object.keys(doc).sort());
    expect(raw.taskId).toBe("t1");
    expect(raw.count).toBe(3);
    expect(raw.when).toBe("2026-03-02");
    expect(raw.tasks[0].id).toBe("x");
    expect(raw.title.startsWith("hc1:")).toBe(true);
    expect(raw.tasks[0].notes.startsWith("hc1:")).toBe(true);
    expect(raw.careMenu.every((v: string) => v.startsWith("hc1:"))).toBe(true);
    expect(written).not.toContain("Call mum");
    expect(await within(user(), () => notes.doc.mapFromDriverValue(written))).toEqual(doc);
  });

  it("reads the secret strings locked without the key, the rest as stored", async () => {
    const written = (await within(user(), () => notes.doc.mapToDriverValue(doc))) as string;
    const ctx = user({ key: null });
    expect(await within(ctx, () => notes.doc.mapFromDriverValue(written))).toEqual({
      taskId: "t1",
      title: LOCKED_TEXT,
      count: 3,
      when: "2026-03-02",
      tasks: [{ id: "x", notes: LOCKED_TEXT }],
      careMenu: [LOCKED_TEXT, LOCKED_TEXT],
    });
    expect(ctx.kind === "user" && ctx.sawLocked).toBe(true);
  });

  it("does not need the key for a document with no secret string in it", async () => {
    const written = (await within(user({ key: null }), () => notes.doc.mapToDriverValue({ taskId: "t1", count: 2 }))) as string;
    expect(JSON.parse(written)).toEqual({ taskId: "t1", count: 2 });
  });

  it("encrypts every string of a column declared with allStrings, wherever it sits", async () => {
    const list = ["Buy soil", { b: "c" }, ["d"], 1];
    const written = (await within(user(), () => notes.needs.mapToDriverValue(list as unknown as string[]))) as string;
    const raw = JSON.parse(written);
    expect(raw[0].startsWith("hc1:")).toBe(true);
    expect(raw[1].b.startsWith("hc1:")).toBe(true);
    expect(raw[2][0].startsWith("hc1:")).toBe(true);
    expect(raw[3]).toBe(1);
    expect(await within(user(), () => notes.needs.mapFromDriverValue(written))).toEqual(list);
  });

  it("takes the key set it was declared with", async () => {
    const own = { kind: "private", title: "stays plain", inner: { kind: ["a", "b"], name: "plain too" } };
    const written = (await within(user(), () => chosen.own.mapToDriverValue(own))) as string;
    const raw = JSON.parse(written);
    expect(raw.kind.startsWith("hc1:")).toBe(true);
    expect(raw.title).toBe("stays plain");
    expect(raw.inner.kind.every((v: string) => v.startsWith("hc1:"))).toBe(true);
    // an object under a secret key decides for itself: only its own secret keys count
    expect(raw.inner.name).toBe("plain too");
    expect(await within(user(), () => chosen.own.mapFromDriverValue(written))).toEqual(own);
  });

  it("refuses the locked marker anywhere in the document, under a secret key or not", async () => {
    await expect(within(user(), () => notes.doc.mapToDriverValue({ title: LOCKED_TEXT }))).rejects.toThrow("locked_text_write");
    await expect(within(user(), () => notes.doc.mapToDriverValue({ nested: { other: LOCKED_TEXT } }))).rejects.toThrow("locked_text_write");
    expect(() => notes.doc.mapToDriverValue({ taskId: LOCKED_TEXT })).toThrow("locked_text_write");
  });

  it("has nothing to seal in undefined, and seals a document that is a bare string", async () => {
    expect(await within(user(), () => notes.doc.mapToDriverValue(undefined))).toBeUndefined();
    // jsonb can hold a string as the whole document; every string is secret in a column declared with allStrings
    const written = (await within(user(), () => notes.needs.mapToDriverValue("Buy soil" as unknown as string[]))) as string;
    expect(written.startsWith('"hc1:')).toBe(true);
    expect(await within(user(), () => notes.needs.mapFromDriverValue(written))).toBe("Buy soil");
    expect(notes.needs.mapFromDriverValue("not json at all")).toBe("not json at all");
  });

  it("keeps a document key named __proto__ as the key it is", async () => {
    const odd = JSON.parse('{"__proto__": {"title": "odd"}, "title": "T"}');
    const written = (await within(user(), () => notes.doc.mapToDriverValue(odd))) as string;
    const raw = JSON.parse(written);
    expect(Object.keys(raw).sort()).toEqual(["__proto__", "title"]);
    expect(raw.title.startsWith("hc1:")).toBe(true);
    expect(raw.__proto__.title.startsWith("hc1:")).toBe(true); // an object under a secret key still counts its own keys
    const back = (await within(user(), () => notes.doc.mapFromDriverValue(written))) as Record<string, unknown>;
    expect(Object.getOwnPropertyDescriptor(back, "__proto__")!.value).toEqual({ title: "odd" });
    expect(back.title).toBe("T");
  });

  it("writes the document as it is when there is no key in the picture", async () => {
    expect(JSON.parse((notes.doc.mapToDriverValue(doc)) as string)).toEqual(doc);
    expect(JSON.parse((await within(system(), () => notes.doc.mapToDriverValue(doc))) as string)).toEqual(doc);
  });
});

describe("the helpers of secret.ts", () => {
  it("names the keys whose text is secret, and leaves the ones SQL reads plain", () => {
    for (const k of ["title", "notes", "backlogNote", "firstStep", "careLabel", "note", "name", "nickname", "code", "keywords", "text", "cue", "whereStopped", "nextStep", "careMenu", "reason", "tags", "needs"]) {
      expect(SECRET_KEYS.has(k)).toBe(true);
    }
    for (const k of ["id", "taskId", "date", "count", "action", "trigger", "startsAt", "key", "cap", "params"]) expect(SECRET_KEYS.has(k)).toBe(false);
  });

  it("lists the strings a column would encrypt, in document order", () => {
    expect(secretStrings(doc)).toEqual(["Call mum", "Buy soil", "tea", "walk"]);
    expect(secretStrings({ title: "a", nested: { title: "b", notes: ["c"] } })).toEqual(["a", "b", "c"]);
    expect(secretStrings("a bare string")).toEqual([]);
    expect(secretStrings(null)).toEqual([]);
    expect(secretStrings({ count: 1, on: true, off: false, none: null })).toEqual([]);
  });

  it("follows the options it is given", () => {
    expect(secretStrings(doc, { keys: ["title"] })).toEqual(["Call mum"]);
    expect(secretStrings(doc, { allStrings: true })).toEqual(["t1", "Call mum", "2026-03-02", "x", "Buy soil", "tea", "walk"]);
    const i18n = { key: "server:activity.paused", cap: true, params: { title: "Plan", count: 2, cleared: { key: "server:activity.sickLater" } } };
    // only the top-level message id is spared; a nested one is text like any other
    expect(secretStrings(i18n, { allStrings: true, plainAtTop: ["key"] })).toEqual(["Plan", "server:activity.sickLater"]);
  });

  it("maps only the strings it would encrypt, into a copy", () => {
    const marked = mapSecretStrings(doc, {}, (t) => `[${t}]`) as typeof doc;
    expect(marked).toEqual({ ...doc, title: "[Call mum]", tasks: [{ ...doc.tasks[0]!, notes: "[Buy soil]" }], careMenu: ["[tea]", "[walk]"] });
    expect(doc.title).toBe("Call mum"); // the document it was given is untouched
    expect(mapSecretStrings({ kind: "a", title: "b" }, { keys: ["kind"] }, (t) => t.toUpperCase())).toEqual({ kind: "A", title: "b" });
  });
});

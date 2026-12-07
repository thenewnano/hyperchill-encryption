// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Shwan Ciyako

import { randomBytes } from "node:crypto";
import { describe, expect, it } from "vitest";
import { KeyNeeded, currentKeyCtx, hasKey, runWithKey, type KeyCtx } from "../src/crypto/context.js";
import { KeyStore, type HeldKey } from "../src/crypto/keystore.js";

const T0 = new Date("2026-03-02T08:00:00.000Z");
const held = (userId: string): HeldKey => new KeyStore().put(userId, randomBytes(32), T0);
const user = (userId: string, over: Partial<Extract<KeyCtx, { kind: "user" }>> = {}): KeyCtx => ({
  kind: "user",
  userId,
  encryption: true,
  key: null,
  sawLocked: false,
  ...over,
});
const tick = () => new Promise<void>((resolve) => setTimeout(resolve, 1));

describe("key context", () => {
  it("is undefined outside runWithKey", () => {
    expect(currentKeyCtx()).toBeUndefined();
  });

  it("is visible inside, and gone again after", async () => {
    const ctx = user("u1");
    const seen = await runWithKey(ctx, async () => currentKeyCtx());
    expect(seen).toBe(ctx);
    expect(currentKeyCtx()).toBeUndefined();
  });

  it("survives await and Promise.all", async () => {
    const ctx = user("u1");
    await runWithKey(ctx, async () => {
      await tick();
      expect(currentKeyCtx()).toBe(ctx);
      const seen = await Promise.all([
        (async () => { await tick(); return currentKeyCtx(); })(),
        (async () => currentKeyCtx())(),
        Promise.resolve().then(() => currentKeyCtx()),
      ]);
      expect(seen).toEqual([ctx, ctx, ctx]);
    });
  });

  it("keeps parallel runs apart", async () => {
    const a = user("a");
    const b = user("b");
    const seen = await Promise.all([
      runWithKey(a, async () => { await tick(); return currentKeyCtx(); }),
      runWithKey(b, async () => { await tick(); return currentKeyCtx(); }),
    ]);
    expect(seen[0]).toBe(a);
    expect(seen[1]).toBe(b);
  });

  it("nested runWithKey shadows and then restores", async () => {
    const outer = user("outer");
    const inner = user("inner");
    await runWithKey(outer, async () => {
      await runWithKey(inner, async () => {
        await tick();
        expect(currentKeyCtx()).toBe(inner);
      });
      expect(currentKeyCtx()).toBe(outer);
    });
  });

  it("returns the value of fn and passes its rejection on", async () => {
    await expect(runWithKey(user("u1"), async () => 42)).resolves.toBe(42);
    await expect(runWithKey(user("u1"), async () => { throw new Error("boom"); })).rejects.toThrow("boom");
    expect(currentKeyCtx()).toBeUndefined();
  });

  it("lets the user context's sawLocked be set while it runs", async () => {
    const ctx = user("u1");
    await runWithKey(ctx, async () => {
      const c = currentKeyCtx();
      if (c?.kind === "user") c.sawLocked = true;
    });
    expect(ctx.kind === "user" && ctx.sawLocked).toBe(true);
  });
});

describe("hasKey", () => {
  it("is true when there is no context", () => {
    expect(hasKey()).toBe(true);
  });

  it("is true when encryption is off for the user", async () => {
    await runWithKey(user("u1", { encryption: false }), async () => expect(hasKey()).toBe(true));
  });

  it("is false when encryption is on and the key is not held", async () => {
    await runWithKey(user("u1", { encryption: true, key: null }), async () => expect(hasKey()).toBe(false));
  });

  it("is true when encryption is on and the key is held", async () => {
    await runWithKey(user("u1", { encryption: true, key: held("u1") }), async () => expect(hasKey()).toBe(true));
  });

  it("is true in a system context", async () => {
    await runWithKey({ kind: "system", store: new KeyStore(), now: () => T0 }, async () => expect(hasKey()).toBe(true));
  });
});

describe("KeyNeeded", () => {
  it("is an Error that can be told apart", () => {
    const e = new KeyNeeded();
    expect(e).toBeInstanceOf(Error);
    expect(e).toBeInstanceOf(KeyNeeded);
    expect(e.name).toBe("KeyNeeded");
    expect(e.message).not.toBe("");
  });
});

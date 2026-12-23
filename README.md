# hyperchill-encryption

The encryption code of [Hyperlull](https://hyperlull.ing), formerly HyperChill, published so anyone can check how your texts are protected. It is the same files the app runs, copied unchanged, with their tests. The rest of the app is not published. This repository and some names inside the code keep the old name.

Plain words about what the encryption protects and what it does not are on the security page: <https://hyperlull.ing/security/>. This README is for people who want to read the code.

## What the code does

Hyperlull can encrypt the texts a person writes (titles, notes, steps and so on) with a key made on their own device.

| Where | File | What it does |
|---|---|---|
| Web | `web/src/crypto/keywrap.ts` | Makes the 32-byte data key and locks a copy of it with a passphrase (PBKDF2-HMAC-SHA-256, 600 000 rounds, then AES-256-GCM). The passphrase never leaves the device. |
| Web | `web/src/crypto/passkeyWrap.ts` | Locks a copy of the key with a passkey that supports the WebAuthn `prf` extension (HKDF-SHA-256, then AES-256-GCM). |
| Web | `web/src/crypto/pairing.ts` | Hands the key to a new device with a 10-character code or QR. The server passes on one encrypted blob and never sees the code. |
| Server | `server/src/crypto/cipher.ts` | Seals and opens a text: AES-256-GCM, a fresh IV per value, stored as `hc1:<key id>:<base64>`. |
| Server | `server/src/crypto/keystore.ts` | Holds a person's key in memory only, for 2 hours after last use, and zero-fills it when it is forgotten. |
| Server | `server/src/crypto/context.ts` | Says which key, if any, the code running right now may use, through every `await`. |
| Server | `server/src/crypto/pairing.ts` | Keeps a pairing in memory for 5 minutes, once, and destroys it after 5 wrong tries. |
| Server | `server/src/db/secret.ts` | Drizzle column types that seal a text on its way into the database and open it on its way out. |

Each file starts with `// SPDX-License-Identifier: Apache-2.0` and a copyright line. Each imports only Node built-ins, its declared libraries (`drizzle-orm`, `@simplewebauthn/browser`) and the other files here, so the code builds and tests on its own.

## Run the tests

Node 24 or later.

```bash
npm install
npm test          # vitest
npm run typecheck # tsc
```

The server tests are in `server/test/`, the web tests next to their modules in `web/src/crypto/`.

## What publishing this shows

Anyone can read the encryption and test it, and check that it does what the security page says: how a text is sealed, how a key is locked, what the server holds and for how long, and how a new device receives a key.

## What publishing this does not show

These are the limits the [security page](https://hyperlull.ing/security/#cannot) lists, in fewer words, plus the one that is only about the code being published here: a repository of files says nothing about the machines running them.

- That the server we run is running exactly this code, or that the app's code reaches your browser unchanged. Nobody outside can see that.
- That encryption protects against us. The server holds your key while you use the app, and it serves the app's code. Encryption protects your texts against a leak of the database and against stolen backups, not against us or against someone who takes over our server while it holds your key.
- That the structure of your data is hidden. Times, lengths, kinds, dates and that an account exists stay readable.
- That a device that has unlocked is safe from whoever controls it.
- That the 10-character pairing code is strong on its own. It is protected by being single-use, by lasting 5 minutes, by being destroyed after 5 wrong tries and by the server keeping only a check of the code and the key locked with it, in memory.
- That a lost key comes back. If you lose your passphrase, every unlocked device and every passkey that unlocks your texts, they cannot be read again. Nobody can reset it for you, us included.

## Which app version a tag matches

The tag `app-vX.Y.Z` marks the commit with the files exactly as they are in Hyperlull X.Y.Z (HyperChill before 1.12.0). A release of the app that changes none of these files gets no tag here: its files are those of the newest tag before it. The tags are made when the app is released, from the app's own repository, by a script that refuses a file without its license header or with an import from outside this list.

The list of published files lives in the app's repository, and the copy it runs decides what this repository holds: a file under `server/` or `web/` that is not on that list is removed the next time it runs. So a change to one of these files, code or test, goes through the app repository and arrives here with the next release; a change committed only here does not last.

## License

Apache-2.0, see `LICENSE` and `NOTICE`. The license gives no right to use the name Hyperlull. Report a problem as described in `SECURITY.md`.

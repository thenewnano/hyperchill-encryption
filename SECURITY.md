# Security

## Reporting a problem

If you find a flaw in the code in this repository, or you are unsure that it does what the [security page](https://hyperchill.day/security/) says, email **privacy@hyperchill.day**. Please do not open a public issue for a flaw that could put someone's texts at risk until we have had a chance to fix it.

Say what you found, which file and line, and how to reproduce it. A test that fails is the best report. We will answer, and when the flaw is real we will fix it in HyperChill and publish the fix here, tagged with the app version that carries it.

## In scope

The code published here:

- `server/src/crypto/cipher.ts`, `keystore.ts`, `context.ts`: sealing and opening a text, the key held in the server's memory, and which request may read.
- `server/src/crypto/pairing.ts` and `web/src/crypto/pairing.ts`: handing a key to a new device with a code or a QR.
- `server/src/db/secret.ts`: how a stored text is sealed and opened at the database boundary.
- `web/src/crypto/keywrap.ts` and `web/src/crypto/passkeyWrap.ts`: locking the key with a passphrase or a passkey.

Examples: a key or passphrase that leaves the device where it should not, a stored text that can be opened without the key, a wrap that can be forged or downgraded, a pairing code that can be guessed or reused, a way to make the server keep a key longer than it says.

## Out of scope

- The rest of HyperChill (the planner, its servers, the website, the infrastructure around them). This repository holds only the encryption code. Reports about those are welcome at the same address, but this policy does not describe them.
- What the [security page](https://hyperchill.day/security/) already says we cannot promise: that encryption does not protect against us while you use the app, because the server holds your key then and serves the app's code; that times, lengths, kinds and dates stay readable; that a device that has unlocked keeps the key; that a short pairing code is protected by being single-use and short-lived, not by its length.
- Whether the server we run is running exactly this code. Nobody outside can check that, and the page says so.
- Attacks that need a device or browser that is already taken over, social engineering, and denial of service.
- Flaws in the libraries this code uses (`drizzle-orm`, `@simplewebauthn/browser`, Node.js and the browser's own cryptography). Report those to their authors.

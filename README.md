# Pulsagi Vault cryptography — v2

This MIT-licensed reference publishes the cryptographic source used by [Pulsagi Vault](https://pulsagi.com/vault/)'s current invitation-only beta. Version 2 is the only supported online and offline encryption format. Earlier v1 source is historical Git history, not a supported current format.

## What is implemented

- Argon2id v19, 64 MiB of memory (65,536 KiB), 3 passes, 4 lanes, a fresh 128-bit random salt and a 256-bit output used as an AES key-encryption key.
- Random 256-bit vault data-encryption key, wrapped using AES-256-GCM and separately used to encrypt authenticated, validated records. Random 96-bit nonce per encryption; 128-bit authentication tag; domain-separated authenticated data.
- Web Crypto non-extractable imported session keys; best-effort clearing of temporary byte buffers, not guaranteed erasure of JavaScript process memory.
- Bounded v2 envelope validation and ciphertext-only synchronization. The current app does not deploy passkey/PRF unlock: the source module contains non-exposed experimental helpers, but the browser entrypoint exports only `checkV2`, `createVerifiedV2`, `unlockV2`, and `saveV2`. The online server rejects any nonempty passkey wraps.

See the [security overview](https://pulsagi.com/vault/security/) and [technical whitepaper](https://pulsagi.com/vault/security/whitepaper.md) for the format and threat model.

## Reproduce and test

Use Node.js 24 or newer. The cryptographic library and bundler are pinned in the lockfile. The Noble Hashes MIT license is embedded in the generated bundle. This reference uses synthetic test fixtures only.

```sh
npm ci
npm test
npm run verify
```

`npm run build` regenerates `crypto-v2.js`; `npm run verify` checks byte-for-byte equality against the published worker. The worker is built from the same source entrypoint as the production worker.

## Verify release fingerprints

`release-hashes.txt` lists SHA-256 fingerprints of the corresponding public browser app assets; the full private application is not included here. Verify the worker:

```sh
sha256sum crypto-v2.js
```

Compare with the `/crypto-v2.js` entry in the [live release manifest](https://vault.pulsagi.com/security/release-hashes.txt). The public worker file is served at [vault.pulsagi.com/crypto-v2.js](https://vault.pulsagi.com/crypto-v2.js). Hashes are unsigned fingerprints, not signatures or proof the server is uncompromised.

## Scope and security

The repository contains only cryptography reference code, pinned dependencies, reproducible build tooling, and synthetic tests—not production configuration, authentication/backend source, secrets or customer records. The app is not independently audited; automated tests do not constitute an audit. A compromised device/browser, malicious delivered code, weak master passphrases or service compromise can expose secrets. Lost passphrases cannot be recovered.

Hybrid post-quantum TLS is a separate browser-to-Cloudflare transport property on supported connections. It does not mean all connections or the vault as a whole are quantum-proof.

Report suspected vulnerabilities privately through the [disclosure policy](https://pulsagi.com/vault/security/disclosure/). License: MIT (see LICENSE).

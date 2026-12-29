# Pulsagi Vault cryptography

MIT-licensed v1 client-side cryptography reference for [Pulsagi Vault](https://vault.pulsagi.com/).
This small repository contains the encryption, decryption, KDF, envelope and record validation functions extracted from the browser application's source, with a copyright header and module exports added. It does not contain account credentials, backend source, production configuration, or customer records.

## Format

- AES-256-GCM using Web Crypto, random 96-bit IV for each encryption and 128-bit authentication tag.
- PBKDF2-HMAC-SHA-256 with 600,000 iterations and 128-bit random salt at vault creation or passphrase change.
- Non-extractable key. AAD is the UTF-8 string `Pulsagi Vault envelope v1`.
- Base64 salt, IV and ciphertext (including tag); v1 envelope fields: version, iterations, salt, iv, ciphertext.
- See the [security overview](https://vault.pulsagi.com/security) and [technical whitepaper](https://vault.pulsagi.com/security/whitepaper.md) for exact format and limitations.

## Run the tests

Use Node.js 22 or newer; no third-party packages are needed.

```sh
npm test
```

Tests use synthetic data only and check encryption/decryption, random IVs, wrong passphrase and modified ciphertext rejection. Automated tests are not an independent security audit.

## Verify

`release-hashes.txt` contains SHA-256 digests of the corresponding browser bundle and source extract. To verify this extract:

```sh
sha256sum crypto-v1.js
```

Compare it with the entry for /security/crypto-v1.js. The matching website release publishes the same manifest. An unsigned hash is not proof that the server or deployment is uncompromised. The main Vault repository remains private and the public extract does not cover the entire app.

## Security

The Vault is an invitation-only beta, not independently audited. Weak passphrases, malicious client code, compromised devices or browser extensions can expose secrets. A lost passphrase cannot be recovered by the service. Do not use real vault credentials to test this module.

Report vulnerabilities privately via https://vault.pulsagi.com/security/disclosure. See LICENSE for the license of the source in this repository.

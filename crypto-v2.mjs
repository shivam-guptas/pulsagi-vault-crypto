// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shivam Gupta. V2 crypto module; the browser entrypoint exposes only the active primitives. Not independently audited.
import { argon2idAsync } from '@noble/hashes/argon2.js';

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true });
import { KDF, LIMIT, base64, fail, bytes, exact, checkKdf, credentialBytes, checkV2 } from './envelope-v2.mjs';
export { checkV2 };
const random = n => crypto.getRandomValues(new Uint8Array(n));
const aad = (...parts) => enc.encode(JSON.stringify(['Pulsagi Vault', 2, ...parts]));
const masterAAD = e => aad('master-wrap', e.vaultId, e.kdf.algorithm, e.kdf.version,
  e.kdf.memoryKiB, e.kdf.passes, e.kdf.parallelism, e.kdf.salt);
const dataAAD = e => aad('vault-data', e.vaultId);
const passkeyAAD = (e, p) => aad('passkey-wrap', e.vaultId, p.credentialId, p.prfSalt);
const importAES = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt','decrypt']);
async function encrypt(key, plaintext, additionalData) {
  const iv = random(12);
  const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData, tagLength: 128 }, key, plaintext);
  return { iv: base64(iv), ciphertext: base64(new Uint8Array(ciphertext)) };
}
async function decrypt(key, wrapped, additionalData) {
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(wrapped.iv, 12), additionalData,
    tagLength: 128 }, key, bytes(wrapped.ciphertext, undefined, LIMIT * 3 / 4)));
}
export async function deriveMaster(password, kdf) {
  checkKdf(kdf);
  if (typeof password !== 'string' || password.length < 1 || password.length > 512) throw new Error('Invalid passphrase.');
  const input = enc.encode(password);
  let raw;
  try {
    raw = await argon2idAsync(input, bytes(kdf.salt, 16), {
      m: KDF.memoryKiB, t: KDF.passes, p: KDF.parallelism, version: KDF.version, dkLen: 32,
      maxmem: 80 * 1024 * 1024
    });
    return await importAES(raw);
  } finally { input.fill(0); raw?.fill(0); }
}
function records(value) {
  if (!Array.isArray(value) || value.length > 5000) fail();
  const seen = new Set();
  for (const item of value) {
    if (!item || typeof item.id !== 'string' || !/^[a-f0-9-]{36}$/.test(item.id) ||
        seen.has(item.id) || !['login','note','secret'].includes(item.type) ||
        typeof item.title !== 'string' || typeof item.updated !== 'number' || !Number.isFinite(item.updated)) fail();
    for (const field of ['username','password','website','content']) if (typeof item[field] !== 'string') fail();
    seen.add(item.id);
  }
  return value;
}
async function encryptRecords(key, e, value) {
  const plaintext = enc.encode(JSON.stringify({ version: 2, items: records(value) }));
  try {
    if (plaintext.length + 16 > LIMIT * 3 / 4) throw new Error('Vault capacity reached.');
    return await encrypt(key, plaintext, dataAAD(e));
  } finally { plaintext.fill(0); }
}
async function decryptRecords(key, e) {
  const plain = await decrypt(key, e.data, dataAAD(e));
  try {
    const content = JSON.parse(dec.decode(plain));
    exact(content, ['version','items']);
    if (content.version !== 2) fail();
    return records(content.items);
  } finally { plain.fill(0); }
}
async function unwrapMaster(password, e) {
  return decrypt(await deriveMaster(password, e.kdf), e.master, masterAAD(e));
}
export async function createV2(password, items) {
  const e = { version: 2, vaultId: base64(random(16)), kdf: { ...KDF, salt: base64(random(16)) }, passkeys: [] };
  const raw = random(32);
  try {
    const key = await importAES(raw);
    e.master = await encrypt(await deriveMaster(password, e.kdf), raw, masterAAD(e));
    e.data = await encryptRecords(key, e, items);
    return { envelope: checkV2(e), key };
  } finally { raw.fill(0); }
}
export async function unlockV2(password, envelope) {
  const e = checkV2(envelope);
  const raw = await unwrapMaster(password, e);
  try {
    const key = await importAES(raw);
    return { key, items: await decryptRecords(key, e) };
  } finally { raw.fill(0); }
}
export async function saveV2(key, envelope, items) {
  const e = checkV2(envelope);
  // Never overwrite a valid vault with a mismatched key.
  await decryptRecords(key, e);
  e.data = await encryptRecords(key, e, items);
  return checkV2(e);
}
export async function rotateV2(password, newPassword, envelope) {
  const { items } = await unlockV2(password, envelope);
  if (typeof newPassword !== 'string' || newPassword.length < 16) throw new Error('Choose a longer passphrase.');
  // Rotate the data key too. Old backups/old keys can still decrypt old ciphertext,
  // but cannot decrypt records under the new data key. Passkeys require re-enrollment.
  return createV2(newPassword, items);
}
// Experimental helpers below are not exposed by the production Worker entrypoint.
async function passkeyKey(prf, e, p) {
  if (!(prf instanceof Uint8Array) || prf.length !== 32) throw new Error('Passkey encryption is unavailable.');
  const base = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256',
    salt: bytes(p.prfSalt, 32), info: aad('passkey-kek', e.vaultId,p.credentialId) },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt','decrypt']);
}
export function newPasskeySalt() { return base64(random(32)); }
// PRF bytes must come from an actual verified, user-mediated WebAuthn get()
// on the eventual app origin; this module doesn't implement that ceremony.
export async function addPasskey(password, envelope, credentialId, prfSalt, prf) {
  const e = checkV2(envelope);
  credentialBytes(credentialId);
  bytes(prfSalt, 32);
  if (e.passkeys.length >= 4 || e.passkeys.some(p => p.credentialId === credentialId)) fail();
  const raw = await unwrapMaster(password, e);
  try {
    await decryptRecords(await importAES(raw), e);
    const p = { credentialId, prfSalt };
    const wrapped = await encrypt(await passkeyKey(prf, e, p), raw, passkeyAAD(e, p));
    // Verify wrapping before returning anything a caller may persist.
    const recovered = await decrypt(await passkeyKey(prf, e, p), wrapped, passkeyAAD(e, p));
    try {
      if (recovered.length !== raw.length || !recovered.every((x,i) => x === raw[i])) fail();
    } finally { recovered.fill(0); }
    e.passkeys.push({ ...p, ...wrapped });
    return checkV2(e);
  } finally { raw.fill(0); }
}
export async function unlockPasskey(envelope, credentialId, prf) {
  const e = checkV2(envelope);
  const p = e.passkeys.find(x => x.credentialId === credentialId);
  if (!p) throw new Error('Passkey is not enrolled.');
  const raw = await decrypt(await passkeyKey(prf, e, p), p, passkeyAAD(e, p));
  try {
    const key = await importAES(raw);
    return { key, items: await decryptRecords(key, e) };
  } finally { raw.fill(0); }
}

export async function createVerifiedV2(password, items) {
  const created = await createV2(password, items);
  const recovered = await unlockV2(password, created.envelope);
  if (JSON.stringify(items) !== JSON.stringify(recovered.items)) throw new Error("Vault verification failed.");
  return created;
}

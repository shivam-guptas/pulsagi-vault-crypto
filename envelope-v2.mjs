// Shared bounded structural validation. No password processing or cryptographic dependencies.
export const KDF = Object.freeze({ algorithm: 'argon2id', version: 19, memoryKiB: 65536, passes: 3, parallelism: 4 });
export const LIMIT = 880000;
export const base64 = bytes => {
  let s = '';
  for (let i = 0; i < bytes.length; i += 8192) s += String.fromCharCode(...bytes.subarray(i, i + 8192));
  return btoa(s);
};
export const fail = () => { throw new Error('Invalid v2 encrypted vault.'); };
export function bytes(value, length, max = length) {
  if (typeof value !== 'string' || value.length > Math.ceil(max / 3) * 4 || value.length % 4 ||
      !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) fail();
  const out = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if ((length !== undefined && out.length !== length) || out.length > max || base64(out) !== value) fail();
  return out;
}
export function exact(o, keys) {
  if (!o || typeof o !== 'object' || Array.isArray(o) || Object.keys(o).sort().join(',') !== keys.slice().sort().join(',')) fail();
}
export function checkKdf(k) {
  exact(k, ['algorithm','version','memoryKiB','passes','parallelism','salt']);
  for (const [name, value] of Object.entries(KDF)) if (k[name] !== value) fail();
  bytes(k.salt, 16);
}
export function credentialBytes(id) {
  const out = bytes(id, undefined, 1024);
  if (!out.length) fail();
  return out;
}
function checkWrap(w, fields) {
  exact(w, ['iv','ciphertext',...fields]);
  bytes(w.iv, 12);
  bytes(w.ciphertext, 48);
}
export function checkV2(e) {
  exact(e, ['version','vaultId','kdf','master','data','passkeys']);
  if (e.version !== 2) fail();
  bytes(e.vaultId, 16);
  checkKdf(e.kdf);
  checkWrap(e.master, []);
  exact(e.data, ['iv','ciphertext']);
  bytes(e.data.iv, 12);
  if (typeof e.data.ciphertext !== 'string' || e.data.ciphertext.length > LIMIT ||
      bytes(e.data.ciphertext, undefined, LIMIT * 3 / 4).length < 16) fail();
  if (!Array.isArray(e.passkeys) || e.passkeys.length > 4) fail();
  const ids = new Set();
  for (const p of e.passkeys) {
    checkWrap(p, ['credentialId','prfSalt']);
    credentialBytes(p.credentialId);
    bytes(p.prfSalt, 32);
    if (ids.has(p.credentialId)) fail();
    ids.add(p.credentialId);
  }
  // Deep snapshot: prevent mutable callers changing parameters across async operations.
  return JSON.parse(JSON.stringify(e));
}

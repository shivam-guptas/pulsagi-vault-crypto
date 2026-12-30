import { test } from 'node:test';
import assert from 'node:assert/strict';
import { argon2Sync } from 'node:crypto';
import { checkV2, createV2, deriveMaster, unlockV2, saveV2, createVerifiedV2 } from './crypto-v2.mjs';

const random=n=>crypto.getRandomValues(new Uint8Array(n));
const b64=bytes=>Buffer.from(bytes).toString('base64');
const password = 'synthetic-only old master passphrase';
const nextPassword = 'synthetic-only replacement master passphrase';
const item = { id: 'ba7cf815-585d-4d90-a480-6f49e04d1bb4', type: 'login', title: 'Synthetic record',
  username: 'fixture@example.invalid', password: 'fixture-secret-value', website: '', content: 'fixture only', updated: 1 };
const copy = structuredClone;
const change = s => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
let e, sessionKey;

test('Argon2id derivation agrees with independent Node implementation; nonextractable key', async () => {
  const kdf = { algorithm: 'argon2id', version: 19, memoryKiB: 65536, passes: 3, parallelism: 4, salt: b64(new Uint8Array(16)) };
  const key = await deriveMaster(password, kdf);
  const reference = argon2Sync('argon2id', { message: Buffer.from(password), nonce: Buffer.alloc(16),
    memory: 65536, passes: 3, parallelism: 4, tagLength: 32 });
  try {
    const refKey = await crypto.subtle.importKey('raw', reference, 'AES-GCM', false, ['decrypt']);
    const params = { name: 'AES-GCM', iv: random(12) };
    const ciphertext = await crypto.subtle.encrypt(params, key, new Uint8Array([1,2,3]));
    assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt(params,refKey,ciphertext)),new Uint8Array([1,2,3]));
    assert.equal(key.extractable, false);
  } finally { reference.fill(0); }
});
test('v2 creation and unlock: no cleartext, random salts, wrong passphrases fail', async () => {
  const created = await createV2(password, [item]);
  e = created.envelope; sessionKey = created.key;
  assert.equal(e.version, 2);
  assert.equal(e.kdf.algorithm, 'argon2id');
  assert.equal(sessionKey.extractable, false);
  const stored = JSON.stringify(e);
  for (const secret of [password,item.password,item.username,item.title]) assert.ok(!stored.includes(secret));
  assert.deepEqual((await unlockV2(password, e)).items, [item]);
  await assert.rejects(unlockV2('wrong', e));
  const second = await createV2(password, [item]);
  for (const [a,b] of [[e.vaultId,second.envelope.vaultId],[e.master.iv,second.envelope.master.iv],
    [e.kdf.salt,second.envelope.kdf.salt],[e.data.ciphertext,second.envelope.data.ciphertext]]) assert.notEqual(a,b);
});
test('reject malformed, oversized, downgraded and tampered envelopes', async () => {
  for (const mutate of [
    x => x.version=1, x => x.kdf.memoryKiB=8, x => x.kdf.memoryKiB=2**30,
    x => x.kdf.parallelism=1, x => x.kdf.algorithm='pbkdf2', x => x.kdf.version=16,
    x => x.master.iv='AA==', x => x.master.ciphertext='AA==', x => x.data.ciphertext='A'.repeat(880004),
    x => x.extra='unsupported', x => x.passkeys=[{}, {}, {}, {}, {}]
  ]) { const invalid=copy(e);mutate(invalid);assert.throws(()=>checkV2(invalid)); }
  for (const mutate of [
    x => x.master.ciphertext=change(x.master.ciphertext),
    x => x.data.ciphertext=change(x.data.ciphertext),
    x => x.vaultId=b64(random(16)), x=>x.kdf.salt=b64(random(16))
  ]) {const corrupted=copy(e);mutate(corrupted);await assert.rejects(unlockV2(password,corrupted));}
});
test('record writes use fresh IV; wrong key cannot save', async () => {
  const one=await saveV2(sessionKey,e,[{...item,title:'Edited'}]);
  assert.notEqual(one.data.iv,e.data.iv);
  assert.equal(one.master.ciphertext,e.master.ciphertext);
  assert.equal((await unlockV2(password,one)).items[0].title,'Edited');
  const wrong=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  await assert.rejects(saveV2(wrong,e,[]));
});
test('verified fresh creation and passphrase change rotate the random data key', async () => {
  const restored=await unlockV2(password,e);
  const rotated=await createVerifiedV2(nextPassword,restored.items);
  assert.equal(rotated.envelope.passkeys.length,0);
  assert.notEqual(rotated.envelope.vaultId,e.vaultId);
  assert.deepEqual((await unlockV2(nextPassword,rotated.envelope)).items,[item]);
  await assert.rejects(unlockV2(password,rotated.envelope));
  await assert.rejects(saveV2(sessionKey,rotated.envelope,[]));
});

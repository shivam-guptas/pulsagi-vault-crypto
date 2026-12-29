import {test} from 'node:test';
import assert from 'node:assert/strict';
import {random,b64,derive,seal,unseal} from './crypto-v1.js';
test('public crypto extract decrypts its own envelopes and rejects tampering',async()=>{
 const salt=b64(random(16)),key=await derive('synthetic passphrase for public test only',salt);
 const data=[{id:crypto.randomUUID(),type:'login',title:'test',username:'fixture',password:'synthetic',website:'',content:'',updated:1}];
 const envelope=await seal(key,salt,data);
 assert.equal(key.extractable,false);
 assert.deepEqual(await unseal(key,envelope),data);
 assert.notEqual((await seal(key,salt,data)).iv,envelope.iv);
 await assert.rejects(()=>unseal(key,{...envelope,ciphertext:(envelope.ciphertext[0]==='A'?'B':'A')+envelope.ciphertext.slice(1)}));
 await assert.rejects(async()=>unseal(await derive('wrong passphrase',salt),envelope));
});

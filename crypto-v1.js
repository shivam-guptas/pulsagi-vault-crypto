// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Shivam Gupta. See the accompanying MIT license.
// Exact source extract from the vault browser bundle.
const types={login:{label:"Passwords",single:"Password",icon:"key"},note:{label:"Notes",single:"Secure note",icon:"note"},secret:{label:"Sensitive info",single:"Sensitive record",icon:"secret"}};
const enc=new TextEncoder(),dec=new TextDecoder("utf-8",{fatal:true});
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const b64=bytes=>{let s="";for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(s)};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const aad=enc.encode("Pulsagi Vault envelope v1");
const iterations=600000;
function checkEnvelope(e){
 if(!e||typeof e!=="object"||e.version!==1||e.iterations!==iterations||typeof e.salt!=="string"||typeof e.iv!=="string"||typeof e.ciphertext!=="string"||e.ciphertext.length>880000||unb64(e.salt).length!==16||unb64(e.iv).length!==12||unb64(e.ciphertext).length<16)throw Error("Invalid encrypted vault file.");
 return {version:1,iterations,salt:e.salt,iv:e.iv,ciphertext:e.ciphertext};
}
async function derive(password,salt){
 const input=enc.encode(password);try{
  const base=await crypto.subtle.importKey("raw",input,"PBKDF2",false,["deriveKey"]);
  return await crypto.subtle.deriveKey({name:"PBKDF2",salt:unb64(salt),iterations,hash:"SHA-256"},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
 }finally{input.fill(0)}
}
async function seal(key,salt,data){
 const iv=random(12),raw=enc.encode(JSON.stringify({version:1,items:data}));
 try{const ct=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:aad,tagLength:128},key,raw));const ciphertext=b64(ct);if(ciphertext.length>880000)throw Error("Vault capacity reached. Export a backup and remove records before adding more.");return {version:1,iterations,salt,iv:b64(iv),ciphertext}}finally{raw.fill(0)}
}
async function unseal(key,envelope){
 const e=checkEnvelope(envelope);
 const plaintext=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(e.iv),additionalData:aad,tagLength:128},key,unb64(e.ciphertext)));
 try{
 const v=JSON.parse(dec.decode(plaintext));
 if(v.version!==1||!Array.isArray(v.items)||v.items.length>5000)throw Error("Invalid vault contents.");
 const seen=new Set();
 for(const i of v.items){
 if(!i||typeof i.id!=="string"||!/^[a-f0-9-]{36}$/.test(i.id)||seen.has(i.id)||!Object.hasOwn(types,i.type)||typeof i.title!=="string"||typeof i.updated!=="number")throw Error("Invalid vault contents.");
 seen.add(i.id);for(const field of ["username","password","website","content"])if(typeof i[field]!=="string")throw Error("Invalid vault contents.");
 }
 return v.items;
 }finally{plaintext.fill(0)}
}

export { random, b64, unb64, iterations, checkEnvelope, derive, seal, unseal };

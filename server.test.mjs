import {test, after} from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,createHash,webcrypto} from 'node:crypto';
process.env.NO_LISTEN='1';
process.env.NODE_ENV='test';
const {server}=await import('./server.mjs');
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const base='http://127.0.0.1:'+server.address().port;
after(()=>new Promise(resolve=>server.close(resolve)));
const b64=a=>Buffer.from(a).toString('base64url');
const token=k=>createHash('sha256').update(k).digest('base64url');
async function create(){
 const key=await webcrypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
 const raw=Buffer.from(await webcrypto.subtle.exportKey('raw',key));
 const iv=randomBytes(12);
 const data=await webcrypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode('Қазақша құпия'));
 const r=await fetch(base+'/api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({iv:b64(iv),data:b64(data),ttl:3600000,token:token(raw)})});
 assert.equal(r.status,201);return {id:(await r.json()).id,raw,key};
}
const consume=(id,t)=>fetch(base+'/api/messages/'+id+'/consume',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+t},body:'{}'});
test('twenty competing readers receive exactly one ciphertext',async()=>{
 const {id,raw,key}=await create();
 const responses=await Promise.all(Array.from({length:20},()=>consume(id,token(raw))));
 assert.equal(responses.filter(r=>r.status===200).length,1);
 assert.equal(responses.filter(r=>r.status===404).length,19);
 const record=await responses.find(r=>r.status===200).json();
 const plaintext=await webcrypto.subtle.decrypt({name:'AES-GCM',iv:Buffer.from(record.iv,'base64url')},key,Buffer.from(record.data,'base64url'));
 assert.equal(new TextDecoder().decode(plaintext),'Қазақша құпия');assert.equal(record.token,undefined);
});
test('GET and wrong access token do not consume message',async()=>{
 const {id,raw}=await create();assert.equal((await fetch(base+'/api/messages/'+id+'/consume')).status,405);
 assert.equal((await consume(id,b64(randomBytes(32)))).status,404);
 assert.equal((await consume(id,token(raw))).status,200);
});
test('foreign origin and invalid lifetime rejected',async()=>{
 assert.equal((await fetch(base+'/api/messages',{method:'POST',headers:{Origin:'https://bad.example','Content-Type':'application/json'},body:'{}'})).status,403);
 assert.equal((await fetch(base+'/api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).status,400);
});

test('three-minute lifetime accepted and assigned by server',async()=>{
 const before=Date.now();
 const r=await fetch(base+'/api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({iv:b64(randomBytes(12)),data:b64(randomBytes(32)),ttl:180000,token:b64(randomBytes(32))})});
 assert.equal(r.status,201);
 const record=await r.json();
 assert.ok(record.expires>=before+180000 && record.expires<=Date.now()+180000);
});

test('lifetime status returns remaining time without consuming ciphertext',async()=>{
 const {id,raw}=await create();
 const inspect=()=>fetch(base+'/api/messages/'+id+'/status',{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+token(raw)},body:'{}'});
 const first=await inspect();assert.equal(first.status,200);
 const details=await first.json();assert.equal(details.ttl,3600000);
 assert.ok(details.remainingMs>0 && details.remainingMs<=3600000);
 assert.equal(details.data,undefined);assert.equal(details.iv,undefined);assert.equal(details.token,undefined);
 assert.equal((await inspect()).status,200);
 assert.equal((await consume(id,token(raw))).status,200);
 assert.equal((await inspect()).status,404);
});

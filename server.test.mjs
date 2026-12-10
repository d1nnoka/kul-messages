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
 const owner=randomBytes(32);
 const key=await webcrypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
 const raw=Buffer.from(await webcrypto.subtle.exportKey('raw',key));
 const iv=randomBytes(12);
 const data=await webcrypto.subtle.encrypt({name:'AES-GCM',iv},key,new TextEncoder().encode('Қазақша құпия'));
 const r=await fetch(base+'/api/messages',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({iv:b64(iv),data:b64(data),ttl:3600000,token:token(raw),ownerToken:token(owner)})});
 assert.equal(r.status,201);return {id:(await r.json()).id,raw,key,owner};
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

const manage=(id,t,action='owner-status')=>fetch(base+'/api/messages/'+id+'/'+action,{method:'POST',headers:{'Content-Type':'application/json',Authorization:'Bearer '+t},body:'{}'});
test('owner status changes from waiting to read and reader has no management access',async()=>{
 const {id,raw,owner}=await create();
 assert.equal((await manage(id,token(raw))).status,404);
 assert.equal((await manage(id,token(raw),'revoke')).status,404);
 let state=await (await manage(id,token(owner))).json();assert.equal(state.state,'waiting');assert.equal(state.ownerToken,undefined);assert.equal(state.data,undefined);
 assert.equal((await consume(id,token(raw))).status,200);
 state=await (await manage(id,token(owner))).json();assert.equal(state.state,'read');
 assert.equal((await (await manage(id,token(owner),'revoke')).json()).state,'read');
});
test('revocation prevents reading and is idempotent',async()=>{
 const {id,raw,owner}=await create();
 assert.equal((await (await manage(id,token(owner),'revoke')).json()).state,'revoked');
 assert.equal((await consume(id,token(raw))).status,404);
 assert.equal((await (await manage(id,token(owner))).json()).state,'revoked');
 assert.equal((await (await manage(id,token(owner),'revoke')).json()).state,'revoked');
});
test('concurrent revoke and consume agree on exactly one terminal outcome',async()=>{
 const {id,raw,owner}=await create();
 const [read,revoked]=await Promise.all([consume(id,token(raw)),manage(id,token(owner),'revoke')]);
 const state=(await revoked.json()).state;
 assert.equal(state,read.status===200?'read':'revoked');
 assert.equal((await consume(id,token(raw))).status,404);
});

test('encrypted maximum-size attachment preserves bytes and metadata, rejects oversized ciphertext',async()=>{
 const {readFile}=await import('node:fs/promises');
 const html=await readFile(new URL('./index.html',import.meta.url),'utf8');
 const source=html.slice(html.indexOf('            async function packMessage('),html.indexOf('            const deliveryLabels='));
 const enc=new TextEncoder(),dec=new TextDecoder();
 const {packMessage,unpackMessage}=new Function('enc','dec','MAX_FILE','FILE_MAGIC',source+';return {packMessage,unpackMessage};')(enc,dec,2*1024*1024,enc.encode('KULFILE1'));
 const file=new File([randomBytes(2*1024*1024)],'құпия-сурет.png');
 const payload=await packMessage('Құжат пен мәтін',file);
 const raw=randomBytes(32),iv=randomBytes(12);
 const key=await webcrypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
 const data=await webcrypto.subtle.encrypt({name:'AES-GCM',iv},key,payload);
 const headers={'Content-Type':'application/json','X-Forwarded-For':'file-test'};
 const response=await fetch(base+'/api/messages',{method:'POST',headers,body:JSON.stringify({data:b64(data),iv:b64(iv),token:token(raw),ttl:180000})});
 assert.equal(response.status,201);
 const {id}=await response.json();
 const result=await fetch(base+'/api/messages/'+id+'/consume',{method:'POST',headers:{...headers,Authorization:'Bearer '+token(raw)},body:'{}'});
 assert.equal(result.status,200);
 const record=await result.json();
 const plain=await webcrypto.subtle.decrypt({name:'AES-GCM',iv:Buffer.from(record.iv,'base64url')},key,Buffer.from(record.data,'base64url'));
 const content=unpackMessage(plain);
 assert.equal(content.text,'Құжат пен мәтін');assert.equal(content.name,file.name);
 assert.deepEqual(Buffer.from(content.file),Buffer.from(await file.arrayBuffer()));
 assert.equal(unpackMessage(enc.encode('Ескі хабарлама').buffer).text,'Ескі хабарлама');
 await assert.rejects(packMessage('',new File([new Uint8Array(2*1024*1024+1)],'big.bin')),/file_size/);
 assert.equal((await fetch(base+'/api/messages',{method:'POST',headers,body:JSON.stringify({data:'A'.repeat(3000000),iv:b64(iv),token:token(raw),ttl:180000})})).status,400);
 assert.equal((await fetch(base+'/api/messages/'+id+'/consume',{method:'POST',headers:{...headers,Authorization:'Bearer '+token(raw)},body:'{}'})).status,404);
});

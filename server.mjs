import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { randomBytes, timingSafeEqual } from 'node:crypto';

const PORT = Number(process.env.PORT || 8000);
const ORIGINS = new Set((process.env.ALLOWED_ORIGINS || 'https://kul-messages.onrender.com').split(',').map(x => x.trim()));
const MAX_CIPHER = Math.ceil((2*1024*1024+65536+16)*4/3);
const MAX_BODY = MAX_CIPHER+1024;
const TTL = new Set([180000, 3600000, 86400000, 604800000]);
let redis;
const memory = new Map();
const owners = new Map();
if (process.env.REDIS_URL) {
  const { createClient } = await import('redis');
  redis = createClient({ url: process.env.REDIS_URL });
  redis.on('error', () => console.error('Storage connection error'));
  await redis.connect();
} else if (process.env.NODE_ENV === 'production') {
  throw new Error('REDIS_URL is required in production');
}
const rates = new Map();
setInterval(() => {
  const now = Date.now();
  for (const [k,v] of rates) if (v.until < now) rates.delete(k);
  for (const [k,v] of owners) if (v.expires+86400000 < now) owners.delete(k);
  for (const [k,v] of memory) if (v.expires < now) memory.delete(k);
}, 60000).unref();
const CONSUME = `local v = redis.call('GET', KEYS[1])
if not v then return false end
local record = cjson.decode(v)
if record.token ~= ARGV[1] then return false end
redis.call('DEL', KEYS[1])
local meta = redis.call('GET', KEYS[2])
if meta then
  local m = cjson.decode(meta)
  m.state = 'read'
  m.changedAt = tonumber(ARGV[2])
  redis.call('SET', KEYS[2], cjson.encode(m), 'KEEPTTL')
end
record.token = nil
return cjson.encode(record)`;
const MANAGE = `local raw = redis.call('GET', KEYS[2])
if not raw then return false end
local m = cjson.decode(raw)
if m.ownerToken ~= ARGV[1] then return false end
local now = tonumber(ARGV[2])
if m.state == 'waiting' then
  if m.expires <= now then
    m.state = 'expired'
    m.changedAt = m.expires
    redis.call('DEL', KEYS[1])
  elseif ARGV[3] == 'revoke' then
    redis.call('DEL', KEYS[1])
    m.state = 'revoked'
    m.changedAt = now
  elseif redis.call('EXISTS', KEYS[1]) == 0 then
    m.state = 'unavailable'
  end
  redis.call('SET', KEYS[2], cjson.encode(m), 'KEEPTTL')
end
m.ownerToken = nil
return cjson.encode(m)`;
function reply(res, code, body) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}
async function body(req) {
  let size = 0; const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw new Error('too_large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
function tokenEqual(a,b) {
  const aa = Buffer.from(a), bb = Buffer.from(b);
  return aa.length === bb.length && timingSafeEqual(aa,bb);
}
export const server = http.createServer(async (req,res) => {
  res.setHeader('Cache-Control','no-store, private');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('X-Frame-Options','DENY');
  const origin = req.headers.origin;
  if (origin && ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary','Origin');
    res.setHeader('Access-Control-Allow-Methods','POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers','Content-Type, Authorization');
  }
  const path = new URL(req.url, 'http://localhost').pathname;
  if (path.startsWith('/api/')) {
    if (origin && !ORIGINS.has(origin)) return reply(res,403,{error:'origin'});
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    if (req.method !== 'POST') return reply(res,405,{error:'method'});
    const ip = req.socket.remoteAddress + ':' + String(req.headers['x-forwarded-for'] || '').split(',')[0];
    const now = Date.now(), limit = rates.get(ip) || { count:0, until:now+60000 };
    if (limit.until < now) { limit.count=0; limit.until=now+60000; }
    if (++limit.count > 60 || rates.size > 10000) return reply(res,429,{error:'rate_limit'});
    rates.set(ip,limit);
    if (!String(req.headers['content-type']).startsWith('application/json')) return reply(res,415,{error:'content_type'});
    try {
      if (path === '/api/messages') {
        const {iv,data,ttl,token,ownerToken} = await body(req);
        if ((ownerToken !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(ownerToken)) || !TTL.has(ttl) || !/^[A-Za-z0-9_-]{16}$/.test(iv || '') ||
            (typeof data !== 'string' || data.length<22 || data.length>MAX_CIPHER || !/^[A-Za-z0-9_-]+$/.test(data)) || !/^[A-Za-z0-9_-]{43}$/.test(token || ''))
          return reply(res,400,{error:'invalid'});
        const id = randomBytes(24).toString('base64url');
        const record = {iv,data,token,ttl,expires:Date.now()+ttl};
        const meta = ownerToken ? {ownerToken,state:'waiting',expires:record.expires,changedAt:Date.now()} : null;
        if (redis) {
          const tx = redis.multi().set('kul:'+id,JSON.stringify(record),{PX:ttl,NX:true});
          if(meta) tx.set('kul-owner:'+id,JSON.stringify(meta),{PX:ttl+86400000,NX:true});
          await tx.exec();
        } else {
          if(memory.size>=1000) return reply(res,503,{error:'full'});
          memory.set(id,record);
          if(meta) owners.set(id,meta);
        }
        return reply(res,201,{id,expires:record.expires,remainingMs:Math.max(0,record.expires-Date.now())});
      }
      const ownerMatch = path.match(/^\/api\/messages\/([A-Za-z0-9_-]{32})\/(owner-status|revoke)$/);
      if(ownerMatch) {
        const ownerToken = String(req.headers.authorization || '').replace(/^Bearer /,'');
        if(!/^[A-Za-z0-9_-]{43}$/.test(ownerToken)) return reply(res,404,{error:'unavailable'});
        let meta;
        if(redis) {
          const raw=await redis.eval(MANAGE,{keys:['kul:'+ownerMatch[1],'kul-owner:'+ownerMatch[1]],arguments:[ownerToken,String(Date.now()),ownerMatch[2]]});
          if(raw) meta=JSON.parse(raw);
        } else {
          const m=owners.get(ownerMatch[1]);
          if(m && m.expires+86400000>Date.now() && tokenEqual(m.ownerToken,ownerToken)) {
            if(m.state==='waiting') {
              if(m.expires<=Date.now()) {m.state='expired';m.changedAt=m.expires;memory.delete(ownerMatch[1]);}
              else if(ownerMatch[2]==='revoke') {memory.delete(ownerMatch[1]);m.state='revoked';m.changedAt=Date.now();}
              else if(!memory.has(ownerMatch[1])) m.state='unavailable';
            }
            const {ownerToken:_,...safe}=m;meta=safe;
          }
        }
        if(!meta) return reply(res,404,{error:'unavailable'});
        return reply(res,200,{...meta,remainingMs:Math.max(0,meta.expires-Date.now())});
      }
      const match = path.match(/^\/api\/messages\/([A-Za-z0-9_-]{32})\/(consume|status)$/);
      if (!match) return reply(res,404,{error:'not_found'});
      const token = String(req.headers.authorization || '').replace(/^Bearer /,'');
      if (!/^[A-Za-z0-9_-]{43}$/.test(token)) return reply(res,404,{error:'unavailable'});
      if (match[2] === 'status') {
        const raw = redis ? await redis.get('kul:'+match[1]) : memory.get(match[1]);
        const v = typeof raw === 'string' ? JSON.parse(raw) : raw;
        if (!v || v.expires <= Date.now() || !tokenEqual(v.token,token)) return reply(res,404,{error:'unavailable'});
        return reply(res,200,{ttl:v.ttl,remainingMs:Math.max(0,v.expires-Date.now())});
      }
      let record;
      if (redis) {
        const v = await redis.eval(CONSUME,{keys:['kul:'+match[1],'kul-owner:'+match[1]],arguments:[token,String(Date.now())]});
        if(v) record = JSON.parse(v);
      } else {
        const v = memory.get(match[1]);
        if(v && v.expires > Date.now() && tokenEqual(v.token,token)) {
          memory.delete(match[1]);
          const m=owners.get(match[1]);if(m){m.state='read';m.changedAt=Date.now();}
          const {token:_,...rest}=v; record=rest;
        }
      }
      if(!record) return reply(res,404,{error:'unavailable'});
      return reply(res,200,record);
    } catch (err) {
      if (err instanceof SyntaxError || err.message === 'too_large') return reply(res,400,{error:'invalid'});
      return reply(res,503,{error:'storage_unavailable'});
    }
  }
  if (path === '/health') return reply(res,redis && !redis.isReady ? 503 : 200,{ok:true,storage:redis?'redis':'memory'});
  if(req.method === 'GET' && (path === '/' || path === '/index.html')) {
    res.writeHead(200,{'Content-Type':'text/html; charset=utf-8'});
    return res.end(await readFile(new URL('./index.html',import.meta.url)));
  }
  reply(res,404,{error:'not_found'});
});
if(process.env.NO_LISTEN !== '1') server.listen(PORT,'0.0.0.0',()=>console.log('KUL server ready'));

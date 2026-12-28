// Ridgeline's private Garmin relay (Cloudflare Worker, one user).
// The Garmin key stays here. The page signs in with a passkey and gets a 20 minute session. With automatic import on, the device signs in with a key of its own.
// From Garmin only two things can be read: the list of rides, hikes and snow days, and one activity file. Sleep, weight, food and health data have no route.
// With sync on, the devices also leave encrypted copies of their rides and photos here. The key to those copies never comes to this relay.
const GARMIN = 'https://personal.connectapi.garmin.com';
const KEEP = /cycl|bik|ski|snow|board|hik|mountaineer|run|skat|motor|motoc|scoot|^other$/i, SKIP = /indoor|virtual|treadmill|ice_?skat|snowmobil|wake|paddle/i;
const te = new TextEncoder(), td = new TextDecoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const un64 = s => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const sha = b => crypto.subtle.digest('SHA-256', b);
class Stop extends Error { constructor(status, message) { super(message); this.status = status; } }

async function same(a, b) { // compares fixed-length digests, so timing says nothing about the input
  const [x, y] = (await Promise.all([sha(te.encode(a)), sha(te.encode(b))])).map(d => new Uint8Array(d));
  let d = 0; for (let i = 0; i < 32; i++) d |= x[i] ^ y[i]; return d === 0;
}
// Signed, self-expiring strings. Replacing the Garmin key also ends every session.
async function mac(env, text) { const k = await crypto.subtle.importKey('raw', te.encode('ridgeline-relay|' + env.GARMIN_API_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']); return b64(await crypto.subtle.sign('HMAC', k, te.encode(text))); }
async function issue(env, use, seconds) { const t = `${use}.${Math.floor(Date.now() / 1000) + seconds}.${b64(crypto.getRandomValues(new Uint8Array(18)))}`; return `${t}.${await mac(env, t)}`; }
async function valid(env, use, token) { const p = String(token || '').split('.'); return p.length === 4 && p[0] === use && +p[1] > Date.now() / 1000 && await same(p[3], await mac(env, p.slice(0, 3).join('.'))); }

async function clientData(env, body, type) {
  const raw = un64(body.clientDataJSON), c = JSON.parse(td.decode(raw)), challenge = td.decode(un64(c.challenge));
  if (c.type !== type || c.origin !== env.ALLOWED_ORIGIN || c.crossOrigin === true || !await valid(env, 'c', challenge)) throw new Stop(401, 'That sign-in request has expired. Please try again.');
  const once = 'used:' + challenge.split('.')[2]; if (await env.STORE.get(once)) throw new Stop(401, 'That sign-in was already used.'); await env.STORE.put(once, '1', { expirationTtl: 300 });
  return raw;
}
async function authData(env, bytes) { // relying party, user present, user verified (Face ID, Touch ID or passcode)
  const id = new Uint8Array(await sha(te.encode(env.RP_ID))); for (let i = 0; i < 32; i++) if (bytes[i] !== id[i]) throw new Stop(401, 'Wrong site for this passkey.');
  if ((bytes[32] & 5) !== 5) throw new Stop(401, 'Face ID or a passcode is required.');
}
function rawSig(der) { // ECDSA signature from ASN.1 to the 64 bytes WebCrypto expects
  let i = der[1] & 128 ? 3 : 2; const out = new Uint8Array(64);
  for (const at of [0, 32]) { if (der[i++] !== 2) throw new Stop(401, 'Bad signature.'); let n = der[i++], v = der.slice(i, i + n); i += n; while (v.length > 32) v = v.slice(1); out.set(v, at + 32 - v.length); }
  return out;
}
const importKey = spki => crypto.subtle.importKey('spki', un64(spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);

async function register(env, body) {
  if (!env.SETUP_CODE || env.SETUP_CODE.length < 20) throw new Stop(403, 'Adding devices is switched off. Set a SETUP_CODE of at least 20 characters on the relay first.');
  if (!await same(String(body.setupCode || ''), env.SETUP_CODE)) { await new Promise(r => setTimeout(r, 1500)); throw new Stop(401, 'The setup code is not right.'); }
  await clientData(env, body, 'webauthn.create'); await authData(env, un64(body.authenticatorData)); await importKey(body.publicKey);
  if (!/^[\w-]{10,400}$/.test(body.id)) throw new Stop(400, 'Bad passkey.');
  if ((await env.STORE.list({ prefix: 'passkey:' })).keys.length >= 5) throw new Stop(403, 'Five passkeys are already registered.');
  await env.STORE.put('passkey:' + body.id, JSON.stringify({ publicKey: body.publicKey, added: new Date().toISOString() }));
}
async function login(env, body) {
  const saved = /^[\w-]{10,400}$/.test(body.id) && await env.STORE.get('passkey:' + body.id, 'json'); if (!saved) throw new Stop(401, 'This passkey is not registered with the relay.');
  const cd = await clientData(env, body, 'webauthn.get'), ad = un64(body.authenticatorData); await authData(env, ad);
  const signed = new Uint8Array(ad.length + 32); signed.set(ad); signed.set(new Uint8Array(await sha(cd)), ad.length);
  if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importKey(saved.publicKey), rawSig(un64(body.signature)), signed)) throw new Stop(401, 'The passkey signature did not match.');
}

// Automatic import. A device that has just shown a passkey may leave the public half of its own key here. The private half cannot
// leave that device. It opens sessions without Face ID, for reading rides and for sync: such a session cannot add devices or delete the whole store.
const DEVICE_DAYS = 180, deviceId = async spki => b64(await sha(un64(spki))).slice(0, 32);
async function addDevice(env, body) {
  const spki = String(body.publicKey || ''); if (!/^[\w-]{100,200}$/.test(spki)) throw new Stop(400, 'Bad device key.'); await importKey(spki);
  if ((await env.STORE.list({ prefix: 'device:' })).keys.length >= 5) throw new Stop(403, 'Five devices are already allowed in without Face ID.');
  const id = await deviceId(spki); await env.STORE.put('device:' + id, JSON.stringify({ publicKey: spki, seen: Date.now() }), { expirationTtl: DEVICE_DAYS * 86400 }); return id;
}
async function deviceLogin(env, body) {
  const id = String(body.id || ''), saved = /^[\w-]{32}$/.test(id) && await env.STORE.get('device:' + id, 'json'); if (!saved) throw new Stop(401, 'Automatic import is no longer allowed for this device.');
  const c = String(body.challenge || ''); if (!await valid(env, 'c', c)) throw new Stop(401, 'That sign-in request has expired. Please try again.');
  const once = 'used:' + c.split('.')[2]; if (await env.STORE.get(once)) throw new Stop(401, 'That sign-in was already used.');
  const what = body.remove === true ? 'remove' : 'login';
  if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importKey(saved.publicKey), un64(body.signature), te.encode(`ridgeline-device|${env.ALLOWED_ORIGIN}|${what}|${c}`))) throw new Stop(401, 'The device signature did not match.');
  await env.STORE.put(once, '1', { expirationTtl: 300 });
  if (what === 'remove') { await env.STORE.delete('device:' + id); return null; }
  if (Date.now() - saved.seen > 7 * 864e5) await env.STORE.put('device:' + id, JSON.stringify({ ...saved, seen: Date.now() }), { expirationTtl: DEVICE_DAYS * 86400 });
  return issue(env, 'd', 1200);
}

let held = null; // Garmin access token, kept in memory and in KV until an hour before it ends
async function garminToken(env, fresh) {
  const tag = b64(await sha(te.encode(env.GARMIN_API_KEY))).slice(0, 16), ok = t => t && t.tag === tag && t.exp - 3600 > Date.now() / 1000;
  if (!fresh) { if (ok(held)) return held.t; const k = await env.STORE.get('garmin', 'json'); if (ok(k)) return (held = k).t; }
  const r = await fetch((env.GARMIN_BASE || GARMIN) + '/personalapitoken-service/personal-api/personal-api-key/token', { method: 'POST', headers: { Authorization: 'ApiKey ' + env.GARMIN_API_KEY, Accept: '*/*' } });
  if (!r.ok) throw new Stop(502, r.status === 401 || r.status === 403 ? 'Garmin refused the key. It may have expired: create a new one and update the relay.' : `Garmin sign-in failed (${r.status}).`);
  const t = (await r.text()).trim(), exp = JSON.parse(td.decode(un64(t.split('.')[1]))).exp; held = { t, exp, tag };
  await env.STORE.put('garmin', JSON.stringify(held), { expirationTtl: Math.max(60, Math.floor(exp - Date.now() / 1000)) }); return t;
}
async function garmin(env, path, accept) {
  for (const fresh of [false, true]) {
    const r = await fetch((env.GARMIN_BASE || GARMIN) + path, { headers: { Authorization: 'Bearer ' + await garminToken(env, fresh), Accept: accept }, redirect: 'manual' });
    if (r.status === 401 && !fresh) continue;
    if (r.status === 429) throw new Stop(429, 'Garmin asks for a pause. Try again in a few minutes.');
    if (!r.ok) throw new Stop(502, `Garmin answered with an error (${r.status}) for ${accept.includes('zip') ? 'this ride file' : 'the ride list'}.`); return r;
  }
}

// Sync. One store with a running number: every change gets the next one, so a device asks for all that is newer than the last it saw.
// Names and contents arrive encrypted. What can be seen here: how many pieces there are, how big, and when they change.
const PART = 1500000, PIECE = 12000000, ROOM = 4600000000;
export class Vault {
  constructor(ctx) { this.st = ctx.storage; const q = this.q = ctx.storage.sql; q.exec('CREATE TABLE IF NOT EXISTS item(id TEXT PRIMARY KEY, seq INTEGER NOT NULL, size INTEGER NOT NULL, gone INTEGER NOT NULL)'); q.exec('CREATE UNIQUE INDEX IF NOT EXISTS item_seq ON item(seq)'); q.exec('CREATE TABLE IF NOT EXISTS part(id TEXT NOT NULL, n INTEGER NOT NULL, data BLOB NOT NULL, PRIMARY KEY(id, n))'); q.exec('CREATE TABLE IF NOT EXISTS info(k TEXT PRIMARY KEY, v TEXT NOT NULL)'); }
  one(sql, ...a) { return this.q.exec(sql, ...a).toArray()[0]; }
  info(k, v) { if (v === undefined) return this.one('SELECT v FROM info WHERE k=?', k)?.v; this.q.exec('INSERT INTO info(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v', k, String(v)); return v; }
  // a new mark after every full deletion, so other devices notice instead of filling the store again
  mark() { return this.info('mark') || this.info('mark', crypto.randomUUID()); }
  async fetch(req) {
    const url = new URL(req.url), id = /^\/item\/([\w-]{4,64})$/.exec(url.pathname)?.[1], post = req.method === 'POST', no = (status, error, more) => Response.json({ error, ...more }, { status });
    if (url.pathname === '/list') { const since = Math.max(0, parseInt(url.searchParams.get('since')) || 0), items = this.q.exec('SELECT id, seq, size, gone FROM item WHERE seq>? ORDER BY seq LIMIT 2000', since).toArray(); return Response.json({ mark: this.mark(), bytes: +(this.info('bytes') || 0), items, more: items.length === 2000 }); }
    if (url.pathname === '/wipe' && post) { this.st.transactionSync(() => { for (const t of ['item', 'part', 'info']) this.q.exec('DELETE FROM ' + t); this.mark(); }); return Response.json({ ok: true }); }
    if (!id) return no(404, 'Not found.');
    const now = this.one('SELECT seq, size, gone FROM item WHERE id=?', id);
    if (!post) { if (!now || now.gone) return no(404, 'This piece is not here.'); const L = this.q.exec('SELECT data FROM part WHERE id=? ORDER BY n', id).toArray().map(r => new Uint8Array(r.data)), out = new Uint8Array(now.size); let at = 0; for (const p of L) { out.set(p, at); at += p.length; } return new Response(out, { headers: { 'Content-Type': 'application/octet-stream', 'X-Seq': String(now.seq) } }); }
    // the writer says which state it knows; somebody else's newer change is never written over unseen
    const gone = url.searchParams.get('gone') === '1', data = gone ? new Uint8Array(0) : new Uint8Array(await req.arrayBuffer()); if (!gone && !data.length) return no(400, 'Empty piece.'); if (data.length > PIECE) return no(413, 'Too large.');
    return this.st.transactionSync(() => {
      const cur = this.one('SELECT seq, size, gone FROM item WHERE id=?', id); if ((cur?.seq || 0) !== (parseInt(url.searchParams.get('if')) || 0)) return no(409, 'Changed on another device.', { seq: cur?.seq || 0 });
      const bytes = +(this.info('bytes') || 0) - (cur?.size || 0) + data.length; if (data.length && bytes > ROOM) return no(507, 'The relay is full.');
      const seq = +(this.info('seq') || 0) + 1; this.info('seq', seq); this.info('bytes', bytes); this.q.exec('DELETE FROM part WHERE id=?', id);
      for (let n = 0; n * PART < data.length; n++) this.q.exec('INSERT INTO part(id, n, data) VALUES(?,?,?)', id, n, data.slice(n * PART, (n + 1) * PART).buffer);
      this.q.exec('INSERT INTO item(id, seq, size, gone) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET seq=excluded.seq, size=excluded.size, gone=excluded.gone', id, seq, data.length, gone ? 1 : 0); return Response.json({ seq, bytes }); });
  }
}
async function vault(req, env, url, face) {
  if (!env.VAULT) throw new Stop(501, 'Your relay needs its latest version for sync.');
  if (url.pathname === '/sync/wipe' && !face) throw new Stop(401, 'Please unlock again.');
  const r = await env.VAULT.get(env.VAULT.idFromName('me')).fetch('https://vault' + url.pathname.slice(5) + url.search, { method: req.method, ...(req.method === 'POST' ? { body: await req.arrayBuffer() } : {}) });
  return new Response(r.body, { status: r.status, headers: { 'Content-Type': r.headers.get('content-type') } });
}

async function route(req, env, url) {
  const post = req.method === 'POST', path = url.pathname;
  if (post && Number(req.headers.get('content-length') || 0) > (path.startsWith('/sync/') ? PIECE : 20000)) throw new Stop(413, 'Too large.');
  if (post && path === '/challenge') return { challenge: await issue(env, 'c', 180) };
  if (post && path === '/register') { await register(env, await req.json()); return { ok: true, session: await issue(env, 's', 1200) }; }
  if (post && path === '/login') { await login(env, await req.json()); return { ok: true, session: await issue(env, 's', 1200) }; }
  const token = (req.headers.get('authorization') || '').replace(/^Bearer /, '');
  if (post && path === '/device') { if (!await valid(env, 's', token)) throw new Stop(401, 'Please unlock again.'); return { ok: true, id: await addDevice(env, await req.json()) }; }
  if (post && path === '/device/login') return { ok: true, session: await deviceLogin(env, await req.json()) };
  if (path.startsWith('/sync/') && (post || req.method === 'GET')) { const face = await valid(env, 's', token); if (!face && !await valid(env, 'd', token)) throw new Stop(401, 'Please unlock again.'); return vault(req, env, url, face); }
  if (req.method !== 'GET') throw new Stop(404, 'Not found.');
  if (!await valid(env, 's', token) && !await valid(env, 'd', token)) throw new Stop(401, 'Please unlock again.');
  if (path === '/activities') {
    const start = Math.min(100000, Math.max(0, parseInt(url.searchParams.get('start')) || 0)), size = 50;
    const j = await (await garmin(env, `/activitylist-service/activities/search/activities?start=${start}&limit=${size}`, 'application/json')).json(), all = Array.isArray(j) ? j : j.activityList || [];
    const type = a => typeof a.activityType === 'string' ? a.activityType : a.activityType?.typeKey || '';
    return { next: all.length === size ? start + size : null, activities: all.filter(a => KEEP.test(type(a)) && !SKIP.test(type(a)) && (type(a) !== 'other' || a.distance > 500 && a.hasPolyline !== false)).map(a => ({ id: String(a.activityId), name: a.activityName || 'Ride', type: type(a), start: a.startTimeGMT || a.startTimeLocal || '', km: a.distance > 0 ? Math.round(a.distance / 100) / 10 : null })) };
  }
  const file = /^\/activities\/(\d{1,20})\/file$/.exec(path);
  if (file) return new Response((await garmin(env, '/download-service/files/activity/' + file[1], 'application/zip, application/x-zip-compressed, application/octet-stream')).body, { headers: { 'Content-Type': 'application/zip' } });
  throw new Stop(404, 'Not found.');
}

export default {
  async fetch(req, env) {
    const cors = { 'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN, 'Access-Control-Allow-Headers': 'authorization, content-type', 'Access-Control-Allow-Methods': 'GET, POST', 'Access-Control-Max-Age': '600', Vary: 'Origin', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' };
    let res;
    try {
      if (!env.GARMIN_API_KEY || !env.STORE) throw new Stop(503, 'The relay is not set up yet.');
      if (req.headers.get('origin') !== env.ALLOWED_ORIGIN) throw new Stop(403, 'This relay only answers Ridgeline.');
      if (req.method === 'OPTIONS') res = new Response(null, { status: 204 });
      else { const out = await route(req, env, new URL(req.url)); res = out instanceof Response ? out : Response.json(out); }
    } catch (e) { res = Response.json({ error: e instanceof Stop ? e.message : 'Something went wrong on the relay.' }, { status: e.status || 500 }); }
    for (const [k, v] of Object.entries(cors)) res.headers.set(k, v);
    return res;
  }
};

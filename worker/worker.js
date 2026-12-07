// Worker for GameShelf and Year in Games: sync between your devices, plus a go-between for IGDB.
// Secrets: ACCESS_KEY (needed), TWITCH_ID and TWITCH_SECRET (for IGDB).
// Variable: ALLOWED_ORIGIN, one site address or several separated by commas, e.g.
//   https://gameshelf.rtgraves.co.uk,https://yearingames.rtgraves.co.uk
// Binding for sync: a D1 database bound as DB. The tables are created automatically.
let token = null, expires = 0;

async function getToken(env) {
  if (token && Date.now() < expires) return token;
  const r = await fetch('https://id.twitch.tv/oauth2/token', {
    method: 'POST',
    body: new URLSearchParams({ client_id: env.TWITCH_ID, client_secret: env.TWITCH_SECRET, grant_type: 'client_credentials' })
  });
  if (!r.ok) throw new Error('twitch ' + r.status);
  const j = await r.json();
  token = j.access_token;
  expires = Date.now() + (j.expires_in - 60) * 1000;
  return token;
}

const origins = env => String(env.ALLOWED_ORIGIN || '').split(',').map(x => x.trim().replace(/\/+$/, '')).filter(Boolean);
let ready = false;
async function setup(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS idx (k TEXT PRIMARY KEY, seq INTEGER NOT NULL, mtime INTEGER NOT NULL, deleted INTEGER NOT NULL, parts INTEGER NOT NULL, ver TEXT NOT NULL)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_seq ON idx (seq)'),
    db.prepare('CREATE TABLE IF NOT EXISTS passkey (id TEXT PRIMARY KEY, spki TEXT NOT NULL, khash TEXT NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS session (hash TEXT PRIMARY KEY, khash TEXT NOT NULL, expires INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS used (c TEXT PRIMARY KEY, expires INTEGER NOT NULL)'),
    db.prepare('CREATE TABLE IF NOT EXISTS part (k TEXT NOT NULL, ver TEXT NOT NULL, n INTEGER NOT NULL, v TEXT NOT NULL, PRIMARY KEY (k, ver, n))')
  ]);
  ready = true;
}

// Big values arrive in parts. The index only moves to a new version once its last part is in.
// The newest edit wins: an older or equal one is answered with { stale: true }.
async function sync(request, url, env, reply) {
  if (!env.DB) return reply('no database', 501);
  const db = env.DB, q = url.searchParams, json = o => reply(JSON.stringify(o), 200, 'application/json');
  await setup(db);
  if (request.method === 'GET' && url.pathname === '/sync/changes') {
    // Each app asks only for its own keys (Year in Games keys start with "y").
    const only = q.get('prefix') === 'y';
    const { results } = await db.prepare(`SELECT k, seq, mtime, deleted, parts, ver FROM idx WHERE seq > ? AND k ${only ? '' : 'NOT '}LIKE 'y%' ORDER BY seq LIMIT 500`).bind(Number(q.get('since')) || 0).all();
    return json({ changes: results });
  }
  if (url.pathname !== '/sync/item') return reply('not found', 404);
  const k = q.get('k'), ver = q.get('ver'), n = Number(q.get('n') || 0);
  if (!k || k.length > 300 || !ver || ver.length > 60) return reply('bad request', 400);
  if (request.method === 'GET') {
    const row = await db.prepare('SELECT v FROM part WHERE k = ? AND ver = ? AND n = ?').bind(k, ver, n).first();
    return row ? reply(row.v, 200) : reply('gone', 404);
  }
  if (request.method !== 'PUT') return reply('not found', 404);
  const mtime = Number(q.get('mtime')), parts = Number(q.get('parts')), deleted = q.get('deleted') === '1' ? 1 : 0;
  if (!(mtime > 0) || !Number.isInteger(parts) || parts < 0 || parts > 400) return reply('bad request', 400);
  const old = await db.prepare('SELECT mtime FROM idx WHERE k = ?').bind(k).first();
  if (old && old.mtime >= mtime) return json({ stale: true });
  if (!deleted) {
    const body = await request.text();
    if (body.length > 600000) return reply('too long', 413);
    await db.prepare('INSERT OR REPLACE INTO part (k, ver, n, v) VALUES (?, ?, ?, ?)').bind(k, ver, n, body).run();
    if (n < parts - 1) return json({ ok: true });
    const have = await db.prepare('SELECT COUNT(*) AS c FROM part WHERE k = ? AND ver = ?').bind(k, ver).first();
    if (have.c < parts) return reply('missing parts', 409);
  }
  await db.batch([
    db.prepare('INSERT INTO idx (k, seq, mtime, deleted, parts, ver) VALUES (?1, (SELECT COALESCE(MAX(seq), 0) + 1 FROM idx), ?2, ?3, ?4, ?5) ON CONFLICT(k) DO UPDATE SET seq = excluded.seq, mtime = excluded.mtime, deleted = excluded.deleted, parts = excluded.parts, ver = excluded.ver WHERE excluded.mtime > idx.mtime').bind(k, mtime, deleted, deleted ? 0 : parts, ver),
    db.prepare('DELETE FROM part WHERE k = ?1 AND ver != (SELECT ver FROM idx WHERE k = ?1)').bind(k)
  ]);
  return json({ ok: true });
}

/* ---------- passkeys: Face ID or Touch ID instead of typing the access key ---------- */
// Passkeys and sessions are tied to the access key, so changing ACCESS_KEY signs everything out.
const enc = new TextEncoder();
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const sha = async v => new Uint8Array(await crypto.subtle.digest('SHA-256', typeof v === 'string' ? enc.encode(v) : v));
const random = () => b64(crypto.getRandomValues(new Uint8Array(32)));
const keyHash = async env => b64(await sha('key:' + env.ACCESS_KEY));
const hmacKey = env => crypto.subtle.importKey('raw', enc.encode(env.ACCESS_KEY), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
async function makeChallenge(env, kind) {
  const body = `${kind}.${Date.now() + 300000}.${random()}`;
  return b64(enc.encode(body + '.' + b64(await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(body)))));
}
async function checkClient(env, clientData, type, kind) {
  const c = JSON.parse(new TextDecoder().decode(clientData));
  if (c.type !== type || !origins(env).includes(c.origin)) return null;
  const [k, exp, r, mac] = new TextDecoder().decode(unb64(c.challenge)).split('.');
  if (k !== kind || !(Number(exp) > Date.now())) return null;
  return await crypto.subtle.verify('HMAC', await hmacKey(env), unb64(mac), enc.encode(`${k}.${exp}.${r}`)) ? { challenge: c.challenge, expires: Number(exp), origin: c.origin } : null;
}
async function checkAuthData(env, data, origin) {
  const want = await sha(new URL(origin).hostname);
  // Flags: the person was present (1) and verified with Face ID, Touch ID or a passcode (4).
  return data.length >= 37 && want.every((x, i) => data[i] === x) && (data[32] & 5) === 5;
}
// Safari signs in DER form; the Worker's verifier wants the two numbers side by side.
function rawSignature(der) {
  let i = der[1] & 0x80 ? 2 + (der[1] & 0x7f) : 2;
  const out = new Uint8Array(64);
  for (const end of [32, 64]) {
    const len = der[i + 1];
    let v = der.slice(i + 2, i + 2 + len);
    while (v.length > 32) v = v.slice(1);
    out.set(v, end - v.length);
    i += 2 + len;
  }
  return out;
}
const importKey = spki => crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
async function newSession(env) {
  const token = random(), now = Date.now();
  await env.DB.batch([
    env.DB.prepare('DELETE FROM session WHERE expires < ?').bind(now),
    env.DB.prepare('INSERT INTO session (hash, khash, expires) VALUES (?, ?, ?)').bind(b64(await sha(token)), await keyHash(env), now + 90 * 864e5)
  ]);
  return token;
}
async function validSession(env, token) {
  if (!env.DB || !token) return false;
  await setup(env.DB);
  return !!await env.DB.prepare('SELECT 1 AS ok FROM session WHERE hash = ? AND khash = ? AND expires > ?').bind(b64(await sha(token)), await keyHash(env), Date.now()).first();
}
async function auth(request, path, env, reply, isKey) {
  if (request.method !== 'POST') return reply('not found', 404);
  if (!env.DB) return reply('no database', 501);
  if (!origins(env).length) return reply('set ALLOWED_ORIGIN', 501);
  await setup(env.DB);
  const json = o => reply(JSON.stringify(o), 200, 'application/json'), token = request.headers.get('X-Auth-Token') || '';
  if (path === '/auth/signout') {
    await env.DB.prepare('DELETE FROM session WHERE hash = ?').bind(b64(await sha(token))).run();
    return json({ ok: true });
  }
  // Only someone holding the access key can add a passkey.
  if (path === '/auth/register-options') return isKey ? json({ challenge: await makeChallenge(env, 'reg') }) : reply('unauthorised', 401);
  if (path === '/auth/login-options') return json({ challenge: await makeChallenge(env, 'login') });
  const text = await request.text();
  if (text.length > 8000) return reply('too long', 413);
  const b = JSON.parse(text);
  if (path === '/auth/register') {
    if (!isKey) return reply('unauthorised', 401);
    const spki = unb64(b.publicKey);
    const made = await checkClient(env, unb64(b.clientData), 'webauthn.create', 'reg');
    if (!made || !await checkAuthData(env, unb64(b.authData), made.origin)) return reply('unauthorised', 401);
    await importKey(spki);
    await env.DB.prepare('INSERT OR REPLACE INTO passkey (id, spki, khash) VALUES (?, ?, ?)').bind(String(b.id), b64(spki), await keyHash(env)).run();
    return json({ token: await newSession(env) });
  }
  if (path === '/auth/login') {
    const row = await env.DB.prepare('SELECT spki FROM passkey WHERE id = ? AND khash = ?').bind(String(b.id), await keyHash(env)).first();
    const clientData = unb64(b.clientData), authData = unb64(b.authData);
    const client = row && await checkClient(env, clientData, 'webauthn.get', 'login');
    if (!client || !await checkAuthData(env, authData, client.origin)) return reply('unauthorised', 401);
    const signed = new Uint8Array([...authData, ...await sha(clientData)]);
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, await importKey(unb64(row.spki)), rawSignature(unb64(b.signature)), signed)) return reply('unauthorised', 401);
    await env.DB.prepare('DELETE FROM used WHERE expires < ?').bind(Date.now()).run();
    const fresh = await env.DB.prepare('INSERT OR IGNORE INTO used (c, expires) VALUES (?, ?)').bind(client.challenge, client.expires).run();
    if (!fresh.meta.changes) return reply('unauthorised', 401);
    return json({ token: await newSession(env) });
  }
  return reply('not found', 404);
}

export default {
  async fetch(request, env) {
    const list = origins(env), sentOrigin = request.headers.get('Origin') || '';
    const cors = {
      'Vary': 'Origin',
      'Access-Control-Allow-Origin': list.includes(sentOrigin) ? sentOrigin : (list[0] || '*'),
      'Access-Control-Allow-Headers': 'X-Auth-Token, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS'
    };
    const reply = (body, status, type) => new Response(body, { status, headers: { ...cors, 'Content-Type': type || 'text/plain' } });
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!env.ACCESS_KEY) return reply('unauthorised', 401);
    const url = new URL(request.url), path = url.pathname, sent = request.headers.get('X-Auth-Token');
    try {
      const isKey = sent === env.ACCESS_KEY;
      if (path.startsWith('/auth/')) return await auth(request, path, env, reply, isKey);
      if (!isKey && !await validSession(env, sent)) return reply('unauthorised', 401);
      if (path.startsWith('/sync/')) return await sync(request, url, env, reply);
      const image = path.match(/^\/image\/([A-Za-z0-9_-]+)$/);
      if (request.method === 'GET' && image) {
        const r = await fetch(`https://images.igdb.com/igdb/image/upload/t_cover_big/${image[1]}.jpg`);
        return reply(r.body, r.status, r.headers.get('Content-Type'));
      }
      if (request.method === 'POST' && (path === '/games' || path === '/game_time_to_beats' || path === '/alternative_names')) {
        const query = await request.text();
        if (query.length > 2000) return reply('too long', 413);
        const r = await fetch('https://api.igdb.com/v4' + path, {
          method: 'POST',
          headers: { 'Client-ID': env.TWITCH_ID, Authorization: 'Bearer ' + await getToken(env), Accept: 'application/json' },
          body: query
        });
        if (r.status === 401) token = null;
        return reply(r.body, r.status, 'application/json');
      }
      return reply('not found', 404);
    } catch (e) {
      return reply('upstream error', 502);
    }
  }
};

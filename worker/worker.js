// GameShelf's Worker: sync between your devices, plus a go-between for IGDB.
// Secrets: ACCESS_KEY (needed), TWITCH_ID and TWITCH_SECRET (for IGDB). Variable: ALLOWED_ORIGIN.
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

let ready = false;
async function setup(db) {
  if (ready) return;
  await db.batch([
    db.prepare('CREATE TABLE IF NOT EXISTS idx (k TEXT PRIMARY KEY, seq INTEGER NOT NULL, mtime INTEGER NOT NULL, deleted INTEGER NOT NULL, parts INTEGER NOT NULL, ver TEXT NOT NULL)'),
    db.prepare('CREATE INDEX IF NOT EXISTS idx_seq ON idx (seq)'),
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
    const { results } = await db.prepare('SELECT k, seq, mtime, deleted, parts, ver FROM idx WHERE seq > ? ORDER BY seq LIMIT 500').bind(Number(q.get('since')) || 0).all();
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

export default {
  async fetch(request, env) {
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*',
      'Access-Control-Allow-Headers': 'X-Auth-Token, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, OPTIONS'
    };
    const reply = (body, status, type) => new Response(body, { status, headers: { ...cors, 'Content-Type': type || 'text/plain' } });
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!env.ACCESS_KEY || request.headers.get('X-Auth-Token') !== env.ACCESS_KEY) return reply('unauthorised', 401);
    const url = new URL(request.url), path = url.pathname;
    try {
      if (path.startsWith('/sync/')) return await sync(request, url, env, reply);
      const image = path.match(/^\/image\/([A-Za-z0-9_-]+)$/);
      if (request.method === 'GET' && image) {
        const r = await fetch(`https://images.igdb.com/igdb/image/upload/t_cover_big/${image[1]}.jpg`);
        return reply(r.body, r.status, r.headers.get('Content-Type'));
      }
      if (request.method === 'POST' && (path === '/games' || path === '/game_time_to_beats')) {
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

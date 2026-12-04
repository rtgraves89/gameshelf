// GameShelf's go-between for IGDB. Secrets: TWITCH_ID, TWITCH_SECRET, ACCESS_KEY. Variable: ALLOWED_ORIGIN.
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

export default {
  async fetch(request, env) {
    const cors = {
      'Access-Control-Allow-Origin': env.ALLOWED_ORIGIN || '*',
      'Access-Control-Allow-Headers': 'X-Auth-Token, Content-Type',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
    };
    const reply = (body, status, type) => new Response(body, { status, headers: { ...cors, 'Content-Type': type || 'text/plain' } });
    if (request.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!env.ACCESS_KEY || request.headers.get('X-Auth-Token') !== env.ACCESS_KEY) return reply('unauthorised', 401);
    const path = new URL(request.url).pathname;
    try {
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

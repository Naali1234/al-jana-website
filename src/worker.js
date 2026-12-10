// Al Jana website – shared storage API (Cloudflare Worker + D1 + R2)
const enc = new TextEncoder();
const KEYS = new Set(['aljana_public_clients_v1','aljana_video_settings_v1','aljana_social_settings_v1','aljana_company_address_v1','aljana_services_v1','aljana_screen_photos_v1','aljana_video_file_v1']);
const REVIEWS_KEY = 'aljana_reviews_preview_v1';
const SEEDS = [
  ['seed1','Reshma Joseph','Client Attestation','When I got a job in Qatar, I came to know the importance of certificate attestation. I was stressed about my career. But Al JANA gave me proper and quick support.','2026-01-01T00:00:00.000Z'],
  ['seed2','Ahmed Al-Sayed','Business Owner','Setting up a company in a new country is daunting, but Al JANA made it seamless. Their PRO services are top-notch.','2026-01-02T00:00:00.000Z'],
  ['seed3','Sarah Williams','Marketing Director',"We needed to expand our operations to Qatar quickly. Al JANA's strategic market entry advice was invaluable.",'2026-01-03T00:00:00.000Z'],
  ['seed4','Michael Chen','Tech Startup Founder','The team at Al JANA understood our specific needs as a technology company. Their guidance on licensing and local compliance was precise and timely.','2026-01-04T00:00:00.000Z']
];
const json = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...h } });

let ready;
function init(env) {
  if (!ready) ready = (async () => {
    await env.DB.batch([
      env.DB.prepare('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)'),
      env.DB.prepare('CREATE TABLE IF NOT EXISTS reviews (id TEXT PRIMARY KEY, name TEXT, company TEXT, rating INTEGER, note TEXT, created TEXT, seed INTEGER DEFAULT 0)'),
      env.DB.prepare('CREATE TABLE IF NOT EXISTS attempts (ip TEXT, kind TEXT, t INTEGER)'),
      env.DB.prepare('CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT)')
    ]);
    if (!(await env.DB.prepare("SELECT v FROM meta WHERE k='seeded'").first())) {
      await env.DB.batch([
        ...SEEDS.map(s => env.DB.prepare('INSERT OR IGNORE INTO reviews (id,name,company,rating,note,created,seed) VALUES (?,?,?,5,?,?,1)').bind(s[0], s[1], s[2], s[3], s[4])),
        env.DB.prepare("INSERT OR IGNORE INTO meta (k,v) VALUES ('seeded','1')")
      ]);
    }
  })().catch(e => { ready = null; throw e; });
  return ready;
}

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(msg));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
const safeEq = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i); return d === 0; };
async function isAdmin(req, env) {
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)aj_admin=([^;]+)/);
  if (!m || !env.ADMIN_PASSWORD) return false;
  const [exp, sig] = m[1].split('.');
  if (!exp || !sig || Number(exp) < Date.now()) return false;
  return safeEq(sig, await hmac(env.ADMIN_PASSWORD, 'session.' + exp));
}
async function tooMany(env, ip, kind, limit, windowMs) {
  const r = await env.DB.prepare('SELECT COUNT(*) c FROM attempts WHERE ip=? AND kind=? AND t>?').bind(ip, kind, Date.now() - windowMs).first();
  return r.c >= limit;
}
const note = (env, ip, kind) => env.DB.prepare('INSERT INTO attempts (ip,kind,t) VALUES (?,?,?)').bind(ip, kind, Date.now()).run();

async function login(req, env) {
  if (!env.ADMIN_PASSWORD) return json({ error: 'not configured' }, 503);
  const ip = req.headers.get('cf-connecting-ip') || 'x';
  await env.DB.prepare('DELETE FROM attempts WHERE t<?').bind(Date.now() - 86400000).run();
  if (await tooMany(env, ip, 'login', 8, 900000)) return json({ error: 'locked' }, 429);
  let pw = ''; try { pw = String((await req.json()).password || ''); } catch (e) {}
  if (!safeEq(await hmac('cmp', pw), await hmac('cmp', env.ADMIN_PASSWORD))) { await note(env, ip, 'login'); return json({ error: 'bad password' }, 401); }
  const exp = Date.now() + 8 * 3600000;
  const token = exp + '.' + await hmac(env.ADMIN_PASSWORD, 'session.' + exp);
  return json({ ok: true }, 200, { 'set-cookie': `aj_admin=${token}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800` });
}

async function content(env) {
  const kv = await env.DB.prepare('SELECT k,v FROM kv').all();
  const rv = await env.DB.prepare('SELECT id,name,company,rating,note,created,seed FROM reviews ORDER BY created DESC LIMIT 300').all();
  const out = {};
  for (const r of kv.results) out[r.k] = r.v;
  out[REVIEWS_KEY] = JSON.stringify(rv.results.map(r => ({ id: r.id, name: r.name, company: r.company || '', rating: r.rating, note: r.note || '', status: 'approved', seed: !!r.seed, createdAt: r.created })));
  return json({ kv: out });
}

async function addReview(req, env) {
  const ip = req.headers.get('cf-connecting-ip') || 'x';
  if (await tooMany(env, ip, 'review', 6, 3600000)) return json({ error: 'too many' }, 429);
  let b; try { b = await req.json(); } catch (e) { return json({ error: 'bad request' }, 400); }
  const name = String(b.name || '').trim().slice(0, 80), company = String(b.company || '').trim().slice(0, 80), text = String(b.note || '').trim().slice(0, 600);
  const rating = Math.max(1, Math.min(5, Number(b.rating) || 5));
  const id = /^r[0-9a-z-]{5,40}$/.test(String(b.id || '')) ? b.id : 'r' + crypto.randomUUID();
  if (!name) return json({ error: 'name required' }, 400);
  await env.DB.prepare('INSERT OR IGNORE INTO reviews (id,name,company,rating,note,created,seed) VALUES (?,?,?,?,?,?,0)').bind(id, name, company, rating, text, new Date().toISOString()).run();
  await note(env, ip, 'review');
  return json({ ok: true });
}

async function upload(req, env) {
  const type = (req.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  const ext = { 'image/png': 'png', 'image/jpeg': 'jpg', 'image/webp': 'webp', 'image/gif': 'gif', 'video/mp4': 'mp4', 'video/webm': 'webm', 'video/quicktime': 'mov' }[type];
  if (!ext) return json({ error: 'file type not allowed' }, 415);
  const video = type.startsWith('video/'), len = Number(req.headers.get('content-length') || 0);
  if (!len || len > (video ? 95 * 1048576 : 1572864)) return json({ error: 'file too large' }, 413);
  const key = `${video ? 'video' : 'image'}/${crypto.randomUUID()}.${ext}`;
  await env.MEDIA.put(key, req.body, { httpMetadata: { contentType: type } });
  return json({ url: '/media/' + key });
}

async function media(req, env, key) {
  if (!/^(image|video)\/[A-Za-z0-9._-]+$/.test(key)) return new Response('Not found', { status: 404 });
  const obj = await env.MEDIA.get(key, { range: req.headers });
  if (!obj) return new Response('Not found', { status: 404 });
  const h = new Headers(); obj.writeHttpMetadata(h);
  h.set('etag', obj.httpEtag); h.set('accept-ranges', 'bytes'); h.set('x-content-type-options', 'nosniff');
  h.set('cache-control', 'public, max-age=31536000, immutable');
  let status = 200;
  if (obj.range && req.headers.get('range')) {
    const r = obj.range; let start = 0, end = obj.size - 1;
    if (r.suffix !== undefined) start = Math.max(0, obj.size - r.suffix);
    else { start = r.offset ?? 0; if (r.length !== undefined) end = Math.min(obj.size - 1, start + r.length - 1); }
    h.set('content-range', `bytes ${start}-${end}/${obj.size}`); h.set('content-length', String(end - start + 1)); status = 206;
  } else h.set('content-length', String(obj.size));
  return new Response(obj.body, { status, headers: h });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname;
    if (!p.startsWith('/api/') && !p.startsWith('/media/')) return env.ASSETS.fetch(req);
    try {
      await init(env);
      if (p.startsWith('/media/') && req.method === 'GET') return media(req, env, decodeURIComponent(p.slice(7)));
      if (p === '/api/content' && req.method === 'GET') return content(env);
      if (p === '/api/reviews' && req.method === 'POST') return addReview(req, env);
      if (p === '/api/login' && req.method === 'POST') return login(req, env);
      if (p === '/api/logout' && req.method === 'POST') return json({ ok: true }, 200, { 'set-cookie': 'aj_admin=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict' });
      if (p.startsWith('/api/admin/')) {
        const origin = req.headers.get('origin');
        if ((origin && origin !== url.origin) || !(await isAdmin(req, env))) return json({ error: 'unauthorized' }, 401);
        if (p === '/api/admin/upload' && req.method === 'POST') return upload(req, env);
        let m;
        if ((m = p.match(/^\/api\/admin\/kv\/([A-Za-z0-9_]+)$/)) && KEYS.has(m[1])) {
          if (req.method === 'PUT') {
            let b; try { b = await req.json(); } catch (e) { return json({ error: 'bad request' }, 400); }
            const v = String(b.value ?? '');
            if (v.length > 400000 || /data:(image|video)\//.test(v)) return json({ error: 'value not allowed' }, 400);
            await env.DB.prepare('INSERT INTO kv (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v').bind(m[1], v).run();
            return json({ ok: true });
          }
          if (req.method === 'DELETE') { await env.DB.prepare('DELETE FROM kv WHERE k=?').bind(m[1]).run(); return json({ ok: true }); }
        }
        if ((m = p.match(/^\/api\/admin\/reviews\/([A-Za-z0-9-]+)$/)) && req.method === 'DELETE') {
          await env.DB.prepare('DELETE FROM reviews WHERE id=?').bind(m[1]).run(); return json({ ok: true });
        }
      }
      return json({ error: 'not found' }, 404);
    } catch (e) { return json({ error: 'server error' }, 500); }
  }
};

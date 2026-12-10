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

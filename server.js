'use strict';
const http = require('http'), https = require('https'), crypto = require('crypto'), dns = require('dns'), net = require('net');
const { V, DOCS, VErr } = require('./validate');
const { make } = require('./store');

const SECRET = process.env.SESSION_SECRET || '';
const ORIGINS = (process.env.ALLOWED_ORIGINS || 'https://yusuflive.github.io').split(',').map(s => s.trim()).filter(Boolean);
const SITE = process.env.SITE_URL || 'https://yusuflive.github.io';
const REPO = process.env.SITE_REPO || 'yusuflive/yusuflive.github.io';
const TOKEN_TTL = 12 * 3600e3;
const ROLES = { super_admin: 3, editor: 2, viewer: 1 };
const nowIso = () => new Date().toISOString();
const rid = (n = 8) => crypto.randomBytes(n).toString('hex');

/* ---------- password + token helpers ---------- */
const hashPw = (pw, salt = crypto.randomBytes(16).toString('hex')) => ({ salt, hash: crypto.scryptSync(pw, salt, 64, { N: 16384 }).toString('hex') });
const checkPw = (pw, u) => { const h = crypto.scryptSync(pw, u.salt, 64, { N: 16384 }); const b = Buffer.from(u.hash, 'hex'); return b.length === h.length && crypto.timingSafeEqual(h, b); };
const b64 = b => Buffer.from(b).toString('base64url');
const sign = p => { const body = b64(JSON.stringify(p)); return body + '.' + crypto.createHmac('sha256', SECRET).update(body).digest('base64url'); };
function verifyTok(t) {
  if (!t || !SECRET) return null; const [body, sig] = String(t).split('.'); if (!body || !sig) return null;
  const exp = crypto.createHmac('sha256', SECRET).update(body).digest('base64url'); const a = Buffer.from(sig), b = Buffer.from(exp);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try { const p = JSON.parse(Buffer.from(body, 'base64url').toString()); return p.exp > Date.now() ? p : null; } catch { return null; }
}
const pwOk = pw => typeof pw === 'string' && pw.length >= 10 && pw.length <= 200 && /[A-Za-z]/.test(pw) && /[0-9]/.test(pw);

/* ---------- state ---------- */
let store, S, chain = Promise.resolve();
const emptyDocs = () => ({ features: {}, player: {}, home: {}, settings: {}, stations: V.stations({}), categories: [], shows: {}, youtube: V.youtube({}) });
async function init() {
  store = make(); S = await store.load();
  if (!S) S = { users: [], draft: emptyDocs(), published: null, versions: [], audit: [], syncRequest: null, seq: 0 };
  if (!S.published) S.published = compile(S.draft, 0, null);
  if (!S.users.length && process.env.ADMIN_BOOTSTRAP_USER && process.env.ADMIN_BOOTSTRAP_PASSWORD) {
    const h = hashPw(process.env.ADMIN_BOOTSTRAP_PASSWORD);
    S.users.push({ id: 'u-' + rid(4), username: process.env.ADMIN_BOOTSTRAP_USER.toLowerCase(), role: 'super_admin', ...h, tv: 0, mustChange: process.env.ADMIN_BOOTSTRAP_NOCHANGE !== '1', disabled: false, createdAt: nowIso(), fails: 0, lockedUntil: 0 });
    audit('system', 'bootstrap', 'users', null, { username: process.env.ADMIN_BOOTSTRAP_USER }, 'ok');
  }
  await store.save(S);
}
const locked = fn => { const r = chain.then(fn); chain = r.catch(() => {}); return r; };       // serialize all writes
const save = () => store.save(S);
function audit(by, action, item, before, after, result = 'ok') {
  S.audit.push({ id: ++S.seq, at: nowIso(), by, action, item, before: trim(before), after: trim(after), result });
  if (S.audit.length > 3000) S.audit.splice(0, S.audit.length - 3000);
}
const trim = v => { const s = JSON.stringify(v === undefined ? null : v); return s.length > 20000 ? { truncated: true, size: s.length } : v === undefined ? null : v; };
function compile(draft, version, by) {
  return { schema: 1, version, publishedAt: version ? nowIso() : null, publishedBy: by, ...JSON.parse(JSON.stringify(draft)), youtube: { ...JSON.parse(JSON.stringify(draft.youtube)), syncRequest: S && S.syncRequest || null } };
}

/* ---------- SSRF-safe stream tester ---------- */
const privIp = ip => net.isIP(ip) === 4 ? /^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.)/.test(ip) : /^(::1?$|fc|fd|fe[89ab]|::ffff:)/i.test(ip);
const safeLookup = (host, opts, cb) => dns.lookup(host, { all: true }, (err, addrs) => {
  if (err) return cb(err); const ok = addrs.filter(a => !privIp(a.address)); if (!ok.length) return cb(new Error('blocked address'));
  if (opts && opts.all) return cb(null, ok); cb(null, ok[0].address, ok[0].family);
});
function probe(url, hops = 0) {
  return new Promise(resolve => {
    const t0 = Date.now(); let u; try { u = new URL(url); } catch { return resolve({ ok: false, note: 'bad url' }); }
    if (u.protocol !== 'https:') return resolve({ ok: false, note: 'https required' });
    if (u.port && u.port !== '443' && !/^(8\d{3}|443|9\d{3})$/.test(u.port)) return resolve({ ok: false, note: 'port not allowed' });
    let done = false; const fin = r => { if (!done) { done = true; resolve({ ms: Date.now() - t0, ...r }); } };
    const req = https.request(u, { method: 'GET', lookup: safeLookup, insecureHTTPParser: true, timeout: 9000, headers: { 'User-Agent': 'YusufLive-StreamTest/1.0', Range: 'bytes=0-4095', 'Icy-MetaData': '0', Accept: '*/*' } }, res => {
      const sc = res.statusCode, ct = String(res.headers['content-type'] || '').toLowerCase();
      if (sc >= 300 && sc < 400 && res.headers.location) { res.destroy(); if (hops >= 3) return fin({ ok: false, status: sc, note: 'too many redirects' }); return probe(new URL(res.headers.location, u).toString(), hops + 1).then(r => fin(r)); }
      let got = 0; const first = []; res.on('data', c => { got += c.length; if (first.join('').length < 400) first.push(c.toString('latin1')); if (got >= 4096) { res.destroy(); } });
      const finish = () => {
        const txt = first.join('').slice(0, 400); const hls = /#EXTM3U/.test(txt);
        const media = /audio|mpegurl|ogg|octet-stream|mp4|aac|video/.test(ct) || !!res.headers['icy-name'] || hls;
        fin({ ok: sc >= 200 && sc < 300 && media && (got > 0 || hls), status: sc, contentType: ct.slice(0, 80), bytes: got, note: sc >= 200 && sc < 300 ? (media ? (got ? 'stream responds' : 'no data') : 'not an audio/stream content type') : 'HTTP ' + sc });
      };
      res.on('end', finish); res.on('close', finish); res.on('error', finish);
    });
    req.on('timeout', () => { req.destroy(); fin({ ok: false, note: 'timeout' }); }); req.on('error', e => fin({ ok: false, note: String(e.message).slice(0, 80) })); req.end();
  });
}
const getJson = (url, ttl = 60e3) => { const c = getJson.c || (getJson.c = {}); const h = c[url]; if (h && Date.now() - h.t < ttl) return Promise.resolve(h.v);
  return new Promise(res => { (url.startsWith('https:') ? https : http).get(url, { headers: { 'User-Agent': 'YusufLive-Admin', Accept: 'application/json' }, timeout: 8000 }, r => { let b = ''; r.on('data', d => b += d); r.on('end', () => { try { const v = JSON.parse(b); c[url] = { t: Date.now(), v }; res(v); } catch { res(null); } }); }).on('error', () => res(null)).on('timeout', function () { this.destroy(); res(null); }); }); };

/* ---------- http plumbing ---------- */
const fails = new Map();   // ip -> {n, until}
const send = (res, code, body, req, extra = {}) => {
  const origin = req && req.headers.origin; const allow = origin && ORIGINS.includes(origin) ? origin : (ORIGINS[0] || '');
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Access-Control-Allow-Origin': allow, 'Vary': 'Origin', 'Access-Control-Allow-Headers': 'Authorization, Content-Type', 'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS', 'X-Content-Type-Options': 'nosniff', ...extra });
  res.end(JSON.stringify(body));
};
const body = req => new Promise((ok, no) => { let b = ''; req.on('data', d => { b += d; if (b.length > 3e6) { no(new VErr('Body too large')); req.destroy(); } }); req.on('end', () => { try { ok(b ? JSON.parse(b) : {}); } catch { no(new VErr('Invalid JSON')); } }); });
const E = (status, msg) => Object.assign(new Error(msg), { status });
function authn(req, min) {
  const m = /^Bearer (.+)$/.exec(req.headers.authorization || ''); const p = verifyTok(m && m[1]); if (!p) throw E(401, 'Not signed in');
  const u = S.users.find(x => x.id === p.uid); if (!u || u.disabled || u.tv !== p.tv) throw E(401, 'Session expired');
  if (min && ROLES[u.role] < ROLES[min]) throw E(403, 'Not allowed for your role');
  return u;
}
const pub = u => ({ id: u.id, username: u.username, role: u.role, disabled: !!u.disabled, mustChange: !!u.mustChange, createdAt: u.createdAt });
const changed = (a, b) => JSON.stringify(a) !== JSON.stringify(b);
const publishedMatchesDraft = () => !changed(S.draft, stripMeta(S.published));
const stripMeta = p => { const { schema, version, publishedAt, publishedBy, ...docs } = p; docs.youtube = { channels: docs.youtube.channels, add: docs.youtube.add }; return docs; };

async function route(req, res) {
  const url = new URL(req.url, 'http://x'); const path = url.pathname.replace(/\/+$/, '') || '/'; const m = req.method;
  if (m === 'OPTIONS') return send(res, 204, {}, req);
  if (path === '/' || path === '/health') return send(res, 200, { ok: true, service: 'yusuf-live-admin-api', version: S.published.version }, req);
  if (path === '/public/config.json' && m === 'GET') return send(res, 200, S.published, req, { 'Cache-Control': 'public, max-age=30' });

  if (path === '/api/login' && m === 'POST') {
    const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim(); const f = fails.get(ip) || { n: 0, until: 0 };
    if (f.until > Date.now()) throw E(429, 'Too many attempts. Try again later.');
    const b = await body(req); const un = String(b.username || '').toLowerCase().trim(); const u = S.users.find(x => x.username === un);
    if (u && u.lockedUntil > Date.now()) throw E(429, 'Account temporarily locked');
    const good = u && !u.disabled && typeof b.password === 'string' && checkPw(b.password, u);
    if (!good) {
      if (!u) crypto.scryptSync('x', 'y', 64, { N: 16384 }); // equalize timing
      f.n++; if (f.n >= 8) { f.until = Date.now() + 15 * 60e3; f.n = 0; } fails.set(ip, f);
      return locked(async () => { if (u) { u.fails = (u.fails || 0) + 1; if (u.fails >= 5) { u.lockedUntil = Date.now() + 15 * 60e3; u.fails = 0; } } audit(un || '?', 'login', 'session', null, null, 'failed'); await save(); throw E(401, 'Wrong username or password'); });
    }
    return locked(async () => { fails.delete(ip); u.fails = 0; u.lockedUntil = 0; audit(u.username, 'login', 'session', null, null, 'ok'); await save();
      send(res, 200, { token: sign({ uid: u.id, tv: u.tv, exp: Date.now() + TOKEN_TTL }), user: pub(u) }, req); });
  }

  const u = authn(req);
  if (path === '/api/me') return send(res, 200, { user: pub(u) }, req);
  if (path === '/api/logout' && m === 'POST') return locked(async () => { u.tv++; audit(u.username, 'logout', 'session', null, null); await save(); send(res, 200, { ok: true }, req); });
  if (path === '/api/password' && m === 'POST') {
    const b = await body(req); if (!checkPw(String(b.current || ''), u)) throw E(400, 'Current password is wrong'); if (!pwOk(b.next)) throw E(400, 'New password: 10+ characters with letters and numbers');
    return locked(async () => { Object.assign(u, hashPw(b.next)); u.mustChange = false; u.tv++; audit(u.username, 'change-password', 'users/' + u.username, null, null); await save();
      send(res, 200, { ok: true, token: sign({ uid: u.id, tv: u.tv, exp: Date.now() + TOKEN_TTL }) }, req); });
  }
  if (u.mustChange) throw E(403, 'Change your password first');

  /* docs */
  let mm;
  if (path === '/api/state' && m === 'GET') return send(res, 200, { draft: S.draft, published: { version: S.published.version, publishedAt: S.published.publishedAt, publishedBy: S.published.publishedBy }, dirty: !publishedMatchesDraft(), syncRequest: S.syncRequest }, req);
  if ((mm = /^\/api\/doc\/(\w+)$/.exec(path))) {
    const k = mm[1]; if (!DOCS.includes(k)) throw E(404, 'Unknown section');
    if (m === 'GET') return send(res, 200, { value: S.draft[k] }, req);
    if (m === 'PUT') { authn(req, 'editor'); const b = await body(req); const val = V[k](b.value);
      return locked(async () => { const before = S.draft[k]; if (changed(before, val)) { S.draft[k] = val; S.lastChange = { k, before, by: u.username, at: nowIso(), id: S.seq + 1 }; audit(u.username, 'update-draft', k, before, val); await save(); } send(res, 200, { value: val, changed: changed(before, val) }, req); });
    }
  }
  if (path === '/api/undo' && m === 'POST') { authn(req, 'editor');
    return locked(async () => { const lc = S.lastChange; if (!lc) throw E(400, 'Nothing to undo'); const cur = S.draft[lc.k]; S.draft[lc.k] = lc.before; audit(u.username, 'undo-draft', lc.k, cur, lc.before); S.lastChange = null; await save(); send(res, 200, { ok: true, section: lc.k }, req); }); }
  if (path === '/api/discard' && m === 'POST') { authn(req, 'editor');
    return locked(async () => { const before = S.draft; S.draft = JSON.parse(JSON.stringify(stripMeta(S.published))); audit(u.username, 'discard-draft', 'all', null, null); await save(); send(res, 200, { ok: true, draft: S.draft }, req); }); }
  if (path === '/api/publish' && m === 'POST') { authn(req, 'editor'); const b = await body(req);
    return locked(async () => {
      if (publishedMatchesDraft()) throw E(400, 'No changes to publish');
      const version = S.published.version + 1; S.versions.push({ id: 'v' + version, version, at: nowIso(), by: u.username, note: String(b.note || '').slice(0, 200), snapshot: JSON.parse(JSON.stringify(S.draft)) });
      if (S.versions.length > 60) S.versions.splice(0, S.versions.length - 60);
      S.published = compile(S.draft, version, u.username); S.lastChange = null; audit(u.username, 'publish', 'site', null, { version, note: b.note || '' }); await save();
      send(res, 200, { version, publishedAt: S.published.publishedAt, note: 'The 5-minute sync job copies it to the live site; use verify to confirm.' }, req); }); }
  if (path === '/api/versions' && m === 'GET') return send(res, 200, { current: S.published.version, versions: S.versions.map(v => ({ id: v.id, version: v.version, at: v.at, by: v.by, note: v.note })).reverse() }, req);
  if ((mm = /^\/api\/versions\/(v\d+)\/restore$/.exec(path)) && m === 'POST') { authn(req, 'super_admin');
    return locked(async () => { const v = S.versions.find(x => x.id === mm[1]); if (!v) throw E(404, 'No such version'); const before = S.draft; S.draft = JSON.parse(JSON.stringify(v.snapshot)); S.lastChange = null; audit(u.username, 'restore-version', mm[1], null, null); await save(); send(res, 200, { ok: true, note: 'Restored into the draft. Publish to make it live.' }, req); }); }
  if (path === '/api/verify' && m === 'GET') { const live = await getJson(SITE + '/config/yl-config.json?t=' + Date.now(), 0); return send(res, 200, { publishedVersion: S.published.version, liveVersion: live && live.version != null ? live.version : null, inSync: !!live && live.version === S.published.version, checkedAt: nowIso() }, req); }
  if (path === '/api/audit' && m === 'GET') { const n = Math.min(500, +url.searchParams.get('limit') || 100); return send(res, 200, { items: S.audit.slice(-n).reverse() }, req); }

  /* backups */
  if (path === '/api/backup' && m === 'GET') { authn(req, 'super_admin'); audit(u.username, 'backup-download', 'all', null, null); await locked(save);
    return send(res, 200, { kind: 'yusuf-live-admin-backup', at: nowIso(), published: S.published, draft: S.draft, versions: S.versions, users: S.users.map(pub) }, req); }
  if (path === '/api/restore' && m === 'POST') { authn(req, 'super_admin'); const b = await body(req); if (b.kind !== 'yusuf-live-admin-backup' || !b.draft) throw E(400, 'Not a backup file');
    const d = {}; for (const k of DOCS) d[k] = V[k](b.draft[k]);
    return locked(async () => { S.draft = d; S.lastChange = null; audit(u.username, 'restore-backup', 'all', null, { at: b.at }); await save(); send(res, 200, { ok: true, note: 'Backup loaded into the draft. Publish to make it live.' }, req); }); }

  /* users */
  if (path === '/api/users' && m === 'GET') { authn(req, 'super_admin'); return send(res, 200, { users: S.users.map(pub) }, req); }
  if (path === '/api/users' && m === 'POST') { authn(req, 'super_admin'); const b = await body(req); const un = String(b.username || '').toLowerCase().trim();
    if (!/^[a-z0-9._-]{3,32}$/.test(un)) throw E(400, 'Username: 3-32 letters, numbers, . _ -'); if (!ROLES[b.role]) throw E(400, 'Bad role'); if (!pwOk(b.password)) throw E(400, 'Password: 10+ characters with letters and numbers');
    return locked(async () => { if (S.users.some(x => x.username === un)) throw E(409, 'Username exists'); const nu = { id: 'u-' + rid(4), username: un, role: b.role, ...hashPw(b.password), tv: 0, mustChange: true, disabled: false, createdAt: nowIso(), fails: 0, lockedUntil: 0 };
      S.users.push(nu); audit(u.username, 'create-user', 'users/' + un, null, { role: b.role }); await save(); send(res, 200, { user: pub(nu) }, req); }); }
  if ((mm = /^\/api\/users\/([\w-]+)$/.exec(path)) && (m === 'PUT' || m === 'DELETE')) { authn(req, 'super_admin');
    return locked(async () => { const t = S.users.find(x => x.id === mm[1]); if (!t) throw E(404, 'No such user'); const supers = S.users.filter(x => x.role === 'super_admin' && !x.disabled);
      if (m === 'DELETE') { if (t.id === u.id) throw E(400, 'You cannot delete yourself'); if (t.role === 'super_admin' && supers.length < 2) throw E(400, 'Keep at least one Super Admin'); S.users = S.users.filter(x => x !== t); audit(u.username, 'delete-user', 'users/' + t.username, pub(t), null); await save(); return send(res, 200, { ok: true }, req); }
      const b = await body(req); const before = pub(t);
      if (b.role) { if (!ROLES[b.role]) throw E(400, 'Bad role'); if (t.role === 'super_admin' && b.role !== 'super_admin' && supers.length < 2) throw E(400, 'Keep at least one Super Admin'); t.role = b.role; t.tv++; }
      if ('disabled' in b) { if (b.disabled && t.id === u.id) throw E(400, 'You cannot disable yourself'); if (b.disabled && t.role === 'super_admin' && supers.length < 2) throw E(400, 'Keep at least one Super Admin'); t.disabled = !!b.disabled; t.tv++; }
      if (b.password) { if (!pwOk(b.password)) throw E(400, 'Password: 10+ characters with letters and numbers'); Object.assign(t, hashPw(b.password)); t.mustChange = true; t.tv++; }
      audit(u.username, 'update-user', 'users/' + t.username, before, pub(t)); await save(); send(res, 200, { user: pub(t) }, req); }); }

  /* tests + sync */
  if (path === '/api/test-stream' && m === 'POST') { authn(req, 'editor'); const b = await body(req); const r = await probe(String(b.url || ''));
    return locked(async () => { audit(u.username, 'test-stream', String(b.url || '').slice(0, 200), null, { ok: r.ok, status: r.status, note: r.note }, r.ok ? 'ok' : 'failed'); await save(); send(res, 200, { ...r, at: nowIso() }, req); }); }
  if (path === '/api/sync/status' && m === 'GET') {
    const [status, runs, results] = await Promise.all([getJson(SITE + '/yt-api/v1/status.json', 30e3), getJson(`https://api.github.com/repos/${REPO}/actions/workflows/yt-sync.yml/runs?per_page=10`, 60e3), getJson(SITE + '/config/sync-results.json?t=' + Math.floor(Date.now() / 60e3), 0)]);
    return send(res, 200, { engine: status, actions: runs && runs.workflow_runs ? runs.workflow_runs.map(r => ({ id: r.id, event: r.event, status: r.status, conclusion: r.conclusion, created_at: r.created_at, updated_at: r.updated_at, url: r.html_url })) : null, results, pendingRequest: S.syncRequest }, req); }
  if (path === '/api/sync/request' && m === 'POST') { authn(req, 'editor'); const b = await body(req);
    const action = ['sync-new', 'sync-full', 'retry-failed', 'sync-channel', 'sync-project'].includes(b.action) ? b.action : null; if (!action) throw E(400, 'Unsupported action');
    const target = String(b.target || '').slice(0, 80); if (['sync-channel', 'sync-project'].includes(action) && !/^[A-Za-z0-9_@.\-]{2,80}$/.test(target)) throw E(400, 'Target required');
    return locked(async () => { S.syncRequest = { id: 'r' + Date.now().toString(36), action, target, at: nowIso(), by: u.username }; S.published = compile(stripMeta(S.published), S.published.version, S.published.publishedBy); S.published.publishedAt = S.published.publishedAt; audit(u.username, 'sync-request', action, null, S.syncRequest); await save();
      send(res, 200, { request: S.syncRequest, note: 'Queued. The sync job picks it up within about 5 minutes; the result appears in sync status only when GitHub Actions reports it.' }, req); }); }
  throw E(404, 'Not found');
}

init().then(() => {
  const port = +process.env.PORT || 8787;
  http.createServer((req, res) => { route(req, res).catch(e => { const code = e.status || 500; if (code >= 500) console.error(e); try { send(res, code, { error: code >= 500 ? 'Server error' : e.message }, req); } catch {} }); }).listen(port, () => console.log('admin api on', port));
}).catch(e => { console.error('init failed', e); process.exit(1); });
module.exports = { probe };

'use strict';
// Whitelist sanitizers: the public site renders these values, so unknown keys are dropped and URLs must be https.
const isStr = v => typeof v === 'string';
const str = (v, max = 200) => isStr(v) ? v.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '').trim().slice(0, max) : '';
const bool = v => v === true || v === 'true';
const num = (v, lo, hi, d) => { const n = Number(v); return Number.isFinite(n) ? Math.min(hi, Math.max(lo, n)) : d; };
const https = (v, max = 600) => { const s = str(v, max); if (!s) return ''; try { const u = new URL(s); return u.protocol === 'https:' ? u.toString() : null; } catch { return null; } };
const color = v => /^#[0-9a-f]{3,8}$/i.test(str(v, 9)) ? str(v, 9) : '';
const slug = (v, max = 40) => str(v, max).replace(/[^A-Za-z0-9_\-]/g, '');
class VErr extends Error { constructor(m) { super(m); this.status = 400; } }
const need = (cond, msg) => { if (!cond) throw new VErr(msg); };
const obj = v => (v && typeof v === 'object' && !Array.isArray(v)) ? v : {};

const FEATURES = ['player', 'favorites', 'search', 'categories', 'featuredStations', 'tv', 'egyptShows', 'arabYoutube', 'podcasts', 'arabRadio', 'worldRadio', 'appPromo', 'langSwitch', 'locationCard', 'shareCard'];
const SECTIONS = ['hero', 'location', 'appPromo', 'recent', 'eg', 'sa', 'cats', 'top', 'share'];

const V = {
  features(d) { d = obj(d); const o = {}; for (const k of FEATURES) if (k in d) o[k] = bool(d[k]); return o; },
  player(d) {
    d = obj(d); const o = {};
    if ('defaultVolume' in d) o.defaultVolume = num(d.defaultVolume, 0, 1, 0.8);
    if ('autoplayDefault' in d) o.autoplayDefault = bool(d.autoplayDefault);
    if ('reconnectMax' in d) o.reconnectMax = Math.round(num(d.reconnectMax, 0, 30, 8));
    if ('autoFallback' in d) o.autoFallback = bool(d.autoFallback);
    if ('showStationInfo' in d) o.showStationInfo = bool(d.showStationInfo);
    const m = obj(d.errorMessages); o.errorMessages = {};
    for (const k of ['ar.fail', 'en.fail', 'ar.fail_mixed', 'en.fail_mixed']) if (str(m[k], 240)) o.errorMessages[k] = str(m[k], 240);
    return o;
  },
  home(d) {
    d = obj(d); const o = {};
    for (const k of ['logoText', 'heroTitle', 'heroText']) if (k in d) o[k] = str(d[k], k === 'heroText' ? 400 : 120);
    const c = obj(d.colors); o.colors = {}; for (const k of ['p', 'b', 'neon', 'bg']) { const v = color(c[k]); if (v) o.colors[k] = v; }
    const s = obj(d.sections); o.sections = {}; for (const k of SECTIONS) if (k in s) o.sections[k] = bool(s[k]);
    if (Array.isArray(d.order)) o.order = d.order.filter(k => SECTIONS.includes(k)).filter((k, i, a) => a.indexOf(k) === i);
    const a = obj(d.announcement); o.announcement = { enabled: bool(a.enabled), text: str(a.text, 300), level: a.level === 'warn' ? 'warn' : 'info' };
    const l = https(a.link); need(l !== null, 'Announcement link must be https'); o.announcement.link = l;
    o.social = (Array.isArray(d.social) ? d.social : []).slice(0, 20).map(x => { const u = https(obj(x).url); need(u !== null, 'Social links must be https'); return u ? { name: str(obj(x).name, 40), url: u } : null; }).filter(Boolean);
    return o;
  },
  settings(d) {
    d = obj(d); const o = {};
    o.siteName = str(d.siteName, 80);
    o.defaultLang = d.defaultLang === 'en' ? 'en' : 'ar';
    o.languages = (Array.isArray(d.languages) ? d.languages : ['ar', 'en']).filter(x => x === 'ar' || x === 'en').filter((x, i, a) => a.indexOf(x) === i); if (!o.languages.length) o.languages = ['ar', 'en'];
    o.timezone = str(d.timezone, 60) || 'Asia/Riyadh';
    const s = obj(d.seo); o.seo = { title: str(s.title, 120), description: str(s.description, 320) };
    for (const k of ['ogImage', 'favicon']) { const u = https(s[k]); need(u !== null, k + ' must be https'); o.seo[k] = u; }
    const m = obj(d.maintenance); o.maintenance = { enabled: bool(m.enabled), message: str(m.message, 300) };
    o.cacheTtlMin = Math.round(num(d.cacheTtlMin, 1, 1440, 10));
    for (const k of ['privacyUrl', 'contactUrl']) { const u = str(d[k], 300); need(!u || /^(https:\/\/|\/|#\/|[a-z0-9\-_]+\.html$)/i.test(u), k + ' must be https or a site path'); o[k] = u; }
    return o;
  },
  stations(d) {
    d = obj(d); const o = { hidden: {}, patches: {}, custom: [], order: [] };
    for (const [k, v] of Object.entries(obj(d.hidden))) { if (!/^[0-9a-f\-]{8,40}$/i.test(k) && !/^yl-[a-z0-9\-]{3,40}$/.test(k)) continue; o.hidden[k] = { name: str(obj(v).name, 120), at: str(obj(v).at, 40) }; }
    for (let [k, v] of Object.entries(obj(d.patches))) {
      if (!/^[0-9a-f\-]{8,40}$/i.test(k)) continue; v = obj(v); const p = {};
      for (const f of ['name', 'countrycode', 'country', 'tags', 'language']) if (str(v[f], 200)) p[f] = str(v[f], 200);
      if (p.countrycode) p.countrycode = p.countrycode.toUpperCase().slice(0, 2);
      for (const f of ['favicon', 'url_resolved']) { const u = https(v[f]); need(u !== null, `${f} must be https`); if (u) p[f] = u; }
      p.sources = srcs(v.sources); if (!p.sources.length) delete p.sources;
      if (v.featured) p.featured = true; if (str(v.origName, 120)) p.origName = str(v.origName, 120);
      if (Object.keys(p).length) o.patches[k] = p;
    }
    const seen = new Set();
    for (const c of (Array.isArray(d.custom) ? d.custom : []).slice(0, 500)) {
      const x = obj(c); const id = slug(x.id, 44); need(/^yl-[a-z0-9\-]{3,40}$/.test(id), 'Custom station id must look like yl-xxxx'); need(!seen.has(id), 'Duplicate station id ' + id); seen.add(id);
      const name = str(x.name, 120); need(name, 'Station name is required'); const sources = srcs(x.sources); need(sources.length, `Station ${name}: at least one https stream is required`);
      const fav = https(x.favicon); need(fav !== null, 'Logo must be https'); const hp = https(x.homepage); need(hp !== null, 'Homepage must be https');
      o.custom.push({ id, name, favicon: fav, countrycode: str(x.countrycode, 2).toUpperCase(), country: str(x.country, 60), tags: str(x.tags, 200), language: str(x.language, 40), homepage: hp, category: str(x.category, 40),
        sources, enabled: x.enabled !== false, featured: bool(x.featured), sort: Math.round(num(x.sort, -9999, 9999, 0)), lastTest: x.lastTest ? { ok: !!x.lastTest.ok, at: str(x.lastTest.at, 40), status: Math.round(num(x.lastTest.status, 0, 999, 0)), note: str(x.lastTest.note, 120) } : null });
    }
    o.order = (Array.isArray(d.order) ? d.order : []).map(x => str(x, 44)).filter(x => /^[0-9a-f\-]{8,40}$/i.test(x) || /^yl-[a-z0-9\-]{3,40}$/.test(x)).slice(0, 1000);
    return o;
  },
  categories(d) {
    return (Array.isArray(d) ? d : []).slice(0, 80).map((c, i) => { c = obj(c); const tag = str(c.tag, 40).toLowerCase(); need(tag, 'Category tag is required'); return { tag, ar: str(c.ar, 60), en: str(c.en, 60), order: Math.round(num(c.order, -999, 999, i)), hidden: bool(c.hidden) }; });
  },
  shows(d) {
    const o = {}; for (let [k, v] of Object.entries(obj(d))) {
      if (!/^[A-Za-z0-9_\-]{1,60}$/.test(k)) continue; v = obj(v); const p = {};
      for (const f of ['name', 'host', 'category']) if (str(v[f], 120)) p[f] = str(v[f], 120);
      if (str(v.description, 500)) p.description = str(v.description, 500);
      const im = https(v.image); need(im !== null, 'Show image must be https'); if (im) p.image = im;
      if (/^[A-Za-z0-9_\-]{10,60}$/.test(str(v.channel, 60))) p.channel = str(v.channel, 60);
      if (/^[A-Za-z0-9_\-]{10,60}$/.test(str(v.playlist, 60))) p.playlist = str(v.playlist, 60);
      p.hidden = bool(v.hidden); p.featured = bool(v.featured); if (v.sort !== '' && v.sort != null) p.sort = Math.round(num(v.sort, -9999, 9999, 0));
      o[k] = p;
    } return o;
  },
  youtube(d) {
    d = obj(d); const o = { channels: {}, add: [] };
    for (let [k, v] of Object.entries(obj(d.channels))) { if (!/^UC[A-Za-z0-9_\-]{20,24}$/.test(k)) continue; v = obj(v); const p = {}; if ('active' in v) p.active = bool(v.active); if (slug(v.cat)) p.cat = slug(v.cat); if (v.sort !== '' && v.sort != null && 'sort' in v) p.sort = Math.round(num(v.sort, -9999, 9999, 0)); if (Object.keys(p).length) o.channels[k] = p; }
    for (let a of (Array.isArray(d.add) ? d.add : []).slice(0, 100)) {
      a = obj(a); const u = https(a.url); need(u && /(^https:\/\/(www\.|m\.)?youtube\.com\/)/.test(u), 'YouTube channel URL must be a youtube.com https link');
      const project = ['arab-youtube', 'egypt-tv', 'mawj'].includes(a.project) ? a.project : 'arab-youtube'; o.add.push({ url: u, project, category: slug(a.category), id: slug(a.id, 40) || ('a' + Math.abs(hash(u)).toString(36)) });
    }
    return o;
  }
};
function srcs(v) {
  return (Array.isArray(v) ? v : []).slice(0, 8).map(x => { x = obj(x); const u = https(x.url, 800); need(u !== null, 'Stream URL must be https'); return u ? { url: u, role: x.role === 'backup' ? 'backup' : 'primary' } : null; }).filter(Boolean);
}
function hash(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return h; }
const DOCS = Object.keys(V);
module.exports = { V, DOCS, VErr, FEATURES, SECTIONS };

'use strict';
// Single-state store. Postgres (DATABASE_URL, e.g. Neon) in production, a JSON file for local tests.
const fs = require('fs');
class FileStore {
  constructor(p) { this.p = p; }
  async load() { try { return JSON.parse(fs.readFileSync(this.p, 'utf8')); } catch { return null; } }
  async save(s) { const t = this.p + '.tmp'; fs.writeFileSync(t, JSON.stringify(s)); fs.renameSync(t, this.p); }
}
class PgStore {
  constructor(url) { const { Pool } = require('pg'); this.pool = new Pool({ connectionString: url, ssl: { rejectUnauthorized: false }, max: 3 }); }
  async init() { await this.pool.query('create table if not exists yl_admin_state (id int primary key, state jsonb not null, updated_at timestamptz default now())'); }
  async load() { await this.init(); const r = await this.pool.query('select state from yl_admin_state where id=1'); return r.rows[0] ? r.rows[0].state : null; }
  async save(s) { await this.pool.query('insert into yl_admin_state(id,state,updated_at) values(1,$1,now()) on conflict (id) do update set state=$1, updated_at=now()', [JSON.stringify(s)]); }
}
module.exports = { FileStore, PgStore, make: () => process.env.DATABASE_URL ? new PgStore(process.env.DATABASE_URL) : new FileStore(process.env.STATE_FILE || './state.json') };

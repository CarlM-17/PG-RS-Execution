'use strict';

/* PG RS Execution — the only maintained application source.
 * Deployment: GitHub -> Vercel (Express preset), or Railway (npm start).
 * Set Vercel Function Region to Singapore in project settings.
 * Required: DATABASE_URL (Neon pooled URL with sslmode=verify-full), APP_ORIGIN
 * (exact https://your-domain), ADMIN_EMAIL, ADMIN_PASSWORD (non-empty).
 * Storage: R2_ACCOUNT_ID, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET.
 * Optional: CRON_SECRET (32+ random characters); call POST /api/admin/cleanup
 * as admin, or GET /api/maintenance with Authorization: Bearer CRON_SECRET.
 * Run npm run db:init with DATABASE_URL before first use. Schema initialization
 * is also automatic, under a transaction advisory lock. Bootstrap admin exists
 * only if ADMIN_EMAIL does not exist; changing env password does not reset it.
 * R2 bucket must be PRIVATE. CORS: AllowedOrigins=[APP_ORIGIN],
 * AllowedMethods=[PUT,GET,HEAD], AllowedHeaders=[Content-Type], MaxAgeSeconds=300.
 * Store import: UTF-8 CSV, exact headers Area,Store ID,Store Name. Excel can
 * save CSV UTF-8. Store IDs are strings; format them as text to keep leading 0s.
 * Import upserts by Store ID; omitted stores are never deleted/deactivated.
 * No local filesystem or memory store is used for production application data.
 * PWA caches the public shell only, never authenticated API responses/photos.
 * Password reset email and external backup scheduling are not configured here.
 */

const express = require('express');
const compression = require('compression');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');
const sharp = require('sharp');
const { parse: parseCSV } = require('csv-parse/sync');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');

const config = {
  name: 'PG RS Execution', origin: (process.env.APP_ORIGIN || '').replace(/\/$/, ''),
  production: process.env.NODE_ENV === 'production' || !!process.env.VERCEL || !!process.env.RAILWAY_ENVIRONMENT,
  database: process.env.DATABASE_URL, bucket: process.env.R2_BUCKET,
  adminEmail: (process.env.ADMIN_EMAIL || '').trim().toLowerCase(),
  adminPassword: process.env.ADMIN_PASSWORD || '', sessionDays: 7,
  standardBytes: 500 * 1024, detailBytes: 2 * 1024 * 1024,
  roles: ['Store Manager', 'Store Officer', 'Area Manager', 'RS Audit', 'Regional Manager'],
};
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(compression());
app.use((req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY', 'Permissions-Policy': 'camera=(self), geolocation=()',
    'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data: https://*.r2.cloudflarestorage.com; connect-src 'self' https://*.r2.cloudflarestorage.com; worker-src 'self' blob:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'" });
  if (config.production) res.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  if (req.path.startsWith('/api/')) res.set('Cache-Control', 'no-store');
  next();
});
app.use(express.json({ limit: '2mb' }));
const pool = config.database ? new Pool({ connectionString: config.database, max: 5, idleTimeoutMillis: 10000, connectionTimeoutMillis: 15000, allowExitOnIdle: true }) : null;
if (pool) pool.on('error', () => console.error('Database pool connection failed.'));
const storageReady = !!(config.bucket && process.env.R2_ACCOUNT_ID && process.env.R2_ACCESS_KEY_ID && process.env.R2_SECRET_ACCESS_KEY);
const s3 = storageReady ? new S3Client({ region: 'auto', endpoint: 'https://' + process.env.R2_ACCOUNT_ID + '.r2.cloudflarestorage.com',
  // Presign before the browser supplies the body. A default CRC32 here would
  // describe an empty file, so R2 must not receive that automatic checksum.
  requestChecksumCalculation: 'WHEN_REQUIRED', responseChecksumValidation: 'WHEN_REQUIRED',
  credentials: { accessKeyId: process.env.R2_ACCESS_KEY_ID, secretAccessKey: process.env.R2_SECRET_ACCESS_KEY } }) : null;
const uuid = () => crypto.randomUUID();
const hash = v => crypto.createHash('sha256').update(v).digest('hex');
function fail(status, message) { const e = new Error(message); e.status = status; throw e; }
function str(v, max = 200) { if (typeof v !== 'string') fail(400, 'Invalid text value.'); return v.trim().slice(0, max); }
function id(v) { if (typeof v !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) fail(400, 'Invalid record ID.'); return v; }
function page(req) { return Math.max(1, Math.min(100000, parseInt(req.query.page, 10) || 1)); }
const q = (sql, values = [], db = pool) => db.query(sql, values);
async function transaction(fn) {
  const db = await pool.connect();
  try { await db.query('BEGIN'); const result = await fn(db); await db.query('COMMIT'); return result; }
  catch (e) { await db.query('ROLLBACK'); throw e; } finally { db.release(); }
}
async function log(db, userId, action, entity, detail = {}) {
  await q('INSERT INTO activity(id,user_id,action,entity_id,detail) VALUES($1,$2,$3,$4,$5)', [uuid(), userId, action, entity, JSON.stringify(detail)], db);
}

// PostgreSQL schema. All timestamps use timestamptz; UI displays Asia/Manila.
const SCHEMA = `
CREATE TABLE IF NOT EXISTS stores (
 id uuid PRIMARY KEY, code text NOT NULL UNIQUE, name text NOT NULL, area text NOT NULL,
 active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS users (
 id uuid PRIMARY KEY, email text NOT NULL UNIQUE, name text NOT NULL, password_hash text NOT NULL,
 role text NOT NULL CHECK(role IN ('Store Manager','Store Officer','Area Manager','RS Audit','Regional Manager')),
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
 created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS user_stores (
 user_id uuid REFERENCES users(id) ON DELETE CASCADE, store_id uuid REFERENCES stores(id), PRIMARY KEY(user_id,store_id));
CREATE TABLE IF NOT EXISTS sessions (
 token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf text NOT NULL, expires_at timestamptz NOT NULL);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS rate_limits (key text PRIMARY KEY, attempts integer NOT NULL, expires_at timestamptz NOT NULL);
CREATE TABLE IF NOT EXISTS audits (
 id uuid PRIMARY KEY, title text NOT NULL, instructions text NOT NULL, deadline timestamptz NOT NULL,
 created_by uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS assignments (
 id uuid PRIMARY KEY, audit_id uuid NOT NULL REFERENCES audits(id), store_id uuid NOT NULL REFERENCES stores(id),
 status text NOT NULL DEFAULT 'not_submitted' CHECK(status IN ('not_submitted','pending_review','needs_correction','verified')),
 correction_deadline timestamptz, version integer NOT NULL DEFAULT 0, submitted_at timestamptz,
 reviewed_at timestamptz, reviewed_by uuid REFERENCES users(id), UNIQUE(audit_id,store_id));
CREATE INDEX IF NOT EXISTS assignments_store ON assignments(store_id,audit_id);
CREATE TABLE IF NOT EXISTS photos (
 id uuid PRIMARY KEY, audit_id uuid NOT NULL REFERENCES audits(id), assignment_id uuid REFERENCES assignments(id),
 user_id uuid NOT NULL REFERENCES users(id), kind text NOT NULL CHECK(kind IN ('memo','execution')),
 object_key text NOT NULL, staging_key text NOT NULL, state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','ready')),
 filename text NOT NULL, content_type text NOT NULL, bytes integer NOT NULL, max_bytes integer NOT NULL,
 removed boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS photos_assignment ON photos(assignment_id,state,removed);
CREATE INDEX IF NOT EXISTS photos_audit ON photos(audit_id,kind,state);
CREATE TABLE IF NOT EXISTS revisions (
 id uuid PRIMARY KEY, assignment_id uuid NOT NULL REFERENCES assignments(id), version integer NOT NULL,
 user_id uuid NOT NULL REFERENCES users(id), photos jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(assignment_id,version));
CREATE TABLE IF NOT EXISTS comments (
 id uuid PRIMARY KEY, assignment_id uuid NOT NULL REFERENCES assignments(id), user_id uuid NOT NULL REFERENCES users(id),
 body text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS comments_assignment ON comments(assignment_id,created_at);
CREATE TABLE IF NOT EXISTS activity (
 id uuid PRIMARY KEY, user_id uuid REFERENCES users(id), action text NOT NULL, entity_id text,
 detail jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS activity_created ON activity(created_at DESC);
`;
// Persist the schema version so each new Vercel instance only checks readiness,
// instead of rerunning every CREATE TABLE/INDEX and taking the migration lock.
const SCHEMA_VERSION = 1;
let initPromise;
async function schemaReady(db = pool) {
  try {
    const result = await q('SELECT version FROM pg_rs_schema WHERE singleton=true', [], db);
    return result.rows[0]?.version === SCHEMA_VERSION;
  } catch (e) { if (e.code === '42P01') return false; throw e; }
}
async function initDB() {
  if (!pool) fail(503, 'Database is not connected. Configure DATABASE_URL first.');
  if (!initPromise) initPromise = (async () => {
    if (!await schemaReady()) await transaction(async db => {
      await q('SELECT pg_advisory_xact_lock(731285912)', [], db);
      // Another instance may have finished setting up while this one waited.
      const marker = await q("SELECT to_regclass('public.pg_rs_schema') AS name", [], db);
      if (marker.rows[0].name && await schemaReady(db)) return;
      await q(SCHEMA, [], db);
      await q('CREATE TABLE IF NOT EXISTS pg_rs_schema (singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), version integer NOT NULL)', [], db);
      await q('INSERT INTO pg_rs_schema(singleton,version) VALUES(true,$1) ON CONFLICT(singleton) DO UPDATE SET version=EXCLUDED.version', [SCHEMA_VERSION], db);
    });
    if (config.adminEmail && config.adminPassword.length > 0) {
      const exists = await q('SELECT id FROM users WHERE email=$1', [config.adminEmail]);
      if (!exists.rowCount) await q("INSERT INTO users(id,email,name,password_hash,role,status) VALUES($1,$2,'Regional Manager',$3,'Regional Manager','approved') ON CONFLICT(email) DO NOTHING", [uuid(), config.adminEmail, await bcrypt.hash(config.adminPassword, 12)]);
    }
  })().catch(e => { initPromise = null; throw e; });
  return initPromise;
}
function sessionCookie(token, expiry) {
  return 'pg_rs_session=' + token + '; Path=/; HttpOnly; SameSite=Lax; Max-Age=' + expiry + (config.production ? '; Secure' : '');
}
async function rateLimit(key, max = 12) {
  const r = await q(`INSERT INTO rate_limits(key,attempts,expires_at) VALUES($1,1,now()+interval '15 minutes')
    ON CONFLICT(key) DO UPDATE SET attempts=CASE WHEN rate_limits.expires_at<now() THEN 1 ELSE rate_limits.attempts+1 END,
    expires_at=CASE WHEN rate_limits.expires_at<now() THEN now()+interval '15 minutes' ELSE rate_limits.expires_at END RETURNING attempts`, [hash(key)]);
  if (r.rows[0].attempts > max) fail(429, 'Too many attempts. Please try again in 15 minutes.');
}
function isAdmin(u) { return u.role === 'Regional Manager'; }
function isAudit(u) { return isAdmin(u) || u.role === 'RS Audit'; }
function isStore(u) { return ['Store Manager', 'Store Officer'].includes(u.role); }
function requireAdmin(req) { if (!isAdmin(req.user)) fail(403, 'Admin access is required.'); }
function requireAudit(req) { if (!isAudit(req.user)) fail(403, 'RS Audit access is required.'); }
async function accessAssignment(user, assignmentId, db = pool, lock = false) {
  const r = await q(`SELECT a.*,r.deadline,r.title,s.name AS store_name,s.code AS store_code,s.area,s.active
    FROM assignments a JOIN audits r ON r.id=a.audit_id JOIN stores s ON s.id=a.store_id WHERE a.id=$1 ${lock ? 'FOR UPDATE OF a' : ''}`, [id(assignmentId)], db);
  if (!r.rowCount) fail(404, 'Store assignment not found.');
  const a = r.rows[0];
  if (!isAudit(user)) {
    const allowed = await q('SELECT 1 FROM user_stores WHERE user_id=$1 AND store_id=$2', [user.id, a.store_id], db);
    if (!allowed.rowCount) fail(403, 'This store is outside your assignment.');
  }
  return a;
}
function editable(a) { return a.active && a.status !== 'verified' && new Date(a.correction_deadline || a.deadline).getTime() > Date.now(); }
async function accessAudit(user, auditId, db = pool) {
  const r = await q('SELECT * FROM audits WHERE id=$1', [id(auditId)], db);
  if (!r.rowCount) fail(404, 'RS instruction not found.');
  if (!isAudit(user)) {
    const a = await q('SELECT 1 FROM assignments a JOIN user_stores us ON us.store_id=a.store_id WHERE a.audit_id=$1 AND us.user_id=$2', [auditId, user.id], db);
    if (!a.rowCount) fail(403, 'This RS is outside your assignment.');
  }
  return r.rows[0];
}
function parseStores(csv) {
  if (typeof csv !== 'string' || Buffer.byteLength(csv) > 1024 * 1024) fail(400, 'Use a CSV file smaller than 1 MB.');
  let rows;
  try { rows = parseCSV(csv, { bom: true, skip_empty_lines: true, trim: true, max_record_size: 2000 }); }
  catch { fail(400, 'CSV could not be read. Check quoting and use comma-separated UTF-8 CSV.'); }
  if (!rows.length || rows[0].length !== 3 || rows[0].map(x => x.toLowerCase()).join('|') !== 'area|store id|store name') fail(400, 'Required columns, in order: Area, Store ID, Store Name.');
  if (rows.length < 2 || rows.length > 2001) fail(400, 'Import between 1 and 2,000 stores per file.');
  const seen = new Set(); const errors = []; const stores = [];
  rows.slice(1).forEach((row, i) => {
    const [area, rawCode, name] = row;
    const code = rawCode?.toUpperCase();
    if (row.length !== 3 || !area || !code || !name) errors.push('Row ' + (i + 2) + ': all three fields are required.');
    else if (area.length > 100 || code.length > 50 || name.length > 150) errors.push('Row ' + (i + 2) + ': Area ≤100, Store ID ≤50 and Store Name ≤150 characters.');
    else if (/[\x00-\x1f]/.test(area + code + name)) errors.push('Row ' + (i + 2) + ': invalid control character.');
    else if (seen.has(code)) errors.push('Row ' + (i + 2) + ': duplicate Store ID ' + code + '.');
    else { seen.add(code); stores.push({ area, code, name }); }
  });
  if (errors.length) fail(400, errors.slice(0, 8).join('\n'));
  return stores;
}

app.get('/api/health', (req, res) => res.json({ app: config.name, databaseConfigured: !!pool, storageConfigured: storageReady,
  originConfigured: !!config.origin, adminConfigured: !!(config.adminEmail && config.adminPassword.length > 0) }));
app.use('/api', async (req, res, next) => {
  try {
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      const origin = req.get('origin');
      const expected = config.origin || (!config.production ? req.protocol + '://' + req.get('host') : '');
      if (!expected || origin !== expected) fail(403, 'Request origin is not allowed. Configure APP_ORIGIN to match this site.');
    }
    await initDB(); next();
  } catch (e) { next(e); }
});
app.get('/api/public/stores', async (req, res) => {
  const search = str(String(req.query.search || ''), 100);
  res.json((await q('SELECT id,code,name,area FROM stores WHERE active AND (name ILIKE $1 OR code ILIKE $1 OR area ILIKE $1) ORDER BY area,code LIMIT 100 OFFSET $2', ['%' + search + '%', (page(req) - 1) * 100])).rows);
});
app.post('/api/auth/register', async (req, res) => {
  await rateLimit('register:' + req.ip, 10);
  const name = str(req.body.name, 100), email = str(req.body.email, 254).toLowerCase(), role = str(req.body.role, 50);
  const password = req.body.password;
  if (!name) fail(400, 'Enter your full name.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, 'Enter a valid email address.');
  if (typeof password !== 'string' || password.length === 0) fail(400, 'Enter a password.');
  if (Buffer.byteLength(password) > 72) fail(400, 'Password must be 72 bytes or fewer.');
  if (!config.roles.includes(role) || role === 'Regional Manager') fail(400, 'Choose a valid requested position.');
  const storeIds = Array.isArray(req.body.storeIds) ? [...new Set(req.body.storeIds.map(id))] : [];
  if (isStore({ role }) && storeIds.length !== 1) fail(400, 'Select exactly one store.');
  if (role === 'Area Manager' && !storeIds.length) fail(400, 'Select at least one store.');
  if (storeIds.length > 2000) fail(400, 'Too many stores selected.');
  const userId = uuid(), passwordHash = await bcrypt.hash(password, 12);
  await transaction(async db => {
    const valid = await q('SELECT id FROM stores WHERE id=ANY($1::uuid[]) AND active', [storeIds], db);
    if (valid.rowCount !== storeIds.length) fail(400, 'A selected store is no longer active.');
    const added = await q("INSERT INTO users(id,email,name,password_hash,role) VALUES($1,$2,$3,$4,$5) ON CONFLICT(email) DO NOTHING RETURNING id", [userId,email,name,passwordHash,role], db);
    if (added.rowCount) {
      for (const storeId of storeIds) await q('INSERT INTO user_stores VALUES($1,$2)', [userId,storeId], db);
      await log(db, userId, 'account_requested', userId);
    }
  });
  res.status(201).json({ message: 'Account request received. Your Regional Manager must approve access before you can sign in.' });
});
app.post('/api/auth/login', async (req, res) => {
  await rateLimit('login-ip:' + req.ip, 40);
  const email = str(req.body.email, 254).toLowerCase();
  await rateLimit('login-email:' + email, 12);
  const u = (await q('SELECT * FROM users WHERE email=$1', [email])).rows[0];
  const valid = await bcrypt.compare(typeof req.body.password === 'string' ? req.body.password.slice(0, 200) : '', u?.password_hash || '$2b$12$M.0ZoYAJjlXvUZGG6wAPyub.YUoc0okqGVkYjWqCjK.p0Tl.WkNqC');
  if (!u || !valid) fail(401, 'Email or password is incorrect.');
  if (u.status !== 'approved') fail(403, u.status === 'pending' ? 'Your account is awaiting admin approval.' : 'Your account is not approved. Contact your Regional Manager.');
  const token = crypto.randomBytes(32).toString('hex'), csrf = crypto.randomBytes(24).toString('hex');
  await q("INSERT INTO sessions VALUES($1,$2,$3,now()+interval '7 days')", [hash(token),u.id,csrf]);
  res.set('Set-Cookie', sessionCookie(token, config.sessionDays * 86400)).json({ ok: true });
});
app.use('/api', async (req, res, next) => {
  try {
    if (req.path === '/maintenance') return next();
    const token = /(?:^|;\s*)pg_rs_session=([a-f0-9]{64})(?:;|$)/.exec(req.get('cookie') || '')?.[1];
    if (!token) fail(401, 'Please sign in.');
    const r = await q("SELECT u.id,u.name,u.email,u.role,u.status,s.csrf,s.token_hash FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.status='approved'", [hash(token)]);
    if (!r.rowCount) fail(401, 'Your session has expired. Please sign in again.');
    req.user = r.rows[0];
    if (!['GET','HEAD','OPTIONS'].includes(req.method) && req.get('x-csrf-token') !== req.user.csrf) fail(403, 'Session verification failed. Refresh and try again.');
    next();
  } catch (e) { next(e); }
});
app.get('/api/me', async (req, res) => {
  const stores = (await q('SELECT s.* FROM stores s JOIN user_stores us ON us.store_id=s.id WHERE us.user_id=$1 ORDER BY s.code', [req.user.id])).rows;
  const { token_hash, ...user } = req.user;
  res.json({ user, stores, storageConfigured: storageReady });
});
app.post('/api/auth/logout', async (req, res) => {
  await q('DELETE FROM sessions WHERE token_hash=$1', [req.user.token_hash]);
  res.set('Set-Cookie', sessionCookie('', 0)).json({ ok: true });
});

// Admin: dynamic stores, CSV import and account approvals.
app.get('/api/admin/stores', async (req, res) => {
  requireAdmin(req);
  const search = '%' + str(String(req.query.search || ''), 100) + '%';
  const r = await q(`SELECT *,count(*) OVER()::int AS total FROM stores WHERE name ILIKE $1 OR code ILIKE $1 OR area ILIKE $1 ORDER BY active DESC,area,code LIMIT 50 OFFSET $2`, [search,(page(req)-1)*50]);
  res.json({ items: r.rows, page: page(req), total: r.rows[0]?.total || 0 });
});
app.post('/api/admin/stores/import-preview', async (req, res) => {
  requireAdmin(req);
  const stores = parseStores(req.body.csv);
  const existing = (await q('SELECT code,active FROM stores WHERE code=ANY($1::text[])', [stores.map(s=>s.code)])).rows;
  const map = new Map(existing.map(s=>[s.code,s]));
  res.json({ items: stores.map(s=>({ ...s, action: map.has(s.code) ? 'Update' : 'Add', active: map.get(s.code)?.active ?? true })),
    added: stores.length-existing.length, updated: existing.length, digest: hash(req.body.csv) });
});
app.post('/api/admin/stores/import', async (req, res) => {
  requireAdmin(req);
  const stores = parseStores(req.body.csv);
  if (req.body.digest !== hash(req.body.csv)) fail(400, 'Preview this file again before importing.');
  const result = await transaction(async db => {
    await q('SELECT pg_advisory_xact_lock(731285913)', [], db);
    const before = await q('SELECT code FROM stores WHERE code=ANY($1::text[])', [stores.map(s=>s.code)], db);
    // A single transactional upsert keeps imports fast and prevents partial imports.
    await q(`INSERT INTO stores(id,code,name,area)
      SELECT (v->>'id')::uuid,v->>'code',v->>'name',v->>'area' FROM jsonb_array_elements($1::jsonb) v
      ON CONFLICT(code) DO UPDATE SET name=EXCLUDED.name,area=EXCLUDED.area`, [JSON.stringify(stores.map(s=>({ ...s,id:uuid() })))], db);
    const result = { added: stores.length-before.rowCount, updated: before.rowCount };
    await log(db,req.user.id,'stores_imported',null,result); return result;
  });
  res.json(result);
});
app.post('/api/admin/stores', async (req, res) => {
  requireAdmin(req);
  const stores = parseStores('Area,Store ID,Store Name\n' + [req.body.area,req.body.code,req.body.name].map(x=>'"'+str(x,200).replace(/"/g,'""')+'"').join(','));
  const s = stores[0], storeId = uuid();
  await transaction(async db => { await q('INSERT INTO stores(id,code,name,area) VALUES($1,$2,$3,$4)', [storeId,s.code,s.name,s.area], db); await log(db,req.user.id,'store_added',storeId); });
  res.status(201).json({ id: storeId });
});
app.patch('/api/admin/stores/:id', async (req, res) => {
  requireAdmin(req);
  const s = { area: str(req.body.area,100), name: str(req.body.name,150), code: str(req.body.code,50).toUpperCase() };
  if (!s.area || !s.name || !s.code || typeof req.body.active !== 'boolean') fail(400, 'All store fields are required.');
  await transaction(async db => { const r = await q('UPDATE stores SET area=$1,name=$2,code=$3,active=$4 WHERE id=$5 RETURNING id', [s.area,s.name,s.code,req.body.active,id(req.params.id)], db); if (!r.rowCount) fail(404,'Store not found.'); await log(db,req.user.id,'store_updated',req.params.id,{ ...s,active:req.body.active }); });
  res.json({ ok: true });
});
app.get('/api/admin/users', async (req, res) => {
  requireAdmin(req);
  res.json((await q(`SELECT u.id,u.email,u.name,u.role,u.status,u.created_at,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('id',s.id,'code',s.code,'name',s.name)) FROM user_stores us JOIN stores s ON s.id=us.store_id WHERE us.user_id=u.id),'[]') AS stores,
    count(*) OVER()::int AS total FROM users u ORDER BY (status='pending') DESC,created_at DESC LIMIT 50 OFFSET $1`, [(page(req)-1)*50])).rows);
});
app.patch('/api/admin/users/:id', async (req, res) => {
  requireAdmin(req);
  const userId = id(req.params.id), role = str(req.body.role,50), status = str(req.body.status,20);
  if (!config.roles.includes(role) || !['approved','rejected','pending'].includes(status)) fail(400,'Invalid role or approval status.');
  const storeIds = Array.isArray(req.body.storeIds) ? [...new Set(req.body.storeIds.map(id))] : [];
  if (status==='approved' && ((isStore({role}) && storeIds.length!==1) || (role==='Area Manager' && !storeIds.length))) fail(400,'Assign one store to a store user, or at least one store to an Area Manager.');
  await transaction(async db => {
    await q('SELECT pg_advisory_xact_lock(731285914)', [], db);
    const old = (await q('SELECT * FROM users WHERE id=$1 FOR UPDATE', [userId], db)).rows[0];
    if (!old) fail(404,'User not found.');
    if (userId===req.user.id && (role!=='Regional Manager' || status!=='approved')) fail(400,'You cannot remove your own admin access.');
    if (old.role==='Regional Manager' && old.status==='approved' && (role!=='Regional Manager' || status!=='approved')) {
      const admins = await q("SELECT 1 FROM users WHERE role='Regional Manager' AND status='approved'", [], db);
      if (admins.rowCount<=1) fail(400,'At least one approved Regional Manager is required.');
    }
    const valid = await q('SELECT id FROM stores WHERE id=ANY($1::uuid[]) AND active', [storeIds], db);
    if (valid.rowCount!==storeIds.length) fail(400,'Select active stores only.');
    await q('UPDATE users SET role=$1,status=$2 WHERE id=$3',[role,status,userId],db);
    await q('DELETE FROM user_stores WHERE user_id=$1',[userId],db);
    for (const storeId of storeIds) await q('INSERT INTO user_stores VALUES($1,$2)',[userId,storeId],db);
    if (old.role!==role || status!=='approved') await q('DELETE FROM sessions WHERE user_id=$1',[userId],db);
    await log(db,req.user.id,'user_access_updated',userId,{role,status,storeIds});
  });
  res.json({ok:true});
});
app.get('/api/admin/activity', async (req,res) => {
  requireAdmin(req);
  res.json((await q('SELECT a.*,u.name FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 50 OFFSET $1',[(page(req)-1)*50])).rows);
});

// Retail Standard tasks and each store's shared execution workspace.
app.get('/api/dashboard', async (req,res) => {
  const scope = isAudit(req.user) ? 'TRUE' : 'a.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$1)';
  const params = isAudit(req.user) ? [] : [req.user.id];
  const r = await q(`SELECT count(*)::int AS total,count(*) FILTER(WHERE a.status='verified')::int AS verified,
    count(*) FILTER(WHERE a.status='pending_review')::int AS pending,
    count(*) FILTER(WHERE a.status<>'verified' AND COALESCE(a.correction_deadline,r.deadline)<now())::int AS overdue
    FROM assignments a JOIN audits r ON r.id=a.audit_id WHERE ${scope}`,params);
  res.json(r.rows[0]);
});
app.get('/api/audits', async (req,res) => {
  const scoped = !isAudit(req.user), params = scoped ? [req.user.id,(page(req)-1)*12] : [(page(req)-1)*12];
  const r = await q(`SELECT r.*,u.name AS creator,count(a.id)::int AS store_count,
    count(a.id) FILTER(WHERE a.status='verified')::int AS verified_count,
    count(a.id) FILTER(WHERE a.status='pending_review')::int AS pending_count,
    count(*) OVER()::int AS total FROM audits r JOIN users u ON u.id=r.created_by
    JOIN assignments a ON a.audit_id=r.id ${scoped ? 'JOIN user_stores us ON us.store_id=a.store_id AND us.user_id=$1' : ''}
    GROUP BY r.id,u.name ORDER BY r.created_at DESC LIMIT 12 OFFSET $${params.length}`,params);
  res.json({items:r.rows,page:page(req),total:r.rows[0]?.total||0});
});
app.post('/api/audits', async (req,res) => {
  requireAudit(req);
  const title = str(req.body.title,150), instructions = str(req.body.instructions,12000), deadline = new Date(req.body.deadline);
  if (!title || !instructions || !Number.isFinite(deadline.getTime()) || deadline<=new Date()) fail(400,'Provide a title, instructions and a future deadline.');
  const auditId = uuid();
  await transaction(async db => {
    let stores;
    if (req.body.allStores===true) stores = (await q('SELECT id FROM stores WHERE active',[],db)).rows;
    else stores = (await q('SELECT id FROM stores WHERE active AND id=ANY($1::uuid[])',[Array.isArray(req.body.storeIds)?req.body.storeIds.map(id):[]],db)).rows;
    if (!stores.length) fail(400,'Assign at least one active store.');
    await q('INSERT INTO audits(id,title,instructions,deadline,created_by) VALUES($1,$2,$3,$4,$5)',[auditId,title,instructions,deadline,req.user.id],db);
    await q(`INSERT INTO assignments(id,audit_id,store_id) SELECT (v->>'id')::uuid,$1,(v->>'store')::uuid FROM jsonb_array_elements($2::jsonb) v`,[auditId,JSON.stringify(stores.map(s=>({id:uuid(),store:s.id})))],db);
    await log(db,req.user.id,'rs_created',auditId,{title,stores:stores.length,deadline});
  });
  res.status(201).json({id:auditId});
});
app.get('/api/audits/:id', async (req,res) => {
  const audit = await accessAudit(req.user,req.params.id);
  const params = isAudit(req.user) ? [audit.id,(page(req)-1)*50] : [audit.id,req.user.id,(page(req)-1)*50];
  const [assignmentResult,photoResult] = await Promise.all([q(`SELECT a.*,s.name AS store_name,s.code AS store_code,s.area,count(*) OVER()::int AS total
    FROM assignments a JOIN stores s ON s.id=a.store_id WHERE a.audit_id=$1
    ${isAudit(req.user)?'':'AND a.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$2)'} ORDER BY s.area,s.code LIMIT 50 OFFSET $${params.length}`,params),
    q("SELECT id,filename FROM photos WHERE audit_id=$1 AND kind='memo' AND state='ready' AND NOT removed ORDER BY created_at",[audit.id])]);
  const assignments=assignmentResult.rows,photos=photoResult.rows;
  res.json({audit,assignments,photos,page:page(req),total:assignments[0]?.total||0});
});
app.post('/api/audits/:id/assign', async (req,res) => {
  requireAudit(req); await accessAudit(req.user,req.params.id);
  const storeIds = Array.isArray(req.body.storeIds)?[...new Set(req.body.storeIds.map(id))]:[];
  if (!storeIds.length) fail(400,'Select at least one store.');
  await transaction(async db => {
    const stores = await q('SELECT id FROM stores WHERE active AND id=ANY($1::uuid[])',[storeIds],db);
    if (stores.rowCount!==storeIds.length) fail(400,'Select active stores.');
    for(const s of stores.rows) await q('INSERT INTO assignments(id,audit_id,store_id) VALUES($1,$2,$3) ON CONFLICT(audit_id,store_id) DO NOTHING',[uuid(),req.params.id,s.id],db);
    await log(db,req.user.id,'rs_stores_assigned',req.params.id,{storeIds});
  });
  res.json({ok:true});
});
app.get('/api/assignments/:id', async (req,res) => {
  const assignment = await accessAssignment(req.user,req.params.id);
  const [photoResult,commentResult,revisionResult] = await Promise.all([
    q("SELECT id,filename,user_id,created_at FROM photos WHERE assignment_id=$1 AND state='ready' AND NOT removed ORDER BY created_at",[assignment.id]),
    q('SELECT c.*,u.name,u.role FROM comments c JOIN users u ON u.id=c.user_id WHERE assignment_id=$1 ORDER BY created_at DESC LIMIT 50 OFFSET $2',[assignment.id,(page(req)-1)*50]),
    q('SELECT r.id,r.version,r.created_at,u.name,jsonb_array_length(r.photos)::int AS photo_count FROM revisions r JOIN users u ON u.id=r.user_id WHERE assignment_id=$1 ORDER BY version DESC LIMIT 30',[assignment.id])]);
  const photos=photoResult.rows,comments=commentResult.rows,revisions=revisionResult.rows;
  res.json({assignment,photos,comments,revisions,canEdit:isStore(req.user)&&editable(assignment)});
});
app.get('/api/assignments/:id/revisions/:version', async (req,res) => {
  await accessAssignment(req.user,req.params.id);
  const r = await q('SELECT r.*,u.name FROM revisions r JOIN users u ON u.id=r.user_id WHERE assignment_id=$1 AND version=$2',[req.params.id,parseInt(req.params.version,10)||0]);
  if(!r.rowCount) fail(404,'Revision not found.'); res.json(r.rows[0]);
});
app.post('/api/assignments/:id/submit', async (req,res) => {
  if(!isStore(req.user)) fail(403,'Only store users can submit execution evidence.');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    if(!editable(a)) fail(409,'This submission is locked. Ask RS Audit to reopen it.');
    if(Number(req.body.version)!==a.version) fail(409,'Another user updated this submission. Refresh before submitting.');
    const photos = (await q("SELECT id,object_key,filename FROM photos WHERE assignment_id=$1 AND state='ready' AND NOT removed ORDER BY created_at",[a.id],db)).rows;
    if(!photos.length) fail(400,'Add at least one execution photo before submitting.');
    await q('INSERT INTO revisions(id,assignment_id,version,user_id,photos) VALUES($1,$2,$3,$4,$5)',[uuid(),a.id,a.version+1,req.user.id,JSON.stringify(photos)],db);
    await q("UPDATE assignments SET status='pending_review',submitted_at=now(),version=version+1 WHERE id=$1",[a.id],db);
    await log(db,req.user.id,'execution_submitted',a.id,{version:a.version+1,photos:photos.length});
  });
  res.json({ok:true});
});
app.post('/api/assignments/:id/review', async (req,res) => {
  requireAudit(req);
  const status = req.body.status, comment = str(req.body.comment||'',3000);
  if(!['verified','needs_correction'].includes(status)) fail(400,'Select a review outcome.');
  if(status==='needs_correction'&&!comment) fail(400,'Explain what the store needs to correct.');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    if(a.status!=='pending_review') fail(409,'Only a submitted version awaiting review can be reviewed.');
    if(Number(req.body.version)!==a.version) fail(409,'The store changed its submission. Refresh before reviewing.');
    let correction = null;
    if(req.body.correctionDeadline) { correction = new Date(req.body.correctionDeadline); if(!Number.isFinite(correction.getTime())||correction<=new Date()) fail(400,'Choose a future correction deadline.'); }
    if(status==='needs_correction' && new Date(a.correction_deadline||a.deadline)<=new Date() && !correction) fail(400,'The deadline has passed. Set a correction deadline.');
    await q('UPDATE assignments SET status=$1,reviewed_at=now(),reviewed_by=$2,correction_deadline=COALESCE($3,correction_deadline),version=version+1 WHERE id=$4',[status,req.user.id,correction,a.id],db);
    if(comment) await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,comment],db);
    await log(db,req.user.id,'execution_reviewed',a.id,{status,comment,correction});
  });
  res.json({ok:true});
});
app.post('/api/assignments/:id/reopen', async (req,res) => {
  requireAudit(req);
  const deadline = new Date(req.body.deadline), reason = str(req.body.reason||'',3000);
  if(!Number.isFinite(deadline.getTime())||deadline<=new Date()||!reason) fail(400,'Provide a future correction deadline and a reason.');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    await q("UPDATE assignments SET status='needs_correction',correction_deadline=$1,version=version+1 WHERE id=$2",[deadline,a.id],db);
    await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,'Reopened for correction: '+reason],db);
    await log(db,req.user.id,'execution_reopened',a.id,{deadline,reason});
  }); res.json({ok:true});
});
app.post('/api/assignments/:id/comments', async (req,res) => {
  const a = await accessAssignment(req.user,req.params.id);
  if(req.user.role==='Area Manager') fail(403,'Area Managers have viewing access only.');
  const body = str(req.body.body,3000); if(!body) fail(400,'Enter a comment.');
  await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,body]);
  res.status(201).json({ok:true});
});

// Direct-to-R2 staging uploads. Finalization decodes and sanitizes bytes into a
// separate private key so a reusable presigned PUT cannot alter accepted photos.
app.post('/api/photos/presign', async (req,res) => {
  if(!s3) fail(503,'Photo storage is not configured yet.');
  await rateLimit('upload:'+req.user.id,200);
  const kind = req.body.kind, assignmentId = req.body.assignmentId ? id(req.body.assignmentId) : null;
  const auditId = id(req.body.auditId), detail = req.body.detail===true;
  await accessAudit(req.user,auditId);
  if(kind==='memo') requireAudit(req);
  else if(kind==='execution') {
    if(!isStore(req.user)) fail(403,'Only store users can upload execution photos.');
    const a = await accessAssignment(req.user,assignmentId);
    if(a.audit_id!==auditId||!editable(a)) fail(409,'This submission is locked or does not match the RS.');
  } else fail(400,'Invalid attachment type.');
  const bytes = Number(req.body.bytes), max = detail?config.detailBytes:config.standardBytes;
  if(!Number.isInteger(bytes)||bytes<1||bytes>max) fail(400,'Photo exceeds the selected upload size limit.');
  const type = req.body.contentType;
  if(!['image/jpeg','image/webp','image/png'].includes(type)) fail(400,'Use JPEG, WebP or PNG images.');
  const photoId = uuid(), date = new Date(), prefix = date.getUTCFullYear()+'/'+String(date.getUTCMonth()+1).padStart(2,'0')+'/'+req.user.id+'/'+auditId+'/'+photoId;
  const staging = 'pending/'+prefix, final = 'photos/'+prefix+'.webp';
  await q('INSERT INTO photos(id,audit_id,assignment_id,user_id,kind,object_key,staging_key,filename,content_type,bytes,max_bytes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',[photoId,auditId,kind==='execution'?assignmentId:null,req.user.id,kind,final,staging,str(req.body.filename,150),type,bytes,max]);
  const url = await getSignedUrl(s3,new PutObjectCommand({Bucket:config.bucket,Key:staging,ContentType:type}),{expiresIn:300,signableHeaders:new Set(['content-type'])});
  res.json({id:photoId,url});
});
app.post('/api/photos/:id/complete', async (req,res) => {
  if(!s3) fail(503,'Photo storage is not configured.');
  await transaction(async db => {
    const p = (await q('SELECT * FROM photos WHERE id=$1 FOR UPDATE',[id(req.params.id)],db)).rows[0];
    if(!p||p.user_id!==req.user.id) fail(404,'Upload not found.');
    if(p.kind==='memo') requireAudit(req);
    else {
      if(!isStore(req.user)) fail(403,'Store access is required.');
      const a = await accessAssignment(req.user,p.assignment_id,db,true);
      if(!editable(a)) fail(409,'The deadline has passed or this submission is locked.');
    }
    if(p.state==='ready') return;
    if(Date.now()-new Date(p.created_at).getTime()>3600000) fail(410,'Upload expired. Select the photo again.');
    const object = await s3.send(new GetObjectCommand({Bucket:config.bucket,Key:p.staging_key}));
    if(!object.ContentLength||object.ContentLength>p.max_bytes||object.ContentLength!==p.bytes) { object.Body?.destroy(); fail(400,'Uploaded photo size does not match.'); }
    const input = Buffer.from(await object.Body.transformToByteArray());
    let output;
    try {
      const image = sharp(input,{limitInputPixels:25000000,animated:false,failOn:'error'});
      const metadata = await image.metadata();
      if(!['jpeg','webp','png'].includes(metadata.format)||metadata.pages>1) fail(400,'Unsupported image content.');
      output = await image.rotate().resize({width:p.max_bytes>config.standardBytes?2400:1600,height:p.max_bytes>config.standardBytes?2400:1600,fit:'inside',withoutEnlargement:true}).webp({quality:85}).toBuffer();
      if(output.length>p.max_bytes) output = await sharp(output).webp({quality:65}).toBuffer();
      if(output.length>p.max_bytes) fail(400,'Photo is still too large. Try standard compression again.');
    } catch(e) { if(e.status) throw e; fail(400,'Image could not be decoded. Choose a valid photo.'); }
    await s3.send(new PutObjectCommand({Bucket:config.bucket,Key:p.object_key,Body:output,ContentType:'image/webp',CacheControl:'private, max-age=300'}));
    await q("UPDATE photos SET state='ready',bytes=$1,content_type='image/webp' WHERE id=$2",[output.length,p.id],db);
    if(p.assignment_id) await q("UPDATE assignments SET status=CASE WHEN status='pending_review' THEN 'needs_correction' ELSE status END,version=version+1 WHERE id=$1",[p.assignment_id],db);
    await log(db,req.user.id,'photo_added',p.id,{kind:p.kind,assignment:p.assignment_id});
  });
  res.json({ok:true});
});
async function photoViewURLs(user, photoIds) {
  if(!s3) fail(503,'Photo storage is not configured.');
  const photos = (await q(`SELECT p.id,p.object_key FROM photos p WHERE p.id=ANY($1::uuid[]) AND p.state='ready'
    AND ($2::boolean OR EXISTS(SELECT 1 FROM assignments a JOIN user_stores us ON us.store_id=a.store_id
      WHERE us.user_id=$3 AND a.audit_id=p.audit_id AND (p.assignment_id IS NULL OR a.id=p.assignment_id)))`,[photoIds,isAudit(user),user.id])).rows;
  if(photos.length!==photoIds.length) fail(403,'One or more photos are unavailable or outside your assigned stores.');
  return Promise.all(photos.map(async p=>({id:p.id,url:await getSignedUrl(s3,new GetObjectCommand({Bucket:config.bucket,Key:p.object_key}),{expiresIn:300})})));
}
app.get('/api/photos/urls', async (req,res) => {
  const photoIds=[...new Set(String(req.query.ids||'').split(',').filter(Boolean))];
  if(!photoIds.length||photoIds.length>40) fail(400,'Request between 1 and 40 photos at a time.');
  photoIds.forEach(id);
  res.json({items:await photoViewURLs(req.user,photoIds)});
});
app.get('/api/photos/:id/view', async (req,res) => {
  const items=await photoViewURLs(req.user,[id(req.params.id)]);
  res.json({url:items[0].url});
});
app.delete('/api/photos/:id', async (req,res) => {
  await transaction(async db => {
    const p = (await q("SELECT * FROM photos WHERE id=$1 AND state='ready' FOR UPDATE",[id(req.params.id)],db)).rows[0];
    if(!p) fail(404,'Photo not found.');
    if(p.kind==='memo') fail(409,'Published memo attachments are preserved. Create a new RS for revised instructions.');
    if(!isStore(req.user)) fail(403,'Only store users can change execution photos.');
    const a = await accessAssignment(req.user,p.assignment_id,db,true);
    if(!editable(a)) fail(409,'Submission is locked. Ask RS Audit to reopen it.');
    await q('UPDATE photos SET removed=true WHERE id=$1',[p.id],db);
    await q("UPDATE assignments SET status=CASE WHEN status='pending_review' THEN 'needs_correction' ELSE status END,version=version+1 WHERE id=$1",[a.id],db);
    await log(db,req.user.id,'photo_removed',p.id,{assignment:a.id});
  }); res.json({ok:true});
});
async function cleanup() {
  let removed=0;
  if(s3) {
    const pending = (await q("SELECT * FROM photos WHERE state='pending' AND created_at<now()-interval '1 day' ORDER BY created_at LIMIT 100")).rows;
    for(const p of pending) {
      await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.staging_key}));
      await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.object_key}));
      await q("DELETE FROM photos WHERE id=$1 AND state='pending'",[p.id]); removed++;
    }
    const ready = (await q("SELECT id,staging_key FROM photos WHERE state='ready' AND staging_key<>'' AND created_at<now()-interval '1 hour' LIMIT 100")).rows;
    for(const p of ready) { await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.staging_key})); await q("UPDATE photos SET staging_key='' WHERE id=$1",[p.id]); }
  }
  await q('DELETE FROM sessions WHERE expires_at<now()');
  await q('DELETE FROM rate_limits WHERE expires_at<now()');
  return {removed};
}
app.post('/api/admin/cleanup',async(req,res)=>{requireAdmin(req);res.json(await cleanup());});
app.get('/api/maintenance',async(req,res)=>{
  const expected=process.env.CRON_SECRET;
  if(!expected||expected.length<32||!crypto.timingSafeEqual(Buffer.from(hash(req.get('authorization')||'')),Buffer.from(hash('Bearer '+expected)))) fail(403,'Maintenance authorization required.');
  res.json(await cleanup());
});

// All frontend styles and scripts are served from this file.
const CSS = `
[hidden]{display:none!important}.mobile-dismiss{display:none}.drawer-shade{display:none}@media(max-width:760px){.mobile-dismiss{display:block;position:absolute;right:8px;top:6px;border:0;background:transparent;color:white;font-size:26px;width:36px;height:36px}.shell:has(.sidebar.open) .drawer-shade{display:block;position:fixed;inset:0;border:0;background:#07172e77;z-index:19}}
:root{--navy:#10294c;--navy-dark:#0a1d38;--yellow:#ffcf35;--ink:#172e4d;--muted:#68778c;--line:#e1e7ef;--bg:#f4f6fa;--green:#167b59;--radius:16px;font-family:Inter,Segoe UI,Arial,sans-serif;color:var(--ink);background:var(--bg);font-synthesis:none}
*{box-sizing:border-box}body{margin:0}button,input,textarea,select{font:inherit}button,a,input,select,textarea{-webkit-tap-highlight-color:transparent}button,a{touch-action:manipulation}button{cursor:pointer}button:disabled{opacity:.55;cursor:wait}button:focus-visible,a:focus-visible{outline:3px solid #5a8de0;outline-offset:3px}a{color:inherit}h1,h2,h3,p{margin-top:0}h1{font-size:30px;letter-spacing:-1px;margin-bottom:8px}h2{font-size:21px;letter-spacing:-.4px}h3{font-size:16px}p{line-height:1.6}small,.muted{color:var(--muted)}small{font-size:12px}.eyebrow{text-transform:uppercase;letter-spacing:1.8px;font-size:11px;font-weight:800;color:var(--muted)}.shell{display:grid;grid-template-columns:245px 1fr;min-height:100dvh}.sidebar{background:var(--navy);color:white;position:fixed;inset:0 auto 0 0;width:245px;display:flex;flex-direction:column;padding:30px 20px;z-index:20}.brand{display:flex;gap:12px;align-items:center;text-decoration:none}.mark{width:43px;height:43px;border-radius:12px;background:var(--yellow);color:var(--navy);display:grid;place-items:center;font-weight:900;font-size:18px;flex-shrink:0}.brand strong{display:block;font-size:16px}.brand small{color:#a5b6cf;display:block;margin-top:4px;font-size:10px;letter-spacing:1.5px}.nav-label{color:#a4b6cf;margin:43px 14px 12px;font-size:10px;letter-spacing:1.8px}.nav{display:grid;gap:7px}.nav a{display:flex;align-items:center;gap:12px;text-decoration:none;color:#c3cfe1;padding:13px 15px;border-radius:10px;font-size:13px;font-weight:600}.nav a.active{background:var(--yellow);color:var(--navy)}.nav a:hover{background:#ffffff12}.nav a.active:hover{background:var(--yellow)}.nav svg{width:19px;height:19px}.side-bottom{margin-top:auto;border-top:1px solid #ffffff20;padding-top:20px}.avatar{display:grid;place-items:center;background:#e9eef5;color:var(--navy);width:36px;height:36px;border-radius:50%;font-size:12px;font-weight:800;flex-shrink:0}.user-row{display:flex;align-items:center;gap:10px}.user-row small{display:block;color:#a5b6cf;margin-top:4px;font-size:10px}.logout{margin-top:15px;color:#cad5e6;background:none;border:0;font-size:12px;padding:8px}.workspace{grid-column:2;min-width:0}.topbar{height:78px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 38px;gap:12px}.topbar small{font-size:12px}.top-right{display:flex;align-items:center;gap:16px}.online{font-size:11px;background:#eef8f2;color:#227352;padding:7px 10px;border-radius:20px}.dot{display:inline-block;width:6px;height:6px;background:#36a875;border-radius:50%;margin-right:6px}.main{padding:35px 38px 60px;max-width:1550px;margin:auto}.pagehead{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:27px}.pagehead p{color:var(--muted);margin:0;font-size:13px}.btn{border:1px solid var(--line);border-radius:9px;padding:11px 16px;background:#fff;color:var(--ink);font-size:12px;font-weight:700;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;text-decoration:none}.btn svg{width:16px;height:16px}.btn-primary{background:var(--navy);color:#fff;border-color:var(--navy)}.btn-yellow{background:var(--yellow);border-color:var(--yellow);color:var(--navy)}.btn-danger{color:#ac3347;border-color:#f0d6dc;background:#fff7f8}.btn-small{padding:7px 10px;min-height:34px;font-size:11px}.actions{display:flex;gap:9px;align-items:center;flex-wrap:wrap}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:17px;margin-bottom:27px}.stat{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:21px;position:relative}.stat small{display:block;margin-bottom:15px;font-size:12px}.stat strong{font-size:30px;letter-spacing:-1px}.stat .stat-icon{position:absolute;right:17px;top:17px;background:#f1f4f9;border-radius:10px;padding:9px;color:var(--navy)}.stat-icon svg{display:block;width:18px;height:18px}.stat .caption{font-size:10px;color:var(--muted);margin-top:9px}.stat.gold{border-top:3px solid var(--yellow)}.panel{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:24px;margin-bottom:22px}.panelhead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}.panelhead h2{margin:0;font-size:17px}.panelhead p{margin:6px 0 0;font-size:12px;color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}.task{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:22px;display:flex;flex-direction:column;gap:15px;transition:box-shadow .2s}.task:hover{box-shadow:0 8px 24px #10294c0a}.task h3{font-size:17px;margin:0;line-height:1.4}.task p{font-size:12px;color:var(--muted);margin:0;white-space:pre-line;overflow-wrap:anywhere}.task .desc{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;min-height:38px}.task .taskfoot{display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--line);padding-top:15px;margin-top:auto;font-size:11px}.taskfoot a{text-decoration:none;font-weight:800}.progress{height:5px;background:#edf1f6;border-radius:4px;overflow:hidden}.progress span{display:block;height:100%;background:var(--yellow)}.badge{font-size:10px;font-weight:700;padding:6px 9px;border-radius:6px;display:inline-block;background:#edf1f7;color:#52667e;white-space:nowrap}.badge.verified{background:#eaf6ef;color:#16734b}.badge.pending_review{background:#fff6d7;color:#8c6713}.badge.needs_correction,.badge.overdue{background:#fff0eb;color:#ab543c}.badge.pending{background:#fff6d7;color:#8c6713}.badge.approved{background:#eaf6ef;color:#16734b}.badge.rejected{background:#fbecef;color:#a73a50}.notice{border:1px solid #ead795;background:#fff9e5;border-radius:11px;padding:14px 17px;font-size:12px;line-height:1.7;margin-bottom:22px}.notice.info{background:#ecf2fb;border-color:#d1deef}.empty{padding:48px 20px;text-align:center}.empty .emptyicon{margin:0 auto 18px;background:#eff3f9;border-radius:18px;width:64px;height:64px;display:grid;place-items:center}.emptyicon svg{width:28px;height:28px;color:#7a90ad}.empty h3{margin-bottom:8px}.empty p{font-size:13px;color:var(--muted);max-width:420px;margin:0 auto 20px}.toolbar{display:flex;justify-content:space-between;gap:12px;margin-bottom:18px;flex-wrap:wrap}.search{max-width:340px;min-width:200px}.field{margin-bottom:17px}.field label{display:block;font-size:12px;font-weight:700;margin-bottom:8px}.field input,.field textarea,.field select,input.search{width:100%;border:1px solid #d9e1eb;border-radius:9px;padding:11px 12px;color:var(--ink);background:white;font-size:13px;min-height:43px;outline:none}.field input:focus,.field textarea:focus,.field select:focus,input.search:focus{border-color:#809cbe;box-shadow:0 0 0 3px #10294c0a}.field textarea{min-height:110px;resize:vertical}.field small{display:block;margin-top:6px;line-height:1.5}.field select[multiple]{min-height:150px}.field-row{display:grid;grid-template-columns:1fr 1fr;gap:16px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left;font-size:12px}th{background:#f7f9fc;color:#6b7a8e;font-size:10px;text-transform:uppercase;letter-spacing:.8px;padding:13px 14px;white-space:nowrap}td{padding:15px 14px;border-bottom:1px solid #edf0f5;vertical-align:middle}td strong{font-size:12px}td small{display:block;margin-top:5px}tr:last-child td{border-bottom:0}.code{font-family:Consolas,monospace;color:#5b6d85;font-size:12px}.pager{display:flex;align-items:center;justify-content:flex-end;gap:13px;margin-top:18px;font-size:11px;color:var(--muted)}.dropzone{border:2px dashed #cfd9e7;background:#f9fbfd;border-radius:13px;padding:35px 20px;text-align:center;margin-bottom:20px}.dropzone svg{width:32px;height:32px;color:#7b8faa;margin-bottom:10px}.dropzone p{font-size:12px;color:var(--muted);margin:10px 0 0}.file-label{cursor:pointer}.split{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(280px,1fr);gap:22px}.photos{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:12px}.photo{border:1px solid var(--line);border-radius:11px;overflow:hidden;background:#f6f8fb}.photo img{width:100%;height:145px;object-fit:cover;display:block;cursor:zoom-in}.photo div{padding:9px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:10px}.photo span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.photo button{background:none;border:0;color:#ad4354;font-size:11px;min-width:35px;min-height:32px}.comment{padding:15px 0;border-bottom:1px solid var(--line)}.comment p{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;margin:9px 0}.comment-head{display:flex;justify-content:space-between;font-size:11px;gap:10px}.timeline{padding:12px 0;border-bottom:1px solid var(--line);font-size:12px}.timeline small{display:block;margin-top:6px}.back{font-size:12px;color:var(--muted);display:inline-flex;align-items:center;gap:6px;text-decoration:none;margin-bottom:20px}.back svg{width:15px}.detail-title{white-space:pre-wrap;overflow-wrap:anywhere}.instructions{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;line-height:1.8}.modal-backdrop{position:fixed;inset:0;background:#07172e88;z-index:100;display:flex;align-items:center;justify-content:center;padding:24px;backdrop-filter:blur(4px)}.modal{background:#fff;border-radius:19px;max-width:620px;width:100%;max-height:90dvh;overflow:auto;padding:28px;box-shadow:0 20px 100px #06132640}.modal.wide{max-width:850px}.modalhead{display:flex;justify-content:space-between;gap:15px;align-items:center;margin-bottom:23px}.modalhead h2{margin:0}.close{border:0;background:#f0f3f8;border-radius:50%;font-size:22px;color:var(--muted);width:34px;height:34px}.modal img.full{max-width:100%;max-height:70dvh;object-fit:contain;display:block;margin:auto}.formerror{background:#fff0f2;color:#a52f48;border-radius:8px;padding:12px;font-size:12px;white-space:pre-line;margin-bottom:15px}.toast{position:fixed;bottom:26px;right:26px;background:var(--navy);color:#fff;box-shadow:0 8px 35px #10294c30;border-left:4px solid var(--yellow);padding:15px 20px;border-radius:10px;font-size:12px;z-index:200;max-width:90vw}.auth-page{min-height:100dvh;display:grid;grid-template-columns:1fr 1fr}.auth-story{background:var(--navy);color:#fff;padding:60px 65px;display:flex;flex-direction:column;position:relative;overflow:hidden}.auth-story:after{content:'';position:absolute;width:450px;height:450px;right:-180px;bottom:-220px;border:65px solid #ffffff06;border-radius:50%;pointer-events:none}.auth-copy{margin:auto 0;padding:55px 0}.auth-copy .eyebrow{color:var(--yellow);margin-bottom:22px}.auth-copy h1{font-size:51px;line-height:1.12;letter-spacing:-1.9px;max-width:480px}.auth-copy h1 em{font-style:normal;color:var(--yellow)}.auth-copy p{color:#afbed2;max-width:360px;font-size:14px;margin-top:24px}.auth-features{display:flex;gap:25px;margin-top:40px;flex-wrap:wrap}.auth-features div{border-left:2px solid var(--yellow);padding-left:12px;font-size:12px;color:#dbe4f0;line-height:1.6}.auth-footer{font-size:10px;color:#8fa3bf;letter-spacing:1px}.auth-form{padding:45px;display:flex;align-items:center;justify-content:center;background:#fff}.auth-inner{max-width:420px;width:100%}.auth-inner h2{font-size:29px;margin-bottom:10px}.auth-inner>.muted{font-size:13px;margin-bottom:27px}.auth-inner .btn{width:100%;font-size:13px}.auth-switch{font-size:12px;text-align:center;margin-top:22px;color:var(--muted)}.auth-switch a{font-weight:700;color:var(--navy)}.checklist{display:grid;gap:9px;font-size:12px;margin:15px 0}.checklist span{padding:9px 12px;border-radius:7px;background:#f0f4f9}.checkbox{display:flex;gap:9px;align-items:center;font-size:12px;margin:15px 0}.checkbox input{accent-color:var(--navy);width:17px;height:17px}.loading{padding:60px;text-align:center;color:var(--muted);font-size:13px}.spinner{display:inline-block;width:18px;height:18px;border:2px solid #d5dfec;border-top-color:var(--navy);border-radius:50%;animation:spin 1s linear infinite;margin-right:9px;vertical-align:middle}@keyframes spin{to{transform:rotate(360deg)}}.mobile-menu{display:none;background:none;border:0;padding:8px}.mobile-menu svg{width:23px;height:23px}.mobile-brand{display:none}.import-summary{display:flex;gap:16px;margin-bottom:18px;font-size:12px}.import-summary strong{font-size:22px;display:block;margin-bottom:4px}.step-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:15px}.offline{background:#fff0cc;color:#7a5b09;padding:10px;text-align:center;font-size:12px}.upload-row{padding:10px 0;font-size:12px;border-bottom:1px solid var(--line)}.upload-row progress{width:100%;height:7px;accent-color:var(--navy)}.upload-preview{display:flex;align-items:center;gap:14px;margin-bottom:18px}.upload-preview img{width:110px;height:100px;border-radius:10px;object-fit:cover}.store-checks{max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:9px;padding:10px}.store-checks label{display:flex;align-items:center;gap:9px;font-size:12px;padding:8px}.store-checks input{accent-color:var(--navy)}
@media(min-width:1500px){.main{padding-top:42px}}@media(max-width:1100px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.sidebar{width:210px;padding:25px 15px}.shell{grid-template-columns:210px 1fr}.main{padding:28px 24px}.topbar{padding:0 24px}.stats{gap:10px}.stat{padding:18px 14px}.stat .stat-icon{display:none}.auth-story{padding:45px}.auth-copy h1{font-size:42px}.split{grid-template-columns:1fr}}
@media(max-width:760px){.shell{display:block}.sidebar{transform:translateX(-100%);transition:transform .2s;width:245px}.sidebar.open{transform:translateX(0);box-shadow:15px 0 70px #10294c44}.workspace{width:100%}.topbar{height:65px;padding:0 17px}.topbar>.muted{display:none}.mobile-menu{display:block}.mobile-brand{display:block;font-size:13px;font-weight:800}.top-right{gap:8px}.top-right>.avatar{display:none}.top-right>small{display:none}.main{padding:25px 17px 45px}.pagehead{align-items:flex-start;gap:12px;margin-bottom:22px}.pagehead h1{font-size:25px}.pagehead p{font-size:12px}.pagehead>.actions{justify-content:flex-end}.pagehead .btn{padding:10px 12px;font-size:11px}.stats{grid-template-columns:1fr 1fr;gap:11px;margin-bottom:23px}.stat{padding:16px}.stat strong{font-size:27px}.stat small{margin-bottom:10px}.grid{grid-template-columns:1fr}.panel{padding:18px}.panelhead{align-items:flex-start}.panelhead h2{font-size:16px}.panelhead .actions{justify-content:flex-end}.auth-page{display:block}.auth-story{padding:25px}.auth-copy{padding:35px 0 15px}.auth-copy h1{font-size:34px;max-width:330px}.auth-copy p{margin-top:18px;font-size:12px}.auth-features,.auth-footer{display:none}.auth-form{padding:32px 24px}.auth-inner h2{font-size:25px}.auth-inner>.muted{margin-bottom:23px}.modal-backdrop{padding:12px}.modal{padding:22px;max-height:94dvh}.modalhead h2{font-size:19px}.field-row{grid-template-columns:1fr;gap:0}.photos{grid-template-columns:repeat(2,minmax(0,1fr))}.photo img{height:145px}.toolbar .search{max-width:none;flex:1}.toast{bottom:16px;right:16px}.online{font-size:10px}.task{padding:20px}}
`;

function frontend() {
  'use strict';
  const root = document.getElementById('app');
  const state = { user:null, health:null, stores:[], storageConfigured:false, csv:null, preview:null, route:'', page:1, renderGeneration:0 };
  let navigationController;
  const photoURLCache=new Map();
  const displayDate=new Intl.DateTimeFormat('en-PH',{timeZone:'Asia/Manila',month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'});
  const icons = {
    grid:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    clipboard:'<rect x="5" y="4" width="14" height="17" rx="2"/><rect x="9" y="2" width="6" height="4" rx="1"/><path d="m9 13 2 2 4-4"/>',
    store:'<path d="M3 10h18l-2-6H5l-2 6Zm1 0v10h16V10M9 20v-6h6v6M3 10c0 3 4 3 4 0 0 3 5 3 5 0 0 3 5 3 5 0 0 3 4 3 4 0"/>',
    users:'<circle cx="9" cy="8" r="3"/><path d="M3 21v-3a6 6 0 0 1 12 0v3M16 5a3 3 0 0 1 0 6m2 4a5 5 0 0 1 3 5"/>',
    clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    check:'<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
    plus:'<path d="M12 5v14M5 12h14"/>',
    upload:'<path d="M12 16V3m-5 5 5-5 5 5M4 15v5h16v-5"/>',
    arrow:'<path d="M5 12h14m-5-5 5 5-5 5"/>',
    back:'<path d="M19 12H5m5-5-5 5 5 5"/>',
    menu:'<path d="M4 6h16M4 12h16M4 18h16"/>',
    settings:'<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3"/><circle cx="15" cy="17" r="3"/>',
  };
  const icon = name => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(icons[name]||icons.clipboard)+'</svg>';
  const esc = value => String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const admin = () => state.user?.role==='Regional Manager';
  const auditor = () => admin()||state.user?.role==='RS Audit';
  const storeUser = () => ['Store Manager','Store Officer'].includes(state.user?.role);
  const date = value => displayDate.format(new Date(value));
  const labels = {not_submitted:'Not submitted',pending_review:'Pending review',needs_correction:'Needs correction',verified:'Executed / Verified'};
  const badge = (status,text) => '<span class="badge '+esc(status)+'">'+esc(text||labels[status]||status)+'</span>';
  const button = (text,action,cls='',ico='') => '<button class="btn '+cls+'" data-action="'+action+'">'+(ico?icon(ico):'')+text+'</button>';
  async function api(path,options={}) {
    const headers = {...options.headers};
    const signal=options.signal || (!options.method || options.method==='GET' ? navigationController?.signal : undefined);
    if(options.body && typeof options.body!=='string') { headers['Content-Type']='application/json'; options.body=JSON.stringify(options.body); }
    if(state.user?.csrf) headers['X-CSRF-Token']=state.user.csrf;
    const r = await fetch('/api'+path,{...options,headers,signal,credentials:'same-origin',cache:'no-store'});
    const body = await r.json().catch(()=>({error:'The server returned an unreadable response.'}));
    if(signal?.aborted)throw new DOMException('Navigation cancelled.','AbortError');
    if(!r.ok) { if(r.status===401 && state.user && !path.startsWith('/auth/')) {state.user=null;location.hash='#/login';} throw new Error(body.error||'Request failed.'); }
    return body;
  }
  function toast(text) { document.querySelector('.toast')?.remove(); const el=document.createElement('div');el.className='toast';el.setAttribute('role','status');el.textContent=text;document.body.append(el);setTimeout(()=>el.remove(),6000); }
  function errorIn(form,e) { let box=form.querySelector('.formerror');if(!box){box=document.createElement('div');box.className='formerror';box.setAttribute('role','alert');form.prepend(box);}box.textContent=e.message;box.scrollIntoView({block:'nearest'}); }
  function modal(title,content,wide=false) { closeModal(); const el=document.createElement('div');el.className='modal-backdrop';el.innerHTML='<section class="modal '+(wide?'wide':'')+'" role="dialog" aria-modal="true" aria-label="'+esc(title)+'"><div class="modalhead"><h2>'+esc(title)+'</h2><button class="close" data-action="close" aria-label="Close dialog">×</button></div>'+content+'</section>';document.body.append(el);el._previousFocus=document.activeElement;el.querySelector('input,textarea,select,button')?.focus(); }
  function closeModal() { const m=document.querySelector('.modal-backdrop');if(m){m._previousFocus?.focus();m.remove();} }
  function field(label,name,type='text',value='',extra='') { return '<div class="field"><label for="'+name+'">'+label+'</label><input id="'+name+'" name="'+name+'" type="'+type+'" value="'+esc(value)+'" '+extra+'></div>'; }
  function textarea(label,name,value='',extra='') {return '<div class="field"><label for="'+name+'">'+label+'</label><textarea id="'+name+'" name="'+name+'" '+extra+'>'+esc(value)+'</textarea></div>';}
  function select(label,name,values,current='',extra='') {return '<div class="field"><label for="'+name+'">'+label+'</label><select id="'+name+'" name="'+name+'" '+extra+'>'+values.map(v=>{const [value,text]=Array.isArray(v)?v:[v,v];return '<option value="'+esc(value)+'" '+(value===current?'selected':'')+'>'+esc(text)+'</option>';}).join('')+'</select></div>';}
  function empty(title,text,cta='') {return '<div class="empty"><div class="emptyicon">'+icon('clipboard')+'</div><h3>'+title+'</h3><p>'+text+'</p>'+cta+'</div>';}
  function pager(p,total,size=50,action='page') {return '<div class="pager">'+button('Previous',action+':'+(p-1),'btn-small')+'<span>Page '+p+' · '+total+' records</span>'+button('Next',action+':'+(p+1),'btn-small')+'</div>';}
  function setPagerLimits(p,total,size=50){document.querySelectorAll('[data-action="page:'+(p-1)+'"]').forEach(b=>b.disabled=p<=1);document.querySelectorAll('[data-action="page:'+(p+1)+'"]').forEach(b=>b.disabled=p*size>=total);}
  function head(title,description,actions=''){return '<div class="pagehead"><div><h1>'+title+'</h1><p>'+description+'</p></div><div class="actions">'+actions+'</div></div>';}
  function shell(content) {
    if(!state.user){authPage();return;}
    const nav=[['dashboard','grid','Overview'],['audits','clipboard',auditor()?'Retail standards':'My retail standards']];
    if(admin()) nav.push(['stores','store','Store directory'],['users','users','Account approvals'],['activity','clock','Activity log'],['settings','settings','Setup & maintenance']);
    const active=state.route.split('/')[0]||'dashboard';
    const main=document.getElementById('main');
    if(main){
      main.innerHTML=content;
      document.querySelectorAll('.nav a').forEach(link=>{
        const selected=link.getAttribute('href')==='#/'+active;
        link.classList.toggle('active',selected);
        if(selected)link.setAttribute('aria-current','page');else link.removeAttribute('aria-current');
      });
      const breadcrumb=document.querySelector('.topbar > small.muted');
      if(breadcrumb)breadcrumb.textContent='Retail operations / '+(nav.find(x=>x[0]===active)?.[2]||'Execution details');
      document.querySelector('.sidebar').classList.remove('open');
      state.visibleRoute=state.route;
      return;
    }
    root.innerHTML='<div class="shell"><aside class="sidebar"><a class="brand" href="#/dashboard"><span class="mark">PG</span><span><strong>RS Execution</strong><small>RETAIL STANDARDS</small></span></a><div class="nav-label">WORKSPACE</div><nav class="nav">'+nav.map(([path,ico,label])=>'<a href="#/'+path+'" class="'+(active===path?'active':'')+'">'+icon(ico)+label+'</a>').join('')+' </nav><div class="side-bottom"><div class="user-row"><span class="avatar">'+esc(state.user.name.split(' ').map(x=>x[0]).slice(0,2).join(''))+'</span><div><strong style="font-size:12px">'+esc(state.user.name)+'</strong><small>'+esc(state.user.role)+'</small></div></div><button class="logout" data-action="logout">Sign out →</button></div></aside><div class="workspace"><header class="topbar"><button class="mobile-menu" data-action="menu" aria-label="Toggle navigation">'+icon('menu')+'</button><span class="mobile-brand">PG RS Execution</span><small class="muted">Retail operations / '+esc(nav.find(x=>x[0]===active)?.[2]||'Execution details')+'</small><div class="top-right"><small class="muted">'+new Intl.DateTimeFormat('en-PH',{timeZone:'Asia/Manila',month:'short',day:'numeric',year:'numeric'}).format(new Date())+'</small><span class="online"><span class="dot"></span>Philippine time</span><button class="btn btn-small" id="install" hidden>Install app</button></div></header><div id="offline" class="offline" '+(navigator.onLine?'hidden':'')+'>You’re offline. Reconnect to load or save changes.</div><main class="main" id="main">'+content+'</main></div></div>';
    const dismiss=document.createElement('button');dismiss.className='mobile-dismiss';dismiss.dataset.action='menu';dismiss.setAttribute('aria-label','Close navigation');dismiss.textContent='×';document.querySelector('.sidebar').prepend(dismiss);
    const shade=document.createElement('button');shade.className='drawer-shade';shade.dataset.action='menu';shade.setAttribute('aria-label','Close navigation');document.querySelector('.shell').prepend(shade);
    state.visibleRoute=state.route;
    wireInstall();
  }
  function authPage(register=false) {
    const configured=state.health?.databaseConfigured;
    root.innerHTML='<div class="auth-page"><section class="auth-story"><a class="brand" href="#/login"><span class="mark">PG</span><span><strong>RS Execution</strong><small>RETAIL STANDARDS</small></span></a><div class="auth-copy"><div class="eyebrow">ONE STANDARD. EVERY STORE.</div><h1>Great execution<br>starts with<br><em>clear standards.</em></h1><p>Bring every instruction, store execution and review together in one place.</p><div class="auth-features"><div>Clear instructions<br>and deadlines</div><div>Photo evidence<br>from every store</div><div>Visibility across<br>your entire area</div></div></div><div class="auth-footer">PG RS EXECUTION · BUILT FOR YOUR DAILY OPERATIONS</div></section><section class="auth-form"><div class="auth-inner"><div class="eyebrow" style="margin-bottom:15px">'+(register?'JOIN YOUR TEAM':'WELCOME BACK')+'</div><h2>'+(register?'Request an account':'Sign in to your workspace')+'</h2><p class="muted">'+(register?'Your Regional Manager will approve your position and store access.':'Monitor standards. Capture execution. Keep stores aligned.')+'</p>'+
      (!configured?'<div class="notice"><strong>Your workspace is ready to connect.</strong><br>Configure the cloud database before creating accounts or signing in.</div><div class="checklist"><span>1. Connect Neon with DATABASE_URL</span><span>2. Set APP_ORIGIN to your website address</span><span>3. Set ADMIN_EMAIL and ADMIN_PASSWORD</span><span>4. Connect your private Cloudflare R2 bucket</span></div><p class="muted" style="font-size:12px">Setup details are included at the beginning of index.js. No sample accounts or records are created.</p>':
      '<form id="'+(register?'register':'login')+'">'+(register?field('Full name','name','text','','required maxlength="100" autocomplete="name"'):'')+field('Email address','email','email','','required autocomplete="email"')+field('Password','password','password','','required '+(register?'maxlength="72" ':'')+'autocomplete="'+(register?'new-password':'current-password')+'"')+(register?select('Requested position','role',['Store Manager','Store Officer','Area Manager','RS Audit'])+'<div id="registration-stores"><div class="field"><label for="store-search">Find your store</label><input id="store-search" placeholder="Search area, store ID or store name"></div><div id="store-picker"></div></div><p class="muted" style="font-size:11px">Store users select one store; Area Managers can select multiple stores.</p>':'')+'<button class="btn btn-yellow" type="submit">'+(register?'Request access':'Sign in')+icon('arrow')+'</button></form><div class="auth-switch">'+(register?'Already approved? <a href="#/login">Sign in</a>':'New to PG RS Execution? <a href="#/register">Request an account</a>')+'</div>')+'</div></section></div>';
    if(register&&configured) mountStorePicker(document.getElementById('store-picker'),[],'single').catch(e=>{if(e.name!=='AbortError'&&document.getElementById('register'))errorIn(document.getElementById('register'),e);});
  }
  async function fetchStores(search='') {let all=[],p=1;while(true){const rows=await api('/public/stores?search='+encodeURIComponent(search)+'&page='+p);all.push(...rows);if(rows.length<100)break;p++;}return all;}
  async function mountStorePicker(container,selected=[],mode='multiple',search='') {
    const rows=await fetchStores(search);
    if(!container.isConnected)return;
    if(container.id==='store-picker')mode=document.getElementById('role').value==='Area Manager'?'multiple':'single';
    container.innerHTML='<div class="store-checks">'+(rows.length?rows.map(s=>'<label><input type="'+(mode==='single'?'radio':'checkbox')+'" name="storeIds" value="'+s.id+'" '+(selected.includes(s.id)?'checked':'')+'><span><strong>'+esc(s.code)+'</strong> · '+esc(s.name)+'<br><small>'+esc(s.area)+'</small></span></label>').join(''):'<p class="muted">No matching active stores. Ask your admin to add or import stores.</p>')+'</div>';
  }
  async function dashboard(){
    const [stats,tasks]=await Promise.all([api('/dashboard'),api('/audits')]);
    if(state.route!=='dashboard')return;
    shell(head('Execution overview','A clear view of retail standards across your '+(auditor()?'stores.':'assigned stores.'),auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'')+
      (!state.storageConfigured?'<div class="notice"><strong>Photo storage needs connecting.</strong> '+(admin()?'Open Setup & maintenance to see the required configuration.':'Your admin needs to connect photo storage before pictures can be uploaded.')+'</div>':'')+
      '<div class="stats">'+[['Assigned executions',stats.total,'clipboard','Store assignments in your scope'],['Executed / Verified',stats.verified,'check','Reviewed and confirmed'],['Pending review',stats.pending,'clock','Waiting for RS Audit'],['Overdue',stats.overdue,'clock','Unverified past the deadline']].map(([label,count,ico,caption],i)=>'<div class="stat '+(i===1?'gold':'')+'"><small>'+label+'</small><span class="stat-icon">'+icon(ico)+'</span><strong>'+count+'</strong><div class="caption">'+caption+'</div></div>').join('')+'</div><div class="panelhead"><div><h2>Latest retail standards</h2><p>Instructions, deadlines and store progress</p></div><a class="btn btn-small" href="#/audits">View all '+icon('arrow')+'</a></div>'+taskCards(tasks.items));
  }
  function taskCards(items){return items.length?'<div class="grid">'+items.map(t=>{const pct=Math.round(t.verified_count/Math.max(1,t.store_count)*100);return '<article class="task"><div class="actions">'+badge(t.verified_count===t.store_count?'verified':new Date(t.deadline)<new Date()?'overdue':'pending_review',t.verified_count===t.store_count?'Completed':new Date(t.deadline)<new Date()?'Past original deadline':'In progress')+'</div><h3>'+esc(t.title)+'</h3><p class="desc">'+esc(t.instructions)+'</p><p>'+icon('clock').replace('<svg ','<svg style="width:13px;height:13px;vertical-align:middle;margin-right:4px" ')+' Due '+esc(date(t.deadline))+'</p><div><div style="display:flex;justify-content:space-between;font-size:11px;margin-bottom:9px"><span>'+t.verified_count+' / '+t.store_count+' stores verified</span><strong>'+pct+'%</strong></div><div class="progress"><span style="width:'+pct+'%"></span></div></div><div class="taskfoot"><span class="muted">'+esc(t.creator)+'</span><a href="#/audits/'+t.id+'">View standard →</a></div></article>';}).join('')+'</div>':'<div class="panel">'+empty('Your standards start here',auditor()?'Create your first retail standard and assign it to stores.':'Retail standards assigned to your store will appear here.',auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'')+'</div>';}
  async function audits(){const r=await api('/audits?page='+state.page);shell(head('Retail standards','Every instruction, deadline and execution in one place.',auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'')+taskCards(r.items)+pager(state.page,r.total,12));setPagerLimits(state.page,r.total,12);}
  function storeResults(r){
    return (r.items.length?'<div class="table-wrap"><table><thead><tr><th>Area</th><th>Store ID</th><th>Store name</th><th>Status</th><th></th></tr></thead><tbody>'+r.items.map(s=>'<tr><td>'+esc(s.area)+'</td><td class="code">'+esc(s.code)+'</td><td><strong>'+esc(s.name)+'</strong></td><td>'+badge(s.active?'approved':'rejected',s.active?'Active':'Inactive')+'</td><td>'+button('Manage','edit-store:'+s.id,'btn-small')+'</td></tr>').join('')+'</tbody></table></div>':empty('Add your store network','Import a CSV with Area, Store ID and Store Name, or add stores individually.',button('Import store list','import','btn-primary','upload')))+pager(state.page,r.total);
  }
  async function stores(){
    const search=state.storeSearch||'',r=await api('/admin/stores?page='+state.page+'&search='+encodeURIComponent(search));state.storeRows=r.items;
    const existingResults=document.getElementById('store-results');
    if(existingResults){
      existingResults.innerHTML=storeResults(r);
      document.getElementById('store-count').textContent=r.total+' stores · active and inactive';
      setPagerLimits(state.page,r.total);return;
    }
    shell(head('Store directory','Manage your areas and stores. Changes stay connected to their history.',button('Import stores','import','btn-yellow','upload')+button('Add store','add-store','btn-primary','plus'))+
      '<div class="panel"><div class="toolbar"><input class="search" id="directory-search" aria-label="Search stores" placeholder="Search area, store ID or store name" value="'+esc(search)+'"><span class="muted" id="store-count" style="font-size:12px;align-self:center">'+r.total+' stores · active and inactive</span></div><div id="store-results">'+storeResults(r)+'</div></div><div class="notice info"><strong>Built to change with your network.</strong> Store IDs match imports to existing records. Renaming a store preserves its history; deactivation keeps historical records available.</div>');setPagerLimits(state.page,r.total);
  }
  function importModal(){state.csv=null;state.preview=null;modal('Import your store list','<div class="step-label">STEP 1 OF 2 · SELECT & VALIDATE</div><p class="muted" style="font-size:13px">Upload a UTF-8 CSV using these three columns, in this order.</p><div class="table-wrap" style="margin-bottom:20px"><table><thead><tr><th>Area</th><th>Store ID</th><th>Store Name</th></tr></thead><tbody><tr><td>Metro Manila</td><td class="code">001</td><td>Example Store</td></tr></tbody></table></div><div class="dropzone">'+icon('upload')+'<br><label class="btn btn-primary file-label">Choose CSV file<input type="file" id="store-csv" accept=".csv,text/csv" hidden></label><p>Up to 2,000 stores · 1 MB maximum</p></div><p class="muted" style="font-size:12px">From Excel, choose <strong>Save As → CSV UTF-8</strong>. Format Store ID as text to preserve leading zeros.</p><div class="notice info" style="margin:0">Matching Store IDs update Area and Store Name. New IDs add stores. Existing inactive stores stay inactive. Stores missing from the file are kept.</div><div id="import-result"></div>',true);}
  async function importPreview(file){
    if(file.size>1024*1024)throw new Error('Choose a CSV smaller than 1 MB.');
    state.csv=await file.text();state.preview=await api('/admin/stores/import-preview',{method:'POST',body:{csv:state.csv}});
    const r=state.preview;modal('Review store import','<div class="step-label">STEP 2 OF 2 · REVIEW & IMPORT</div><div class="import-summary"><div><strong>'+r.added+'</strong>New stores</div><div><strong>'+r.updated+'</strong>Existing stores updated</div><div><strong>'+r.items.length+'</strong>Total rows</div></div><div class="table-wrap" style="max-height:350px"><table><thead><tr><th>Action</th><th>Area</th><th>Store ID</th><th>Store Name</th></tr></thead><tbody>'+r.items.map(s=>'<tr><td>'+badge(s.action==='Add'?'approved':'pending',s.action)+'</td><td>'+esc(s.area)+'</td><td class="code">'+esc(s.code)+'</td><td>'+esc(s.name)+(s.active?'':' <small>Remains inactive</small>')+'</td></tr>').join('')+'</tbody></table></div><div class="notice info" style="margin-top:18px">All rows will be saved together. No stores or historical records will be deleted.</div><div class="actions">'+button('Choose another file','import')+button('Import '+r.items.length+' stores','confirm-import','btn-yellow','check')+'</div>',true);
  }
  function storeModal(store){const s=store||{};modal(store?'Manage store':'Add a store','<form id="store-form" data-id="'+(s.id||'')+'">'+field('Area','area','text',s.area||'','required maxlength="100"')+field('Store ID','code','text',s.code||'','required maxlength="50"')+field('Store Name','name','text',s.name||'','required maxlength="150"')+(store?'<label class="checkbox"><input name="active" type="checkbox" '+(s.active?'checked':'')+'>Active — available for registration and new assignments</label><small class="muted">Deactivating this store locks execution changes and preserves its history.</small>':'')+'<div class="actions" style="margin-top:22px"><button type="submit" class="btn btn-primary">Save store</button>'+button('Cancel','close')+'</div></form>');}
  async function users(){const rows=await api('/admin/users?page='+state.page);state.userRows=rows;const total=rows[0]?.total||0;shell(head('Account approvals','Approve each person’s position and store access before they can sign in.')+'<div class="panel"><div class="panelhead"><h2>Team access</h2><span class="muted" style="font-size:12px">'+rows.filter(u=>u.status==='pending').length+' awaiting approval on this page</span></div>'+(rows.length?'<div class="table-wrap"><table><thead><tr><th>Member</th><th>Position</th><th>Stores</th><th>Status</th><th></th></tr></thead><tbody>'+rows.map(u=>'<tr><td><strong>'+esc(u.name)+'</strong><small>'+esc(u.email)+'</small></td><td>'+esc(u.role)+'</td><td>'+esc(u.stores.map(s=>s.code).join(', ')||'All stores / no store requested')+'</td><td>'+badge(u.status)+'</td><td>'+button('Review access','edit-user:'+u.id,'btn-small')+'</td></tr>').join('')+'</tbody></table></div>':empty('No account requests yet','New account requests will appear here.'))+pager(state.page,total)+'</div>');setPagerLimits(state.page,total);}
  async function userModal(userId){const u=state.userRows.find(u=>u.id===userId);modal('Review account access','<form id="user-form" data-id="'+u.id+'"><p><strong>'+esc(u.name)+'</strong><br><small>'+esc(u.email)+'</small></p>'+select('Approved position','role',['Store Manager','Store Officer','Area Manager','RS Audit','Regional Manager'],u.role)+select('Account status','status',[['pending','Awaiting approval'],['approved','Approved'],['rejected','Rejected / access suspended']],u.status)+'<div class="field"><label>Assigned stores</label><div id="user-store-picker"><span class="spinner"></span>Loading stores…</div><small>Store Managers and Store Officers: one store. Area Managers: multiple stores. RS Audit and Regional Manager: access across all stores.</small></div><button class="btn btn-primary" type="submit">Save access</button></form>');await mountStorePicker(document.getElementById('user-store-picker'),u.stores.map(s=>s.id));}
  async function newAudit(){modal('Create retail standard','<form id="audit-form">'+field('Retail standard title','title','text','','required maxlength="150" placeholder="e.g. Holiday display execution"')+textarea('Instructions','instructions','','required maxlength="12000" placeholder="Explain what stores need to execute and photograph."')+field('Deadline · Philippine time','deadline','datetime-local','','required')+'<label class="checkbox"><input type="checkbox" name="allStores" id="all-stores" checked>Assign to all currently active stores</label><div id="audit-store-picker" hidden></div><div class="notice info">You can attach memo pictures after creating this standard. New stores can be assigned later.</div><button type="submit" class="btn btn-yellow">Create retail standard</button></form>');}
  async function auditDetail(auditId){
    const r=await api('/audits/'+auditId+'?page='+state.page),a=r.audit;state.audit=r;
    shell('<a class="back" href="#/audits">'+icon('back')+'Retail standards</a>'+head(esc(a.title),'Deadline: '+esc(date(a.deadline))+' · Philippine time',auditor()?button('Assign stores','assign-stores','', 'store'):'')+'<div class="panel"><div class="eyebrow" style="margin-bottom:15px">EXECUTION INSTRUCTIONS</div><p class="instructions">'+esc(a.instructions)+'</p><div class="panelhead" style="margin-top:25px"><h3 style="margin:0">Memo attachments</h3>'+(auditor()?button('Attach memo pictures','upload-memo','btn-small','upload'):'')+'</div><div class="photos" id="memo-photos">'+(r.photos.length?photoCards(r.photos,false):'<p class="muted" style="font-size:12px">No memo pictures attached.</p>')+'</div></div><div class="panel"><div class="panelhead"><div><h2>Store execution</h2><p>Review progress and open each store’s shared submission</p></div></div><div class="table-wrap"><table><thead><tr><th>Store</th><th>Area</th><th>Status</th><th>Submission</th><th></th></tr></thead><tbody>'+r.assignments.map(s=>'<tr><td><strong>'+esc(s.store_name)+'</strong><small>'+esc(s.store_code)+'</small></td><td>'+esc(s.area)+'</td><td>'+badge(s.status)+(s.status!=='verified'&&new Date(s.correction_deadline||a.deadline)<new Date()?' '+badge('overdue','Overdue'):'')+'</td><td>'+esc(s.submitted_at?date(s.submitted_at):'Not yet submitted')+(s.correction_deadline?'<small>Correction due '+esc(date(s.correction_deadline))+'</small>':'')+'</td><td><a class="btn btn-small" href="#/assignments/'+s.id+'">Open '+icon('arrow')+'</a></td></tr>').join('')+'</tbody></table></div>'+pager(state.page,r.total)+'</div>');setPagerLimits(state.page,r.total);loadPhotos(r.photos);
  }
  function photoCards(photos,remove){return photos.map(p=>'<div class="photo" data-photo="'+p.id+'"><img data-photo-img="'+p.id+'" alt="'+esc(p.filename)+'" loading="lazy"><div><span>'+esc(p.filename)+'</span>'+(remove?'<button data-action="remove-photo:'+p.id+'" aria-label="Remove '+esc(p.filename)+'">Remove</button>':'')+'</div></div>').join('');}
  async function loadPhotos(photos){
    const signal=navigationController?.signal;
    const attach=(photo,url)=>document.querySelectorAll('[data-photo-img="'+photo.id+'"]').forEach(img=>{
      img.decoding='async';img.src=url;
      img.onclick=()=>modal(photo.filename,'<img class="full" alt="'+esc(photo.filename)+'" src="'+esc(url)+'">',true);
    });
    const missing=[];
    for(const photo of photos){
      const cached=photoURLCache.get(photo.id);
      if(cached&&cached.expires>Date.now())attach(photo,cached.url);else missing.push(photo);
    }
    let cursor=0;
    async function worker(){
      while(cursor<missing.length&&!signal?.aborted){
        const batch=missing.slice(cursor,cursor+40);cursor+=40;
        try{
          const response=await api('/photos/urls?ids='+batch.map(p=>p.id).join(','),{signal});
          const byId=new Map(response.items.map(p=>[p.id,p.url]));
          for(const photo of batch){const url=byId.get(photo.id);if(url){photoURLCache.set(photo.id,{url,expires:Date.now()+240000});attach(photo,url);}}
          while(photoURLCache.size>500)photoURLCache.delete(photoURLCache.keys().next().value);
        }catch(e){if(e.name==='AbortError')return;batch.forEach(p=>document.querySelector('[data-photo="'+p.id+'"]')?.setAttribute('title',e.message));}
      }
    }
    await Promise.all([worker(),worker()]);
  }
  async function assignmentDetail(assignmentId){
    const r=await api('/assignments/'+assignmentId+'?page='+state.page);state.assignment=r;const a=r.assignment;
    shell('<a class="back" href="#/audits/'+a.audit_id+'">'+icon('back')+esc(a.title)+'</a>'+head(esc(a.store_name),esc(a.area)+' · '+esc(a.store_code)+' · Shared store submission',badge(a.status))+
      '<div class="notice '+(r.canEdit?'info':'')+'"><strong>'+(r.canEdit?'Open for store updates':'Submission locked for editing')+'</strong> · '+(a.correction_deadline?'Correction deadline: ':'Deadline: ')+esc(date(a.correction_deadline||a.deadline))+' (Philippine time). '+(r.canEdit?'Changes to submitted photos require you to submit again.':'RS Audit can reopen this submission with a correction deadline.')+'</div><div class="split"><div><div class="panel"><div class="panelhead"><div><h2>Execution photos</h2><p>'+r.photos.length+' current photos · no fixed total photo limit</p></div>'+(r.canEdit?button('Add photos','upload-execution','btn-primary btn-small','plus'):'')+'</div>'+(r.photos.length?'<div class="photos">'+photoCards(r.photos,r.canEdit)+'</div>':empty('Show your store’s execution','Add clear photos of the completed retail standard.',r.canEdit?button('Select photos','upload-execution','btn-primary','upload'):''))+(r.canEdit?'<div class="actions" style="margin-top:20px">'+button('Submit for review','submit-execution','btn-yellow','check')+'</div>':'')+'</div>'+
      '<div class="panel"><div class="panelhead"><h2>Submission history</h2></div>'+(r.revisions.length?r.revisions.map(v=>'<div class="timeline"><div style="display:flex;justify-content:space-between;gap:10px"><strong>Version '+v.version+' · '+v.photo_count+' photos</strong>'+button('View','revision:'+v.version,'btn-small')+'</div><small>'+esc(v.name)+' · '+esc(date(v.created_at))+'</small></div>').join(''):'<p class="muted" style="font-size:12px">Submitted versions will be preserved here.</p>')+'</div></div><div>'+
      (auditor()?'<div class="panel"><h2>Audit review</h2><p class="muted" style="font-size:12px">Review the current submitted version. Corrections and prior photos stay in history.</p><div class="actions">'+(a.status==='pending_review'?button('Review submission','review','btn-primary','check'):'')+button('Reopen / extend','reopen')+'</div></div>':'')+
      '<div class="panel"><div class="panelhead"><h2>Discussion</h2><small>Store & RS Audit</small></div>'+(state.user.role!=='Area Manager'?'<form id="comment-form">'+textarea('Add a comment or reply','body','','required maxlength="3000" placeholder="Discuss execution or explain a correction…"')+'<button class="btn btn-primary btn-small" type="submit">Post comment</button></form>':'<p class="muted" style="font-size:12px">Viewing access for your assigned store.</p>')+(r.comments.length?r.comments.map(c=>'<div class="comment"><div class="comment-head"><strong>'+esc(c.name)+'</strong><small>'+esc(date(c.created_at))+'</small></div><small>'+esc(c.role)+'</small><p>'+esc(c.body)+'</p></div>').join(''):'<p class="muted" style="font-size:12px;margin-top:22px">No comments yet.</p>')+pager(state.page,r.comments.length===50?state.page*50+1:(state.page-1)*50+r.comments.length)+'</div></div></div>');setPagerLimits(state.page,r.comments.length===50?state.page*50+1:(state.page-1)*50+r.comments.length);loadPhotos(r.photos);
  }
  function reviewModal(reopen=false){modal(reopen?'Reopen submission':'Review store execution','<form id="'+(reopen?'reopen-form':'review-form')+'">'+(reopen?'':select('Review outcome','status',[['verified','Executed / Verified'],['needs_correction','Needs correction']]))+textarea(reopen?'Reason for reopening':'Review comment','comment','','maxlength="3000" '+(reopen?'required':''))+field((reopen?'New correction deadline':'Correction deadline (required if correcting after deadline)')+' · Philippine time','deadline','datetime-local','',reopen?'required':'')+'<button type="submit" class="btn btn-primary">'+(reopen?'Reopen for correction':'Save review')+'</button></form>');}
  async function activity(){const rows=await api('/admin/activity?page='+state.page);shell(head('Activity log','Account decisions, store changes and execution history.')+'<div class="panel">'+(rows.length?'<div class="table-wrap"><table><thead><tr><th>Activity</th><th>By</th><th>When · Philippine time</th><th>Details</th></tr></thead><tbody>'+rows.map(x=>'<tr><td>'+esc(x.action.replace(/_/g,' '))+'</td><td>'+esc(x.name||'System')+'</td><td>'+esc(date(x.created_at))+'</td><td><small style="max-width:300px;overflow-wrap:anywhere">'+esc(JSON.stringify(x.detail))+'</small></td></tr>').join('')+'</tbody></table></div>':empty('No recorded activity','Administrative actions will appear here.'))+pager(state.page,rows.length===50?state.page*50+1:(state.page-1)*50+rows.length)+'</div>');setPagerLimits(state.page,rows.length===50?state.page*50+1:(state.page-1)*50+rows.length);}
  async function settings(){const h=await api('/health');shell(head('Setup & maintenance','Cloud connections, private storage and workspace housekeeping.')+'<div class="panel"><h2>Connection status</h2><div class="checklist">'+[['Neon PostgreSQL',h.databaseConfigured],['Cloudflare R2',h.storageConfigured],['Application origin',h.originConfigured],['Admin bootstrap configuration',h.adminConfigured]].map(([n,ok])=>'<span>'+n+' '+badge(ok?'approved':'pending',ok?'Configured':'Needs setup')+'</span>').join('')+'</div><p class="muted" style="font-size:12px">Configured means environment settings are present. An actual upload verifies the storage connection.</p></div><div class="panel"><h2>Store import format</h2><p class="muted" style="font-size:13px">CSV UTF-8 with the columns <strong>Area, Store ID, Store Name</strong>. Matching Store IDs update records. Omitted stores are preserved.</p>'+button('Import store list','import','btn-yellow','upload')+'</div><div class="panel"><h2>Upload housekeeping</h2><p class="muted" style="font-size:13px">Remove abandoned uploads older than 24 hours and expired sessions. Submitted photo history is preserved.</p>'+button('Run cleanup','cleanup')+'</div><div class="notice">Before launch: configure database backups and your photo retention policy. Email password resets and automated maintenance scheduling still need to be connected.</div>');}
  const toUTC = value => value?new Date(value+':00+08:00').toISOString():null;
  let compressionPromise;
  function loadCompression(){
    if(window.imageCompression)return Promise.resolve(window.imageCompression);
    if(!compressionPromise)compressionPromise=new Promise((resolve,reject)=>{
      const script=document.createElement('script');script.src='/compression.js';
      script.onload=()=>resolve(window.imageCompression);
      script.onerror=()=>{compressionPromise=null;script.remove();reject(new Error('Could not load photo tools. Check your connection and retry.'));};
      document.head.append(script);
    });
    return compressionPromise;
  }
  async function showUpload(kind){
    loadCompression().catch(()=>{});
    const auditId=kind==='memo'?state.audit.audit.id:state.assignment.assignment.audit_id;
    modal(kind==='memo'?'Attach memo pictures':'Add execution photos','<p class="muted" style="font-size:13px">Photos are compressed on this device, previewed, then uploaded securely.</p><label class="checkbox"><input type="checkbox" id="detail-quality">Detail mode · up to 2400px / 2 MB per photo</label><div class="dropzone">'+icon('upload')+'<br><label class="btn btn-primary file-label">Choose pictures<input id="photo-files" type="file" accept="image/*" multiple hidden></label> <label class="btn file-label">Take a photo<input id="camera-file" type="file" accept="image/*" capture="environment" hidden></label><p>Standard mode: up to 1600px / 500 KB · aim for 200–300 KB</p></div><div id="upload-list" aria-live="polite"></div><div class="actions">'+button('Done','upload-done','btn-yellow')+'</div>');state.upload={kind,auditId,assignmentId:kind==='execution'?state.assignment.assignment.id:null,busy:false};
  }
  function previewImage(file){return new Promise(resolve=>{const url=URL.createObjectURL(file);modal('Check photo clarity','<div class="upload-preview"><img src="'+url+'" alt="Compressed photo preview"><div><strong>'+esc(file.name)+'</strong><p class="muted" style="font-size:12px">'+Math.round(file.size/1024)+' KB · Open the photo to inspect details.</p></div></div><img src="'+url+'" class="full" style="max-height:45dvh;margin-bottom:18px" alt="Photo detail preview"><div class="actions"><button class="btn btn-yellow" id="accept-photo">Upload this photo</button><button class="btn" id="skip-photo">Skip photo</button></div>',true);const finish=value=>{URL.revokeObjectURL(url);closeModal();resolve(value);};document.getElementById('accept-photo').onclick=()=>finish(true);document.getElementById('skip-photo').onclick=()=>finish(false);document.querySelector('.modal .close').onclick=()=>finish(false);});}
  async function uploadFiles(files,retry=false){
    if(state.upload?.busy)return;
    const context={kind:state.upload.kind,auditId:state.upload.auditId,assignmentId:state.upload.assignmentId};
    const detail=retry?state.upload.detail:document.getElementById('detail-quality').checked;
    state.upload.detail=detail;state.upload.busy=true;
    const failures=[];let completed=0;
    for(const input of files){
      const job=retry?input:{original:input};const original=job.original;
      try{
        if(!original.type.startsWith('image/'))throw new Error('Choose an image file.');
        if(original.size>25*1024*1024)throw new Error('Original photos must be smaller than 25 MB.');
        if(!job.file){
          toast('Compressing '+original.name+'…');
          const compressImage=await loadCompression();
          job.file=await compressImage(original,{maxSizeMB:detail?1.8:.29,maxWidthOrHeight:detail?2400:1600,useWebWorker:true,initialQuality:.8,fileType:'image/webp',preserveExif:false,libURL:location.origin+'/compression.js'});
        }
        const file=job.file;
        if(!job.approved){if(!await previewImage(file))continue;job.approved=true;}
        modal('Uploading photo','<p>'+esc(original.name)+'</p><progress id="upload-progress" max="100" value="0" style="width:100%"></progress><p class="muted" style="font-size:12px" id="upload-stage">Uploading directly to private storage…</p>');
        document.querySelector('.modal .close').disabled=true;
        if(!job.signed||(!job.uploaded&&job.signed.expires<Date.now())){
          job.signed=await api('/photos/presign',{method:'POST',body:{...context,bytes:file.size,contentType:file.type,filename:original.name,detail}});
          job.signed.expires=Date.now()+240000;job.uploaded=false;
        }
        if(!job.uploaded)await new Promise((resolve,reject)=>{
          const xhr=new XMLHttpRequest();xhr.open('PUT',job.signed.url);xhr.timeout=120000;xhr.setRequestHeader('Content-Type',file.type);
          xhr.upload.onprogress=e=>{if(e.lengthComputable)document.getElementById('upload-progress').value=e.loaded/e.total*100;};
          xhr.onload=()=>{
            if(xhr.status>=200&&xhr.status<300){job.uploaded=true;resolve();return;}
            const code=/<Code>([^<]+)<\/Code>/.exec(xhr.responseText||'')?.[1];
            reject(new Error('Storage rejected the upload (HTTP '+xhr.status+(code?' · '+code:'')+'). '+(xhr.status===403?'Ask your admin to check the R2 bucket permissions and signing credentials.':'Retry the photo; if it persists, contact your admin.')));
          };
          xhr.onerror=()=>reject(new Error(navigator.onLine?(auditor()?'The browser could not reach R2. Check bucket CORS allows '+location.origin+' with PUT and Content-Type, and verify your R2 credentials.':'Photo storage could not be reached. Retry, or ask your admin to check the storage connection.'):'You are offline. Reconnect and retry this photo.'));
          xhr.ontimeout=()=>reject(new Error('Upload timed out. Your photo is kept here so you can retry.'));
          xhr.send(file);
        });
        document.getElementById('upload-stage').textContent='Verifying and saving your photo…';
        await api('/photos/'+job.signed.id+'/complete',{method:'POST',body:{}});completed++;
      }catch(e){job.error=e.message;failures.push(job);}
    }
    state.upload.busy=false;state.upload.failed=failures;
    closeModal();await render();
    if(failures.length){
      modal('Some photos need another try','<p class="muted" style="font-size:13px">'+completed+' uploaded · '+failures.length+' failed. Failed photos are kept in this window for retry.</p><div class="formerror">'+failures.map(job=>'<strong>'+esc(job.original.name)+'</strong><br>'+esc(job.error)).join('<br><br>')+'</div><div class="actions">'+button('Retry failed photos','retry-uploads','btn-yellow','upload')+button('Close','upload-done')+'</div>');
    }else{state.upload=null;if(completed)toast(completed+' photo'+(completed===1?'':'s')+' uploaded successfully.');}
  }
  async function render(){
    const route=(location.hash.replace(/^#\/?/,'')||'dashboard');state.route=route;
    navigationController?.abort();
    navigationController=new AbortController();
    const generation=++state.renderGeneration;
    if(!state.user){authPage(route==='register');return;}
    try{
      if(!document.getElementById('main')||state.visibleRoute!==route)shell('<div class="panel"><div class="loading" role="status"><span class="spinner"></span>Loading '+esc(({dashboard:'overview',audits:'retail standards',stores:'store directory',users:'account approvals',activity:'activity log',settings:'settings',assignments:'execution details'})[route.split('/')[0]]||'your workspace')+'…</div></div>');
      document.getElementById('main')?.setAttribute('aria-busy','true');
      if(route==='dashboard')await dashboard();
      else if(route==='audits')await audits();
      else if(route.startsWith('audits/'))await auditDetail(route.split('/')[1]);
      else if(route.startsWith('assignments/'))await assignmentDetail(route.split('/')[1]);
      else if(admin()&&route==='stores')await stores();
      else if(admin()&&route==='users')await users();
      else if(admin()&&route==='activity')await activity();
      else if(admin()&&route==='settings')await settings();
      else {location.hash='#/dashboard';}
    }catch(e){if(e.name!=='AbortError'&&generation===state.renderGeneration)shell('<div class="panel">'+empty('Could not load this page',esc(e.message),button('Try again','refresh','btn-primary'))+'</div>');}
    finally{if(generation===state.renderGeneration)document.getElementById('main')?.removeAttribute('aria-busy');}
  }
  document.addEventListener('submit',async event=>{
    const form=event.target;if(!form.id)return;event.preventDefault();const submit=form.querySelector('[type="submit"]');if(submit?.disabled)return;if(submit)submit.disabled=true;
    try{
      const data=Object.fromEntries(new FormData(form));const storeIds=[...form.querySelectorAll('[name="storeIds"]:checked')].map(x=>x.value);
      if(form.id==='login'){await api('/auth/login',{method:'POST',body:data});await loadMe();if(location.hash==='#/dashboard')await render();else location.hash='#/dashboard';}
      else if(form.id==='register'){await api('/auth/register',{method:'POST',body:{...data,storeIds}});location.hash='#/login';toast('Account requested. Please wait for admin approval.');}
      else if(form.id==='store-form'){await api('/admin/stores'+(form.dataset.id?'/'+form.dataset.id:''),{method:form.dataset.id?'PATCH':'POST',body:{...data,active:form.elements.active?.checked??true}});closeModal();toast('Store saved.');await render();}
      else if(form.id==='user-form'){await api('/admin/users/'+form.dataset.id,{method:'PATCH',body:{...data,storeIds}});closeModal();toast('Account access updated.');await render();}
      else if(form.id==='audit-form'){const result=await api('/audits',{method:'POST',body:{...data,storeIds,allStores:form.elements.allStores.checked,deadline:toUTC(data.deadline)}});closeModal();location.hash='#/audits/'+result.id;toast('Retail standard created. You can now attach memo pictures.');}
      else if(form.id==='comment-form'){await api('/assignments/'+state.assignment.assignment.id+'/comments',{method:'POST',body:data});await render();toast('Comment posted.');}
      else if(form.id==='review-form'){await api('/assignments/'+state.assignment.assignment.id+'/review',{method:'POST',body:{status:data.status,comment:data.comment,correctionDeadline:toUTC(data.deadline),version:state.assignment.assignment.version}});closeModal();await render();toast('Review saved.');}
      else if(form.id==='reopen-form'){await api('/assignments/'+state.assignment.assignment.id+'/reopen',{method:'POST',body:{deadline:toUTC(data.deadline),reason:data.comment}});closeModal();await render();toast('Submission reopened.');}
      else if(form.id==='assign-form'){await api('/audits/'+state.audit.audit.id+'/assign',{method:'POST',body:{storeIds}});closeModal();await render();toast('Stores assigned.');}
    }catch(e){errorIn(form,e);}finally{if(submit)submit.disabled=false;}
  });
  document.addEventListener('click',async event=>{
    const target=event.target.closest('[data-action]');if(!target)return;const [action,value]=target.dataset.action.split(':');
    if(target.disabled)return;
    try{
      if(action==='close'){if(state.upload?.busy){toast('Finish or skip the current photo first.');return;}state.upload=null;closeModal();}
      else if(action==='menu')document.querySelector('.sidebar').classList.toggle('open');
      else if(action==='logout'){await api('/auth/logout',{method:'POST',body:{}});navigationController?.abort();photoURLCache.clear();state.user=null;location.hash='#/login';authPage();}
      else if(action==='refresh')await render();
      else if(action==='page'){state.page=Math.max(1,Number(value));await render();}
      else if(action==='import')importModal();
      else if(action==='add-store')storeModal();
      else if(action==='edit-store')storeModal(state.storeRows.find(s=>s.id===value));
      else if(action==='edit-user')await userModal(value);
      else if(action==='new-audit')await newAudit();
      else if(action==='confirm-import'){target.disabled=true;const r=await api('/admin/stores/import',{method:'POST',body:{csv:state.csv,digest:state.preview.digest}});closeModal();toast('Import complete: '+r.added+' added, '+r.updated+' updated.');await render();}
      else if(action==='assign-stores'){modal('Assign additional stores','<form id="assign-form"><p class="muted" style="font-size:12px">Existing assignments and deadlines remain. Select stores to add.</p><div id="assign-picker"></div><button type="submit" class="btn btn-primary" style="margin-top:18px">Assign selected stores</button></form>');await mountStorePicker(document.getElementById('assign-picker'));}
      else if(action==='upload-memo')await showUpload('memo');
      else if(action==='upload-execution')await showUpload('execution');
      else if(action==='upload-done'){if(!state.upload?.busy){state.upload=null;closeModal();await render();}}
      else if(action==='retry-uploads'){const failed=state.upload?.failed;if(failed?.length)await uploadFiles(failed,true);}
      else if(action==='remove-photo'){modal('Remove execution photo?','<p class="muted">The photo will be removed from the current submission. Previously submitted versions remain in history.</p>'+button('Remove photo','confirm-remove:'+value,'btn-danger'));}
      else if(action==='confirm-remove'){target.disabled=true;await api('/photos/'+value,{method:'DELETE'});closeModal();await render();toast('Photo removed. Submit the updated evidence for review.');}
      else if(action==='submit-execution'){target.disabled=true;await api('/assignments/'+state.assignment.assignment.id+'/submit',{method:'POST',body:{version:state.assignment.assignment.version}});await render();toast('Submitted to RS Audit for review.');}
      else if(action==='review')reviewModal();
      else if(action==='reopen')reviewModal(true);
      else if(action==='revision'){const r=await api('/assignments/'+state.assignment.assignment.id+'/revisions/'+value);modal('Submitted version '+r.version,'<p class="muted" style="font-size:12px">'+esc(r.name)+' · '+esc(date(r.created_at))+'</p><div class="photos">'+photoCards(r.photos,false)+'</div>',true);await loadPhotos(r.photos);}
      else if(action==='cleanup'){target.disabled=true;const r=await api('/admin/cleanup',{method:'POST',body:{}});toast('Cleanup complete. '+r.removed+' abandoned uploads removed.');}
    }catch(e){const parent=target.closest('.modal')||document.getElementById('main');errorIn(parent,e);}finally{if(target.isConnected)target.disabled=false;}
  });
  let searchTimer;
  document.addEventListener('input',event=>{
    if(event.target.id==='directory-search'){
      clearTimeout(searchTimer);navigationController?.abort();state.storeSearch=event.target.value;state.page=1;
      document.getElementById('store-count').textContent='Searching…';
      searchTimer=setTimeout(()=>render(),300);
    }
    if(event.target.id==='store-search'){const value=event.target.value.trim().toLowerCase();document.querySelectorAll('#store-picker .store-checks label').forEach(label=>{label.hidden=!label.textContent.toLowerCase().includes(value);});}
  });
  document.addEventListener('change',async event=>{
    try{
      if(event.target.id==='store-csv'&&event.target.files[0])await importPreview(event.target.files[0]);
      if(['photo-files','camera-file'].includes(event.target.id)&&event.target.files.length)await uploadFiles([...event.target.files]);
      if(event.target.id==='role'&&document.getElementById('register')){const role=event.target.value;document.getElementById('registration-stores').hidden=role==='RS Audit';document.querySelectorAll('#store-picker input').forEach(input=>{input.type=role==='Area Manager'?'checkbox':'radio';input.checked=false;});document.getElementById('store-search').value='';document.querySelectorAll('#store-picker label').forEach(label=>{label.hidden=false;});}
      if(event.target.id==='all-stores'){const container=document.getElementById('audit-store-picker');container.hidden=event.target.checked;if(!event.target.checked)await mountStorePicker(container);}
    }catch(e){errorIn(document.querySelector('.modal')||document.getElementById('register'),e);}
  });
  document.addEventListener('keydown',event=>{
    const m=document.querySelector('.modal');if(!m){if(event.key==='Escape')document.querySelector('.sidebar.open')?.classList.remove('open');return;}
    if(event.key==='Escape'&&!state.upload?.busy)closeModal();
    if(event.key==='Tab'){const focus=[...m.querySelectorAll('button:not(:disabled),input:not([hidden]),textarea,select,a[href]')].filter(e=>e.offsetParent!==null);if(!focus.length)return;const first=focus[0],last=focus.at(-1);if(event.shiftKey&&document.activeElement===first){event.preventDefault();last.focus();}else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first.focus();}}
  });
  let installPrompt;
  function wireInstall(){const b=document.getElementById('install');if(b&&installPrompt){b.hidden=false;b.onclick=async()=>{await installPrompt.prompt();installPrompt=null;b.hidden=true;};}}
  window.addEventListener('beforeinstallprompt',event=>{event.preventDefault();installPrompt=event;wireInstall();});
  window.addEventListener('online',()=>{const e=document.getElementById('offline');if(e)e.hidden=true;});
  window.addEventListener('offline',()=>{const e=document.getElementById('offline');if(e)e.hidden=false;});
  window.addEventListener('hashchange',()=>{if(state.upload?.busy){toast('An upload is in progress.');return;}clearTimeout(searchTimer);closeModal();state.page=1;render();});
  window.addEventListener('beforeunload',event=>{if(state.upload?.busy){event.preventDefault();event.returnValue='';}});
  async function loadMe(){const me=await api('/me');state.user=me.user;state.stores=me.stores;state.storageConfigured=me.storageConfigured;}
  async function init(){root.innerHTML='<div class="loading"><span class="spinner"></span>Opening PG RS Execution…</div>';try{state.health=await api('/health');if(state.health.databaseConfigured){try{await loadMe();}catch{state.user=null;}}await render();}catch(e){root.innerHTML='<div class="loading">'+esc(e.message)+'</div>';}if('serviceWorker'in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});}
  init();
}

const CLIENT = '('+frontend.toString()+')();';
const HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#10294c"><meta name="description" content="PG RS Execution — retail standards, store photo evidence and audit monitoring."><meta name="apple-mobile-web-app-capable" content="yes"><title>PG RS Execution</title><link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/png" href="/icon-192.png"><link rel="apple-touch-icon" href="/icon-192.png"><link rel="stylesheet" href="/styles.css"><script src="/app.js" defer></script></head><body><div id="app"></div><noscript>Enable JavaScript to use PG RS Execution.</noscript></body></html>';
const SW = `const CACHE='pg-rs-shell-v2';const SHELL=['/','/styles.css','/app.js','/icon-192.png','/icon-512.png'];self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL)));self.skipWaiting();});self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==self.location.origin||u.pathname.startsWith('/api/'))return;if(e.request.mode==='navigate'){e.respondWith(fetch(e.request).catch(()=>caches.match('/')));return;}if(SHELL.includes(u.pathname))e.respondWith(fetch(e.request).then(r=>{if(r.ok){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}return r;}).catch(()=>caches.match(e.request)));});`;
app.get('/',(req,res)=>res.type('html').set('Cache-Control','no-cache').send(HTML));
app.get('/styles.css',(req,res)=>res.type('css').set('Cache-Control','no-cache').send(CSS));
app.get('/app.js',(req,res)=>res.type('js').set('Cache-Control','no-cache').send(CLIENT));
app.get('/compression.js',(req,res)=>res.type('js').set('Cache-Control','public, max-age=86400').send(fs.readFileSync(require.resolve('browser-image-compression/dist/browser-image-compression.js'),'utf8')));
app.get('/sw.js',(req,res)=>res.type('js').set({'Cache-Control':'no-cache','Service-Worker-Allowed':'/'}).send(SW));
app.get('/manifest.webmanifest',(req,res)=>res.type('application/manifest+json').send({name:config.name,short_name:'PG RS',id:'/',start_url:'/',scope:'/',display:'standalone',background_color:'#f4f6fa',theme_color:'#10294c',description:'Retail standard execution and monitoring',icons:[{src:'/icon-192.png',sizes:'192x192',type:'image/png',purpose:'any'},{src:'/icon-512.png',sizes:'512x512',type:'image/png',purpose:'any maskable'}]}));
const iconCache = new Map();
app.get(['/icon-192.png','/icon-512.png'],async(req,res)=>{const size=req.path.includes('512')?512:192;if(!iconCache.has(size))iconCache.set(size,await sharp(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512"><rect width="512" height="512" fill="#10294c"/><rect x="108" y="108" width="296" height="296" rx="75" fill="#ffcf35"/><text x="256" y="292" text-anchor="middle" font-family="Arial,sans-serif" font-size="126" font-weight="900" fill="#10294c">PG</text></svg>')).resize(size,size).png().toBuffer());res.type('png').set('Cache-Control','public, max-age=86400').send(iconCache.get(size));});
app.use((req,res)=>res.status(404).json({error:'Page or endpoint not found.'}));
app.use((err,req,res,next)=>{
  if(res.headersSent)return next(err);
  const status=err.status|| (err.code==='23505'?409:err.code==='23503'?400:500);
  if(status>=500) console.error('Request failed:',req.method,req.path,err.code||err.name);
  res.status(status).json({error:status>=500?'The service is temporarily unavailable. Check cloud configuration and try again.':err.code==='23505'?'That Store ID or account already exists.':err.code==='23503'?'A referenced record is no longer available.':err.message});
});

module.exports=app;
if(require.main===module){
  if(process.argv.includes('--check')){
    new vm.Script(CLIENT,{filename:'embedded-frontend.js'});new vm.Script(SW,{filename:'embedded-service-worker.js'});
    for(const mod of ['express','pg','bcryptjs','sharp','browser-image-compression','@aws-sdk/client-s3','csv-parse/sync'])require.resolve(mod);
    const sample=parseStores('\uFEFFArea,Store ID,Store Name\r\nMetro Manila,001,"Example, Store"\r\n');
    if(sample[0].code!=='001'||sample[0].name!=='Example, Store')throw new Error('CSV validation failed.');
    console.log('Build passed: backend loaded, frontend and service worker compiled, dependencies resolved, CSV parser checked.');
    pool?.end();
  }else if(process.argv.includes('--init-db')){
    initDB().then(()=>{console.log('Database schema ready.');return pool.end();}).catch(e=>{console.error('Database initialization failed:',e.message);process.exitCode=1;pool?.end();});
  }else{
    const port=Number(process.env.PORT)||3000;app.listen(port,()=>console.log('PG RS Execution listening on http://localhost:'+port));
  }
}

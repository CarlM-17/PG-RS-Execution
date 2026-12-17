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
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand, ListObjectsV2Command } = require('@aws-sdk/client-s3');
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
const pool = config.database ? new Pool({ connectionString: config.database, max: 5, idleTimeoutMillis: 60000, connectionTimeoutMillis: 15000, allowExitOnIdle: true }) : null;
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
CREATE TABLE IF NOT EXISTS categories (
 id uuid PRIMARY KEY, name text NOT NULL, name_key text NOT NULL UNIQUE,
 created_at timestamptz NOT NULL DEFAULT now(), created_by uuid REFERENCES users(id));
CREATE TABLE IF NOT EXISTS departments (
 id uuid PRIMARY KEY, category_id uuid NOT NULL REFERENCES categories(id), name text NOT NULL, name_key text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), created_by uuid REFERENCES users(id), UNIQUE(category_id,name_key));
CREATE TABLE IF NOT EXISTS subdepartments (
 id uuid PRIMARY KEY, department_id uuid NOT NULL REFERENCES departments(id), name text NOT NULL, name_key text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(), created_by uuid REFERENCES users(id), UNIQUE(department_id,name_key));
CREATE TABLE IF NOT EXISTS audits (
 id uuid PRIMARY KEY, title text NOT NULL, instructions text NOT NULL, deadline timestamptz NOT NULL,
 created_by uuid NOT NULL REFERENCES users(id), created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE audits
 ADD COLUMN IF NOT EXISTS version integer NOT NULL DEFAULT 1,
 ADD COLUMN IF NOT EXISTS updated_at timestamptz,
 ADD COLUMN IF NOT EXISTS updated_by uuid REFERENCES users(id),
 ADD COLUMN IF NOT EXISTS deleted_at timestamptz,
 ADD COLUMN IF NOT EXISTS deleted_by uuid REFERENCES users(id),
 ADD COLUMN IF NOT EXISTS creation_key uuid,
 ADD COLUMN IF NOT EXISTS creation_payload text,
 ADD COLUMN IF NOT EXISTS content_hash text,
 ADD COLUMN IF NOT EXISTS category_id uuid REFERENCES categories(id),
 ADD COLUMN IF NOT EXISTS department_id uuid REFERENCES departments(id),
 ADD COLUMN IF NOT EXISTS subdepartment_id uuid REFERENCES subdepartments(id);
CREATE UNIQUE INDEX IF NOT EXISTS audits_creation_key ON audits(creation_key) WHERE creation_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS audits_live_content ON audits(content_hash) WHERE deleted_at IS NULL AND content_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS audits_live_deadline ON audits(deadline) WHERE deleted_at IS NULL;
CREATE TABLE IF NOT EXISTS assignments (
 id uuid PRIMARY KEY, audit_id uuid NOT NULL REFERENCES audits(id), store_id uuid NOT NULL REFERENCES stores(id),
 status text NOT NULL DEFAULT 'not_submitted' CHECK(status IN ('not_submitted','pending_review','needs_correction','verified')),
 correction_deadline timestamptz, version integer NOT NULL DEFAULT 0, submitted_at timestamptz,
 reviewed_at timestamptz, reviewed_by uuid REFERENCES users(id), submitted_late boolean NOT NULL DEFAULT false,
 exempt boolean NOT NULL DEFAULT false, awaiting_stock boolean NOT NULL DEFAULT false, UNIQUE(audit_id,store_id));
CREATE INDEX IF NOT EXISTS assignments_store ON assignments(store_id,audit_id);
ALTER TABLE assignments ADD COLUMN IF NOT EXISTS submitted_late boolean NOT NULL DEFAULT false;
ALTER TABLE assignments ADD COLUMN IF NOT EXISTS exempt boolean NOT NULL DEFAULT false;
ALTER TABLE assignments ADD COLUMN IF NOT EXISTS awaiting_stock boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS photos (
 id uuid PRIMARY KEY, audit_id uuid NOT NULL REFERENCES audits(id), assignment_id uuid REFERENCES assignments(id),
 user_id uuid NOT NULL REFERENCES users(id), kind text NOT NULL CHECK(kind IN ('memo','execution')),
 object_key text NOT NULL, staging_key text NOT NULL, state text NOT NULL DEFAULT 'pending' CHECK(state IN ('pending','ready')),
 filename text NOT NULL, content_type text NOT NULL, bytes integer NOT NULL, max_bytes integer NOT NULL,
 removed boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE photos ADD COLUMN IF NOT EXISTS thumb_key text;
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
CREATE TABLE IF NOT EXISTS comment_reads (
 user_id uuid NOT NULL REFERENCES users(id), assignment_id uuid NOT NULL REFERENCES assignments(id),
 last_read_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(user_id,assignment_id));
CREATE TABLE IF NOT EXISTS activity (
 id uuid PRIMARY KEY, user_id uuid REFERENCES users(id), action text NOT NULL, entity_id text,
 detail jsonb NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS activity_created ON activity(created_at DESC);
`;
// Persist the schema version so each new Vercel instance only checks readiness,
// instead of rerunning every CREATE TABLE/INDEX and taking the migration lock.
const SCHEMA_VERSION = 8;
let initPromise;
async function schemaReady(db = pool) {
  try {
    const result = await q('SELECT version FROM pg_rs_schema WHERE singleton=true', [], db);
    return result.rows[0]?.version >= SCHEMA_VERSION;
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
function requireReviewer(req) { if (req.user.role !== 'RS Audit') fail(403, 'Only RS Audit can review, verify or reopen execution submissions.'); }
function requireAuditEditor(req) { if (req.user.role !== 'RS Audit') fail(403, 'Only RS Audit can edit, delete or restore retail standards.'); }
async function accessAssignment(user, assignmentId, db = pool, lock = false) {
  if(lock){
    const parent=(await q('SELECT audit_id FROM assignments WHERE id=$1',[id(assignmentId)],db)).rows[0];
    if(!parent)fail(404,'Store assignment not found.');
    // Concurrent stores may write evidence together; an RS edit/delete waits
    // until their shared parent locks finish. Always lock parent before child.
    await accessAudit(user,parent.audit_id,db,'share');
  }
  const r = await q(`SELECT a.*,r.deadline,r.title,r.deleted_at AS rs_deleted_at,s.name AS store_name,s.code AS store_code,s.area,s.active
    FROM assignments a JOIN audits r ON r.id=a.audit_id JOIN stores s ON s.id=a.store_id WHERE a.id=$1 ${lock ? 'FOR UPDATE OF a' : ''}`, [id(assignmentId)], db);
  if (!r.rowCount) fail(404, 'Store assignment not found.');
  const a = r.rows[0];
  if (!isAudit(user)) {
    const allowed = await q('SELECT 1 FROM user_stores WHERE user_id=$1 AND store_id=$2', [user.id, a.store_id], db);
    if (!allowed.rowCount) fail(403, 'This store is outside your assignment.');
  }
  if(a.rs_deleted_at)fail(410,'This retail standard has been deleted by RS Audit.');
  return a;
}
// Stores may still submit after the deadline; late submissions are tagged, not blocked.
// Editing is locked only when the RS is gone/inactive or the submission is already verified.
function editable(a) { return !a.rs_deleted_at && a.active && a.status !== 'verified'; }
function isLate(a) { return Date.now() > new Date(a.correction_deadline || a.deadline).getTime(); }
function executionPhotosChanged(current,previous){
  if(!previous)return true;
  const signature=photos=>photos.map(p=>p.id).sort().join(',');
  return signature(current)!==signature(previous);
}
async function markExecutionPhotosChanged(assignmentId,db){
  await q(`UPDATE assignments a SET status=CASE
    WHEN a.status='pending_review' THEN 'needs_correction'
    WHEN a.status='needs_correction' AND a.submitted_at IS NOT NULL
      AND (a.reviewed_at IS NULL OR a.reviewed_at<a.submitted_at)
      AND (SELECT COALESCE(jsonb_agg(p.id::text ORDER BY p.id::text),'[]'::jsonb) FROM photos p
        WHERE p.assignment_id=a.id AND p.state='ready' AND NOT p.removed)
      = (SELECT COALESCE(jsonb_agg(v->>'id' ORDER BY v->>'id'),'[]'::jsonb)
        FROM jsonb_array_elements((SELECT r.photos FROM revisions r WHERE r.assignment_id=a.id ORDER BY r.version DESC LIMIT 1)) v)
      THEN 'pending_review' ELSE a.status END,version=version+1 WHERE a.id=$1`,[assignmentId],db);
}
async function accessAudit(user, auditId, db = pool, lock = false) {
  const r = await q('SELECT * FROM audits WHERE id=$1'+(lock==='share'?' FOR SHARE':lock?' FOR UPDATE':''), [id(auditId)], db);
  if (!r.rowCount) fail(404, 'RS instruction not found.');
  if (!isAudit(user)) {
    const a = await q('SELECT 1 FROM assignments a JOIN user_stores us ON us.store_id=a.store_id WHERE a.audit_id=$1 AND us.user_id=$2', [auditId, user.id], db);
    if (!a.rowCount) fail(403, 'This RS is outside your assignment.');
  }
  if(r.rows[0].deleted_at)fail(410,'This retail standard has been deleted by RS Audit.');
  return r.rows[0];
}
function auditContentHash(audit,storeIds){
  const normalized=value=>value.trim().replace(/\s+/g,' ');
  return hash(JSON.stringify({title:normalized(audit.title).toLowerCase(),instructions:normalized(audit.instructions),deadline:new Date(audit.deadline).toISOString(),category:audit.category_id||null,department:audit.department_id||null,subdepartment:audit.subdepartment_id||null,stores:[...storeIds].sort()}));
}
async function auditStoreIds(auditId,db){return (await q('SELECT store_id FROM assignments WHERE audit_id=$1 ORDER BY store_id',[auditId],db)).rows.map(row=>row.store_id);}
async function rejectDuplicateAudit(audit,stores,db,excludeId=null){
  const contentHash=auditContentHash(audit,stores);
  // Legacy records may not yet have a content hash. Compare those without
  // altering or deleting any existing RS, including pre-update duplicates.
  const candidates=await q(`SELECT r.id,r.title,r.instructions,r.deadline,r.category_id,r.department_id,r.subdepartment_id,
    ARRAY(SELECT a.store_id::text FROM assignments a WHERE a.audit_id=r.id ORDER BY a.store_id::text) AS stores
    FROM audits r WHERE r.deleted_at IS NULL AND ($1::uuid IS NULL OR r.id<>$1)
      AND r.deadline=$2 AND (r.content_hash=$3 OR r.content_hash IS NULL)`,[excludeId,audit.deadline,contentHash],db);
  const duplicate=candidates.rows.find(row=>auditContentHash(row,row.stores)===contentHash);
  if(duplicate){const e=new Error('A retail standard with the same title, instructions, deadline and assigned stores already exists. Open the existing RS instead.');e.status=409;e.existingAuditId=duplicate.id;throw e;}
  return contentHash;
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
// Category -> Department -> Sub-department taxonomy. name_key is the normalized
// (trimmed, collapsed, lower-cased) form used for uniqueness; name is displayed.
const normalizeName=value=>value.trim().replace(/\s+/g,' ').toLowerCase();
async function resolveTaxonomy(categoryId,departmentId,subdepartmentId,db=pool){
  const r=await q(`SELECT c.id AS category_id,d.id AS department_id,sd.id AS subdepartment_id,c.name AS category,d.name AS department,sd.name AS subdepartment
    FROM subdepartments sd JOIN departments d ON d.id=sd.department_id JOIN categories c ON c.id=d.category_id
    WHERE sd.id=$1 AND d.id=$2 AND c.id=$3`,[subdepartmentId,departmentId,categoryId],db);
  if(!r.rowCount) fail(400,'Choose a valid Category, Department and Sub-department.');
  return r.rows[0];
}
async function taxonomyTree(db=pool){
  const [cats,deps,subs]=await Promise.all([
    q('SELECT id,name FROM categories ORDER BY name',[],db),
    q('SELECT id,category_id,name FROM departments ORDER BY name',[],db),
    q('SELECT id,department_id,name FROM subdepartments ORDER BY name',[],db)]);
  const subByDep=new Map();
  for(const s of subs.rows){ if(!subByDep.has(s.department_id))subByDep.set(s.department_id,[]); subByDep.get(s.department_id).push({id:s.id,name:s.name}); }
  const depByCat=new Map();
  for(const d of deps.rows){ if(!depByCat.has(d.category_id))depByCat.set(d.category_id,[]); depByCat.get(d.category_id).push({id:d.id,name:d.name,subdepartments:subByDep.get(d.id)||[]}); }
  return {categories:cats.rows.map(c=>({id:c.id,name:c.name,departments:depByCat.get(c.id)||[]}))};
}
function parseTaxonomyCSV(csv){
  if(typeof csv!=='string'||Buffer.byteLength(csv)>1024*1024) fail(400,'Use a CSV file smaller than 1 MB.');
  let rows;
  try{ rows=parseCSV(csv,{bom:true,skip_empty_lines:true,trim:true,max_record_size:2000}); }
  catch{ fail(400,'CSV could not be read. Check quoting and use comma-separated UTF-8 CSV.'); }
  if(!rows.length||rows[0].length<3||rows[0].slice(0,3).map(x=>normalizeName(x)).join('|')!=='category|department name|sub-department name') fail(400,'Required columns, in order: Category, Department Name, Sub-Department Name.');
  if(rows.length<2||rows.length>5001) fail(400,'Import between 1 and 5,000 rows per file.');
  const errors=[],seen=new Set(),out=[];
  rows.slice(1).forEach((row,i)=>{
    const category=(row[0]||'').trim(),department=(row[1]||'').trim(),subdepartment=(row[2]||'').trim();
    if(!category||!department||!subdepartment) errors.push('Row '+(i+2)+': Category, Department and Sub-Department are all required.');
    else if(category.length>120||department.length>120||subdepartment.length>120) errors.push('Row '+(i+2)+': each name must be 120 characters or fewer.');
    else if(/[\x00-\x1f]/.test(category+department+subdepartment)) errors.push('Row '+(i+2)+': invalid control character.');
    else{ const k=normalizeName(category)+'|'+normalizeName(department)+'|'+normalizeName(subdepartment); if(!seen.has(k)){ seen.add(k); out.push({category,department,subdepartment}); } }
  });
  if(errors.length) fail(400,errors.slice(0,8).join('\n'));
  return out;
}
async function importTaxonomy(rows,db,userId){
  await q('SELECT pg_advisory_xact_lock(731285916)',[],db);
  const catMap=new Map();
  const uniqueCats=[...new Map(rows.map(r=>[normalizeName(r.category),r.category])).entries()].map(([key,name])=>({key,name}));
  await q(`INSERT INTO categories(id,name,name_key) SELECT gen_random_uuid(),v->>'name',v->>'key' FROM jsonb_array_elements($1::jsonb) v ON CONFLICT(name_key) DO NOTHING`,[JSON.stringify(uniqueCats)],db);
  (await q('SELECT id,name_key FROM categories WHERE name_key=ANY($1::text[])',[uniqueCats.map(c=>c.key)],db)).rows.forEach(r=>catMap.set(r.name_key,r.id));
  const depMap=new Map();
  const uniqueDeps=[...new Map(rows.map(r=>{const ck=normalizeName(r.category),dk=normalizeName(r.department);return [catMap.get(ck)+'|'+dk,{categoryId:catMap.get(ck),key:dk,name:r.department}];})).values()];
  await q(`INSERT INTO departments(id,category_id,name,name_key) SELECT gen_random_uuid(),(v->>'categoryId')::uuid,v->>'name',v->>'key' FROM jsonb_array_elements($1::jsonb) v ON CONFLICT(category_id,name_key) DO NOTHING`,[JSON.stringify(uniqueDeps)],db);
  (await q('SELECT id,category_id,name_key FROM departments WHERE category_id=ANY($1::uuid[])',[[...new Set(uniqueDeps.map(d=>d.categoryId))]],db)).rows.forEach(r=>depMap.set(r.category_id+'|'+r.name_key,r.id));
  const uniqueSubs=[...new Map(rows.map(r=>{const depId=depMap.get(catMap.get(normalizeName(r.category))+'|'+normalizeName(r.department)),sk=normalizeName(r.subdepartment);return [depId+'|'+sk,{departmentId:depId,key:sk,name:r.subdepartment}];})).values()];
  await q(`INSERT INTO subdepartments(id,department_id,name,name_key) SELECT gen_random_uuid(),(v->>'departmentId')::uuid,v->>'name',v->>'key' FROM jsonb_array_elements($1::jsonb) v ON CONFLICT(department_id,name_key) DO NOTHING`,[JSON.stringify(uniqueSubs)],db);
  const result={categories:uniqueCats.length,departments:uniqueDeps.length,subdepartments:uniqueSubs.length};
  await log(db,userId,'taxonomy_imported',null,result);
  return result;
}

app.get('/api/health', (req, res) => res.json({ app: config.name, databaseConfigured: !!pool, storageConfigured: storageReady,
  originConfigured: !!config.origin, adminConfigured: !!(config.adminEmail && config.adminPassword.length > 0),serverTime:Date.now() }));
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
  // all=1 returns every match in one request; paging remains for older open clients.
  const all = req.query.all === '1';
  res.json((await q('SELECT id,code,name,area FROM stores WHERE active AND (name ILIKE $1 OR code ILIKE $1 OR area ILIKE $1) ORDER BY area,code' + (all ? '' : ' LIMIT 100 OFFSET $2'), all ? ['%' + search + '%'] : ['%' + search + '%', (page(req) - 1) * 100])).rows);
});
app.post('/api/auth/register', async (req, res) => {
  await rateLimit('register:' + req.ip, 10);
  const name = str(req.body.name, 100), role = str(req.body.role, 50);
  if(typeof req.body.email!=='string') fail(400,'Enter a valid email address.');
  const email=req.body.email.trim().toLowerCase();
  const password = req.body.password;
  if (!name) fail(400, 'Enter your full name.');
  if (email.length>254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail(400, 'Enter a valid email address of 254 characters or fewer.');
  if (typeof password !== 'string' || password.length === 0) fail(400, 'Enter a password.');
  if (Buffer.byteLength(password) > 72) fail(400, 'Password must be 72 bytes or fewer.');
  if (typeof req.body.confirmPassword !== 'string' || req.body.confirmPassword.length === 0) fail(400, 'Re-enter your password in Confirm password.');
  if (password !== req.body.confirmPassword) fail(400, 'Passwords do not match. Please re-enter both passwords.');
  if (!config.roles.includes(role) || role === 'Regional Manager') fail(400, 'Choose a valid requested position.');
  const storeIds = Array.isArray(req.body.storeIds) ? [...new Set(req.body.storeIds.map(id))] : [];
  if (isStore({ role }) && storeIds.length !== 1) fail(400, 'Select exactly one store.');
  if (role === 'Area Manager' && !storeIds.length) fail(400, 'Select at least one store.');
  if (storeIds.length > 2000) fail(400, 'Too many stores selected.');
  const userId = uuid(), passwordHash = await bcrypt.hash(password, 12);
  await transaction(async db => {
    const valid = await q('SELECT id FROM stores WHERE id=ANY($1::uuid[]) AND active', [storeIds], db);
    if (valid.rowCount !== storeIds.length) fail(400, 'A selected store is no longer active.');
    const added = await q("INSERT INTO users(id,email,name,password_hash,role,status) VALUES($1,$2,$3,$4,$5,'pending') ON CONFLICT(email) DO NOTHING RETURNING id", [userId,email,name,passwordHash,role], db);
    if (!added.rowCount){
      const existing=await q('SELECT id FROM users WHERE email=$1',[email],db);
      if(existing.rowCount) fail(409,'An account already exists for '+email+'. Use another email, or ask your Regional Manager to find this address in Account approvals → All accounts.');
      fail(409,'The account was not saved. Ask your Regional Manager to check the database configuration, then try again.');
    }
    await q('INSERT INTO user_stores(user_id,store_id) SELECT $1::uuid,unnest($2::uuid[])', [userId,storeIds], db);
    await log(db, userId, 'account_requested', userId);
  });
  res.status(201).json({ email,message: 'Account request received. Your Regional Manager must approve access before you can sign in.' });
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
  res.json({ user, stores, storageConfigured: storageReady,serverTime:Date.now() });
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
  const status=String(req.query.status||'all');
  if(!['all','pending','approved','rejected'].includes(status)) fail(400,'Invalid account status filter.');
  const search='%'+str(String(req.query.search||''),254)+'%';
  const rowsPromise=q(`SELECT u.id,u.email,u.name,u.role,u.status,u.created_at,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('id',s.id,'code',s.code,'name',s.name)) FROM user_stores us JOIN stores s ON s.id=us.store_id WHERE us.user_id=u.id),'[]') AS stores,
    count(*) OVER()::int AS total FROM users u
    WHERE ($1='all' OR u.status=$1) AND (u.name ILIKE $2 OR u.email ILIKE $2)
    ORDER BY (status='pending') DESC,created_at DESC,id LIMIT 50 OFFSET $3`, [status,search,(page(req)-1)*50]);
  // Keep the original array response for older open clients during deployment.
  if(req.query.meta!=='1'){res.json((await rowsPromise).rows);return;}
  const [rows,counts]=await Promise.all([rowsPromise,q(`SELECT count(*)::int AS all_accounts,
    count(*) FILTER(WHERE status='pending')::int AS pending,
    count(*) FILTER(WHERE status='approved')::int AS approved,
    count(*) FILTER(WHERE status='rejected')::int AS rejected,
    count(*) FILTER(WHERE ($1='all' OR status=$1) AND (name ILIKE $2 OR email ILIKE $2))::int AS filtered
    FROM users`,[status,search])]);
  res.json({items:rows.rows,counts:counts.rows[0],total:counts.rows[0].filtered,page:page(req)});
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
    await q('INSERT INTO user_stores(user_id,store_id) SELECT $1::uuid,unnest($2::uuid[])',[userId,storeIds],db);
    if (old.role!==role || status!=='approved') await q('DELETE FROM sessions WHERE user_id=$1',[userId],db);
    await log(db,req.user.id,'user_access_updated',userId,{role,status,storeIds});
  });
  res.json({ok:true});
});
app.delete('/api/admin/users/:id', async (req, res) => {
  requireAdmin(req);
  const userId = id(req.params.id);
  if (userId===req.user.id) fail(400,'You cannot delete your own account.');
  await transaction(async db => {
    await q('SELECT pg_advisory_xact_lock(731285914)', [], db);
    const u = (await q('SELECT id,name,email,role,status FROM users WHERE id=$1 FOR UPDATE',[userId],db)).rows[0];
    if (!u) fail(404,'Account not found.');
    if (u.role==='Regional Manager' && u.status==='approved') {
      const admins = await q("SELECT 1 FROM users WHERE role='Regional Manager' AND status='approved'", [], db);
      if (admins.rowCount<=1) fail(400,'At least one approved Regional Manager is required.');
    }
    const dep = (await q(`SELECT
      (SELECT count(*) FROM audits WHERE created_by=$1)::int AS audits,
      (SELECT count(*) FROM photos WHERE user_id=$1)::int AS photos,
      (SELECT count(*) FROM comments WHERE user_id=$1)::int AS comments,
      (SELECT count(*) FROM revisions WHERE user_id=$1)::int AS revisions`,[userId],db)).rows[0];
    if (dep.audits||dep.photos||dep.comments||dep.revisions) fail(409,'This account has created retail standards or execution records, so it cannot be permanently deleted without losing that history. Reject the account instead to block sign-in.');
    // Clear the nullable references this account may still own, then delete it
    // (user_stores and sessions cascade on the users row delete).
    await q('UPDATE categories SET created_by=NULL WHERE created_by=$1',[userId],db);
    await q('UPDATE departments SET created_by=NULL WHERE created_by=$1',[userId],db);
    await q('UPDATE subdepartments SET created_by=NULL WHERE created_by=$1',[userId],db);
    await q('UPDATE audits SET updated_by=NULL WHERE updated_by=$1',[userId],db);
    await q('UPDATE audits SET deleted_by=NULL WHERE deleted_by=$1',[userId],db);
    await q('UPDATE assignments SET reviewed_by=NULL WHERE reviewed_by=$1',[userId],db);
    await q('UPDATE activity SET user_id=NULL WHERE user_id=$1',[userId],db);
    await q('DELETE FROM users WHERE id=$1',[userId],db);
    await log(db,req.user.id,'user_deleted',null,{name:u.name,email:u.email,role:u.role});
  });
  res.json({ok:true});
});
app.get('/api/admin/activity', async (req,res) => {
  requireAdmin(req);
  res.json((await q('SELECT a.*,u.name FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC LIMIT 50 OFFSET $1',[(page(req)-1)*50])).rows);
});

// Category / Department / Sub-department taxonomy for retail standards.
app.get('/api/taxonomy', async (req,res)=>{ res.json(await taxonomyTree()); });
app.post('/api/taxonomy/categories', async (req,res)=>{
  requireAudit(req);
  const name=str(req.body.name,120); if(!name) fail(400,'Enter a category name.');
  const r=await q('INSERT INTO categories(id,name,name_key,created_by) VALUES($1,$2,$3,$4) ON CONFLICT(name_key) DO UPDATE SET name=categories.name RETURNING id,name',[uuid(),name,normalizeName(name),req.user.id]);
  await log(pool,req.user.id,'category_added',r.rows[0].id,{name});
  res.status(201).json(r.rows[0]);
});
app.post('/api/taxonomy/departments', async (req,res)=>{
  requireAudit(req);
  const categoryId=id(req.body.categoryId),name=str(req.body.name,120); if(!name) fail(400,'Enter a department name.');
  if(!(await q('SELECT 1 FROM categories WHERE id=$1',[categoryId])).rowCount) fail(400,'Choose a valid category.');
  const r=await q('INSERT INTO departments(id,category_id,name,name_key,created_by) VALUES($1,$2,$3,$4,$5) ON CONFLICT(category_id,name_key) DO UPDATE SET name=departments.name RETURNING id,category_id,name',[uuid(),categoryId,name,normalizeName(name),req.user.id]);
  await log(pool,req.user.id,'department_added',r.rows[0].id,{name,categoryId});
  res.status(201).json(r.rows[0]);
});
app.post('/api/taxonomy/subdepartments', async (req,res)=>{
  requireAudit(req);
  const departmentId=id(req.body.departmentId),name=str(req.body.name,120); if(!name) fail(400,'Enter a sub-department name.');
  if(!(await q('SELECT 1 FROM departments WHERE id=$1',[departmentId])).rowCount) fail(400,'Choose a valid department.');
  const r=await q('INSERT INTO subdepartments(id,department_id,name,name_key,created_by) VALUES($1,$2,$3,$4,$5) ON CONFLICT(department_id,name_key) DO UPDATE SET name=subdepartments.name RETURNING id,department_id,name',[uuid(),departmentId,name,normalizeName(name),req.user.id]);
  await log(pool,req.user.id,'subdepartment_added',r.rows[0].id,{name,departmentId});
  res.status(201).json(r.rows[0]);
});
app.post('/api/taxonomy/import-preview', async (req,res)=>{
  requireAudit(req);
  const rows=parseTaxonomyCSV(req.body.csv);
  const cats=new Set(rows.map(r=>normalizeName(r.category)));
  const deps=new Set(rows.map(r=>normalizeName(r.category)+'|'+normalizeName(r.department)));
  res.json({rows:rows.slice(0,200),total:rows.length,categories:cats.size,departments:deps.size,subdepartments:rows.length,digest:hash(req.body.csv)});
});
app.post('/api/taxonomy/import', async (req,res)=>{
  requireAudit(req);
  const rows=parseTaxonomyCSV(req.body.csv);
  if(req.body.digest!==hash(req.body.csv)) fail(400,'Preview this file again before importing.');
  res.json(await transaction(db=>importTaxonomy(rows,db,req.user.id)));
});

// Retail Standard tasks and each store's shared execution workspace.
app.get('/api/dashboard', async (req,res) => {
  const scope = isAudit(req.user) ? 'TRUE' : 'a.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$1)';
  const params = isAudit(req.user) ? [] : [req.user.id];
  const r = await q(`SELECT count(*)::int AS total,count(DISTINCT a.store_id) FILTER(WHERE s.active)::int AS stores,count(*) FILTER(WHERE a.status='verified')::int AS verified,
    count(*) FILTER(WHERE a.status='pending_review')::int AS pending,
    count(*) FILTER(WHERE a.status<>'verified' AND NOT a.awaiting_stock AND COALESCE(a.correction_deadline,r.deadline)<now())::int AS overdue
    FROM assignments a JOIN audits r ON r.id=a.audit_id JOIN stores s ON s.id=a.store_id WHERE ${scope} AND r.deleted_at IS NULL`,params);
  res.json(r.rows[0]);
});
app.get('/api/audits', async (req,res) => {
  const deleted=req.query.deleted==='1';
  if(deleted)requireAuditEditor(req);
  const scoped = !isAudit(req.user), params = [req.user.id,(page(req)-1)*12];
  const r = await q(`SELECT r.*,u.name AS creator,c.name AS category,d.name AS department,sd.name AS subdepartment,count(a.id)::int AS store_count,
    (SELECT count(*)::int FROM photos pm WHERE pm.audit_id=r.id AND pm.kind='memo' AND pm.state='ready' AND NOT pm.removed) AS memo_count,
    (SELECT count(*)::int FROM comments cm JOIN assignments ca ON ca.id=cm.assignment_id LEFT JOIN comment_reads cr ON cr.assignment_id=ca.id AND cr.user_id=$1
       WHERE ca.audit_id=r.id AND cm.user_id<>$1 AND cm.created_at>COALESCE(cr.last_read_at,'epoch')${scoped?' AND ca.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$1)':''}) AS unread_comments,
    count(a.id) FILTER(WHERE a.status='verified')::int AS verified_count,
    count(a.id) FILTER(WHERE a.status='pending_review')::int AS pending_count,
    count(*) OVER()::int AS total FROM audits r JOIN users u ON u.id=r.created_by
    LEFT JOIN categories c ON c.id=r.category_id LEFT JOIN departments d ON d.id=r.department_id LEFT JOIN subdepartments sd ON sd.id=r.subdepartment_id
    JOIN assignments a ON a.audit_id=r.id ${scoped ? 'JOIN user_stores us ON us.store_id=a.store_id AND us.user_id=$1' : ''}
    WHERE r.deleted_at ${deleted?'IS NOT NULL':'IS NULL'} GROUP BY r.id,u.name,c.name,d.name,sd.name ORDER BY r.created_at DESC LIMIT 12 OFFSET $2`,params);
  res.json({items:r.rows,page:page(req),total:r.rows[0]?.total||0});
});
app.post('/api/audits', async (req,res) => {
  requireAudit(req);
  const title=str(req.body.title,150),instructions=str(req.body.instructions,12000),deadline=new Date(req.body.deadline);
  if(!title||!instructions||!Number.isFinite(deadline.getTime()))fail(400,'Provide a title, instructions and a valid deadline.');
  const categoryId=id(req.body.categoryId),departmentId=id(req.body.departmentId),subdepartmentId=id(req.body.subdepartmentId);
  const allStores=req.body.allStores===true;
  const targetIds=allStores?[]:[...new Set(Array.isArray(req.body.storeIds)?req.body.storeIds.map(id):[])].sort();
  const requestId=req.body.requestId?id(req.body.requestId):uuid();
  const payloadHash=hash(JSON.stringify({title,instructions,deadline:deadline.toISOString(),categoryId,departmentId,subdepartmentId,allStores,stores:targetIds}));
  const result=await transaction(async db=>{
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const existing=(await q('SELECT id,created_by,creation_payload,deleted_at FROM audits WHERE creation_key=$1',[requestId],db)).rows[0];
    if(existing){
      if(existing.created_by!==req.user.id||existing.creation_payload!==payloadHash)fail(409,'This creation request has already been used. Close the form and start a new retail standard.');
      if(existing.deleted_at)fail(409,'This RS was already created and then deleted. Restore it from Deleted RS, or start a new creation request.');
      return{id:existing.id,replayed:true};
    }
    if(deadline<=new Date())fail(400,'Choose a future deadline for the new retail standard.');
    const stores=(await q(allStores?'SELECT id FROM stores WHERE active':'SELECT id FROM stores WHERE active AND id=ANY($1::uuid[])',allStores?[]:[targetIds],db)).rows;
    if(!stores.length)fail(400,'Assign at least one active store.');
    if(!allStores&&stores.length!==targetIds.length)fail(400,'A selected store is inactive or no longer available.');
    await resolveTaxonomy(categoryId,departmentId,subdepartmentId,db);
    const contentHash=await rejectDuplicateAudit({title,instructions,deadline,category_id:categoryId,department_id:departmentId,subdepartment_id:subdepartmentId},stores.map(store=>store.id),db);
    const auditId=uuid();
    await q('INSERT INTO audits(id,title,instructions,deadline,created_by,creation_key,creation_payload,content_hash,category_id,department_id,subdepartment_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',[auditId,title,instructions,deadline,req.user.id,requestId,payloadHash,contentHash,categoryId,departmentId,subdepartmentId],db);
    await q(`INSERT INTO assignments(id,audit_id,store_id) SELECT (v->>'id')::uuid,$1,(v->>'store')::uuid FROM jsonb_array_elements($2::jsonb) v`,[auditId,JSON.stringify(stores.map(store=>({id:uuid(),store:store.id})))],db);
    await log(db,req.user.id,'rs_created',auditId,{title,stores:stores.length,deadline});
    return{id:auditId,replayed:false};
  });
  res.status(result.replayed?200:201).json(result);
});
app.patch('/api/audits/:id',async(req,res)=>{
  requireAuditEditor(req);
  const title=str(req.body.title,150),instructions=str(req.body.instructions,12000),deadline=new Date(req.body.deadline);
  if(!title||!instructions||!Number.isFinite(deadline.getTime()))fail(400,'Provide a title, instructions and a valid deadline.');
  const categoryId=id(req.body.categoryId),departmentId=id(req.body.departmentId),subdepartmentId=id(req.body.subdepartmentId);
  const removeMemoIds=[...new Set(Array.isArray(req.body.removeMemoIds)?req.body.removeMemoIds.map(id):[])];
  const result=await transaction(async db=>{
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const audit=await accessAudit(req.user,req.params.id,db,true);
    if(Number(req.body.version)!==audit.version)fail(409,'This RS changed while you were editing. Refresh and review the latest version before saving.');
    if(deadline.getTime()!==new Date(audit.deadline).getTime()&&deadline<=new Date())fail(400,'A changed deadline must be in the future.');
    await resolveTaxonomy(categoryId,departmentId,subdepartmentId,db);
    const storeIds=await auditStoreIds(audit.id,db);
    const edited={title,instructions,deadline,category_id:categoryId,department_id:departmentId,subdepartment_id:subdepartmentId};
    const contentHash=auditContentHash(edited,storeIds)===auditContentHash(audit,storeIds)?audit.content_hash:
      await rejectDuplicateAudit(edited,storeIds,db,audit.id);
    if(removeMemoIds.length){
      const memos=await q("SELECT id FROM photos WHERE audit_id=$1 AND kind='memo' AND state='ready' AND NOT removed AND id=ANY($2::uuid[])",[audit.id,removeMemoIds],db);
      if(memos.rowCount!==removeMemoIds.length)fail(409,'A selected memo is no longer available. Refresh the RS before editing its attachments.');
      await q('UPDATE photos SET removed=true WHERE id=ANY($1::uuid[])',[removeMemoIds],db);
    }
    await q('UPDATE audits SET title=$1,instructions=$2,deadline=$3,updated_at=now(),updated_by=$4,version=version+1,content_hash=$5,category_id=$6,department_id=$7,subdepartment_id=$8 WHERE id=$9',[title,instructions,deadline,req.user.id,contentHash,categoryId,departmentId,subdepartmentId,audit.id],db);
    await log(db,req.user.id,'rs_updated',audit.id,{before:{title:audit.title,instructions:audit.instructions,deadline:audit.deadline,version:audit.version},after:{title,instructions,deadline,version:audit.version+1},removedMemoIds:removeMemoIds});
    return{id:audit.id,version:audit.version+1};
  });res.json(result);
});
app.delete('/api/audits/:id',async(req,res)=>{
  requireAuditEditor(req);
  await transaction(async db=>{
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const audit=(await q('SELECT * FROM audits WHERE id=$1 FOR UPDATE',[id(req.params.id)],db)).rows[0];
    if(!audit)fail(404,'Retail standard not found.');
    if(audit.deleted_at)return;
    if(Number(req.body.version)!==audit.version)fail(409,'This RS changed. Refresh it before deleting.');
    await q('UPDATE audits SET deleted_at=now(),deleted_by=$1,version=version+1 WHERE id=$2',[req.user.id,audit.id],db);
    await log(db,req.user.id,'rs_deleted',audit.id,{title:audit.title,version:audit.version});
  });res.json({ok:true});
});
app.post('/api/audits/:id/restore',async(req,res)=>{
  requireAuditEditor(req);
  const result=await transaction(async db=>{
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const audit=(await q('SELECT * FROM audits WHERE id=$1 FOR UPDATE',[id(req.params.id)],db)).rows[0];
    if(!audit)fail(404,'Retail standard not found.');
    if(!audit.deleted_at)return{id:audit.id};
    const contentHash=await rejectDuplicateAudit(audit,await auditStoreIds(audit.id,db),db,audit.id);
    await q('UPDATE audits SET deleted_at=NULL,deleted_by=NULL,updated_at=now(),updated_by=$1,version=version+1,content_hash=$2 WHERE id=$3',[req.user.id,contentHash,audit.id],db);
    await log(db,req.user.id,'rs_restored',audit.id,{title:audit.title});return{id:audit.id};
  });res.json(result);
});
// Permanent, irreversible removal. Only an already soft-deleted RS can be purged, so
// deletion is always a two-step, deliberate action. Records go first (one transaction),
// then the stored photos are removed from R2 as a best-effort follow-up.
app.delete('/api/audits/:id/permanent',async(req,res)=>{
  requireAuditEditor(req);
  const keys=await transaction(async db=>{
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const audit=(await q('SELECT * FROM audits WHERE id=$1 FOR UPDATE',[id(req.params.id)],db)).rows[0];
    if(!audit)fail(404,'Retail standard not found.');
    if(!audit.deleted_at)fail(409,'Delete the retail standard first, then remove it permanently.');
    const photos=(await q('SELECT object_key,thumb_key,staging_key FROM photos WHERE audit_id=$1',[audit.id],db)).rows;
    await q('DELETE FROM comments WHERE assignment_id IN (SELECT id FROM assignments WHERE audit_id=$1)',[audit.id],db);
    await q('DELETE FROM revisions WHERE assignment_id IN (SELECT id FROM assignments WHERE audit_id=$1)',[audit.id],db);
    await q('DELETE FROM photos WHERE audit_id=$1',[audit.id],db);
    await q('DELETE FROM assignments WHERE audit_id=$1',[audit.id],db);
    await q('DELETE FROM audits WHERE id=$1',[audit.id],db);
    await log(db,req.user.id,'rs_purged',audit.id,{title:audit.title,photos:photos.length});
    return photos;
  });
  if(s3&&keys.length){
    const all=[...new Set(keys.flatMap(p=>[p.object_key,p.thumb_key,p.staging_key]).filter(Boolean))];
    for(const Key of all){ try{ await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key})); }catch(e){} }
  }
  res.json({ok:true});
});
app.get('/api/audits/:id', async (req,res) => {
  const audit = await accessAudit(req.user,req.params.id);
  const search = str(String(req.query.store||''),100).trim();
  const scoped = !isAudit(req.user);
  const params = [audit.id,req.user.id];
  let filter = '';
  if(search){ params.push('%'+search+'%'); filter = ' AND (s.name ILIKE $'+params.length+' OR s.code ILIKE $'+params.length+')'; }
  // Filter the store list by whether the store has sent a submission for review.
  const sfilter = str(String(req.query.filter||''),20);
  const statusClause = sfilter==='submitted' ? ' AND a.submitted_at IS NOT NULL' : sfilter==='unsubmitted' ? ' AND a.submitted_at IS NULL' : '';
  params.push((page(req)-1)*50);
  const [assignmentResult,photoResult] = await Promise.all([q(`SELECT a.*,s.name AS store_name,s.code AS store_code,s.area,count(*) OVER()::int AS total,
    (SELECT count(*)::int FROM comments cm LEFT JOIN comment_reads cr ON cr.assignment_id=a.id AND cr.user_id=$2
       WHERE cm.assignment_id=a.id AND cm.user_id<>$2 AND cm.created_at>COALESCE(cr.last_read_at,'epoch')) AS unread_comments
    FROM assignments a JOIN stores s ON s.id=a.store_id WHERE a.audit_id=$1
    ${scoped?'AND a.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$2)':''}${filter}${statusClause} ORDER BY s.area,s.code LIMIT 50 OFFSET $${params.length}`,params),
    q("SELECT id,filename FROM photos WHERE audit_id=$1 AND kind='memo' AND state='ready' AND NOT removed ORDER BY created_at",[audit.id])]);
  const assignments=assignmentResult.rows,photos=photoResult.rows;
  Object.assign(audit,(await q(`SELECT c.name AS category,d.name AS department,sd.name AS subdepartment,
    (SELECT count(*)::int FROM comments cm JOIN assignments ca ON ca.id=cm.assignment_id LEFT JOIN comment_reads cr ON cr.assignment_id=ca.id AND cr.user_id=$2
       WHERE ca.audit_id=$1 AND cm.user_id<>$2 AND cm.created_at>COALESCE(cr.last_read_at,'epoch')${scoped?' AND ca.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$2)':''}) AS unread_comments
    FROM audits r LEFT JOIN categories c ON c.id=r.category_id LEFT JOIN departments d ON d.id=r.department_id LEFT JOIN subdepartments sd ON sd.id=r.subdepartment_id WHERE r.id=$1`,[audit.id,req.user.id])).rows[0]);
  res.json({audit,assignments,photos,page:page(req),total:assignments[0]?.total||0});
});
// Stores under one RS that have unread comments for the current viewer, newest first.
// Powers the per-RS notification bell: each item opens that store's shared submission.
app.get('/api/audits/:id/comment-notifications', async (req,res) => {
  const audit = await accessAudit(req.user,req.params.id);
  const scoped = !isAudit(req.user);
  const r = await q(`SELECT a.id AS assignment_id,s.code AS store_code,s.name AS store_name,s.area,
      count(*)::int AS unread,max(cm.created_at) AS last_at,(array_agg(cm.body ORDER BY cm.created_at DESC))[1] AS preview
    FROM comments cm JOIN assignments a ON a.id=cm.assignment_id JOIN stores s ON s.id=a.store_id
    LEFT JOIN comment_reads cr ON cr.assignment_id=a.id AND cr.user_id=$2
    WHERE a.audit_id=$1 AND cm.user_id<>$2 AND cm.created_at>COALESCE(cr.last_read_at,'epoch')
      ${scoped?'AND a.store_id IN (SELECT store_id FROM user_stores WHERE user_id=$2)':''}
    GROUP BY a.id,s.code,s.name,s.area ORDER BY last_at DESC LIMIT 100`,[audit.id,req.user.id]);
  res.json({items:r.rows});
});
app.post('/api/audits/:id/assign', async (req,res) => {
  requireAudit(req);
  const storeIds = Array.isArray(req.body.storeIds)?[...new Set(req.body.storeIds.map(id))]:[];
  if (!storeIds.length) fail(400,'Select at least one store.');
  await transaction(async db => {
    await q('SELECT pg_advisory_xact_lock(731285915)',[],db);
    const audit=await accessAudit(req.user,req.params.id,db,true);
    const stores = await q('SELECT id FROM stores WHERE active AND id=ANY($1::uuid[])',[storeIds],db);
    if (stores.rowCount!==storeIds.length) fail(400,'Select active stores.');
    const previousStores=await auditStoreIds(audit.id,db),combined=[...new Set([...previousStores,...storeIds])];
    const contentHash=auditContentHash(audit,combined)===auditContentHash(audit,previousStores)?audit.content_hash:
      await rejectDuplicateAudit(audit,combined,db,audit.id);
    await q('INSERT INTO assignments(id,audit_id,store_id) SELECT gen_random_uuid(),$1::uuid,s FROM unnest($2::uuid[]) AS s ON CONFLICT(audit_id,store_id) DO NOTHING',[audit.id,stores.rows.map(s=>s.id)],db);
    await q('UPDATE audits SET content_hash=$1,version=version+1,updated_at=now(),updated_by=$2 WHERE id=$3',[contentHash,req.user.id,audit.id],db);
    await log(db,req.user.id,'rs_stores_assigned',req.params.id,{storeIds});
  });
  res.json({ok:true});
});
app.get('/api/assignments/:id', async (req,res) => {
  const assignment = await accessAssignment(req.user,req.params.id);
  const [photoResult,commentResult,revisionResult] = await Promise.all([
    q("SELECT id,filename,user_id,created_at FROM photos WHERE assignment_id=$1 AND state='ready' AND NOT removed ORDER BY created_at",[assignment.id]),
    q('SELECT c.*,u.name,u.role FROM comments c JOIN users u ON u.id=c.user_id WHERE assignment_id=$1 ORDER BY created_at DESC LIMIT 50 OFFSET $2',[assignment.id,(page(req)-1)*50]),
    q('SELECT r.id,r.version,r.created_at,u.name,jsonb_array_length(r.photos)::int AS photo_count,CASE WHEN row_number() OVER(ORDER BY r.version DESC)=1 THEN r.photos ELSE NULL END AS snapshot FROM revisions r JOIN users u ON u.id=r.user_id WHERE assignment_id=$1 ORDER BY version DESC LIMIT 30',[assignment.id]),
    // Opening the shared submission marks its discussion read for this user, so the
    // per-RS comment bell clears once every store with comments has been opened.
    q('INSERT INTO comment_reads(user_id,assignment_id,last_read_at) VALUES($1,$2,now()) ON CONFLICT(user_id,assignment_id) DO UPDATE SET last_read_at=now()',[req.user.id,assignment.id])]);
  const photos=photoResult.rows,comments=commentResult.rows;
  const photoChanges=executionPhotosChanged(photos,revisionResult.rows[0]?.snapshot);
  const revisions=revisionResult.rows.map(({snapshot,...revision})=>revision);
  const canEdit=isStore(req.user)&&editable(assignment);
  res.json({assignment,photos,comments,revisions,canEdit,photoChanges,canSubmit:canEdit&&photos.length>0&&photoChanges,canSubmitNote:canEdit&&photos.length===0,serverTime:Date.now()});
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
    const previous=(await q('SELECT photos FROM revisions WHERE assignment_id=$1 ORDER BY version DESC LIMIT 1',[a.id],db)).rows[0];
    if(previous&&!executionPhotosChanged(photos,previous.photos)) fail(409,'These photos have already been sent for review. Add, replace or remove a photo before submitting again.');
    await q('INSERT INTO revisions(id,assignment_id,version,user_id,photos) VALUES($1,$2,$3,$4,$5)',[uuid(),a.id,a.version+1,req.user.id,JSON.stringify(photos)],db);
    const late=!a.awaiting_stock&&isLate(a);
    await q("UPDATE assignments SET status='pending_review',submitted_at=now(),submitted_late=$2,exempt=false,awaiting_stock=false,version=version+1 WHERE id=$1",[a.id,late],db);
    await log(db,req.user.id,'execution_submitted',a.id,{version:a.version+1,photos:photos.length,late});
  });
  res.json({ok:true});
});
// Stores with nothing to execute (the standard does not apply to them) send a
// written remark instead of photos. These are never tagged late; RS Audit still
// reviews each one and can reopen it if the store does need to execute.
app.post('/api/assignments/:id/submit-note', async (req,res) => {
  if(!isStore(req.user)) fail(403,'Only store users can submit for review.');
  const note = str(req.body.note||'',3000);
  if(!note) fail(400,'Add a note explaining why this store has no execution to photograph.');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    if(!editable(a)) fail(409,'This submission is locked. Ask RS Audit to reopen it.');
    if(Number(req.body.version)!==a.version) fail(409,'Another user updated this submission. Refresh before submitting.');
    const photos = (await q("SELECT id FROM photos WHERE assignment_id=$1 AND state='ready' AND NOT removed",[a.id],db)).rows;
    if(photos.length) fail(409,'This store has execution photos. Submit them for review, or remove them to send a note instead.');
    await q('INSERT INTO revisions(id,assignment_id,version,user_id,photos) VALUES($1,$2,$3,$4,$5)',[uuid(),a.id,a.version+1,req.user.id,JSON.stringify([])],db);
    await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,'No execution to photograph — '+note],db);
    await q("UPDATE assignments SET status='pending_review',submitted_at=now(),submitted_late=false,exempt=true,version=version+1 WHERE id=$1",[a.id],db);
    await log(db,req.user.id,'execution_note_submitted',a.id,{version:a.version+1,note});
  });
  res.json({ok:true});
});
app.post('/api/assignments/:id/review', async (req,res) => {
  requireReviewer(req);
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
    await q('UPDATE assignments SET status=$1,reviewed_at=now(),reviewed_by=$2,correction_deadline=COALESCE($3,correction_deadline),awaiting_stock=false,version=version+1 WHERE id=$4',[status,req.user.id,correction,a.id],db);
    if(comment) await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,comment],db);
    await log(db,req.user.id,'execution_reviewed',a.id,{status,comment,correction});
  });
  res.json({ok:true});
});
app.post('/api/assignments/:id/reopen', async (req,res) => {
  requireReviewer(req);
  const deadline = new Date(req.body.deadline), reason = str(req.body.reason||'',3000);
  if(!Number.isFinite(deadline.getTime())||deadline<=new Date()||!reason) fail(400,'Provide a future correction deadline and a reason.');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    await q("UPDATE assignments SET status='needs_correction',correction_deadline=$1,reviewed_at=now(),reviewed_by=$2,awaiting_stock=false,version=version+1 WHERE id=$3",[deadline,req.user.id,a.id],db);
    await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,'Reopened for correction: '+reason],db);
    await log(db,req.user.id,'execution_reopened',a.id,{deadline,reason});
  }); res.json({ok:true});
});
// RS Audit tags a store "Pending" when the standard cannot be executed yet
// (e.g. the item is out of stock). The store may add or edit photos and submit
// any time stock arrives — no deadline, and the eventual submission is not late.
app.post('/api/assignments/:id/hold', async (req,res) => {
  requireReviewer(req);
  const reason = str(req.body.reason||'',3000);
  if(!reason) fail(400,'Add the reason or remark for tagging this store Pending (e.g. out of stock, no delivery yet).');
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    if(a.status==='verified') fail(409,'This store is already verified.');
    await q("UPDATE assignments SET awaiting_stock=true,submitted_late=false,reviewed_at=now(),reviewed_by=$2,version=version+1 WHERE id=$1",[a.id,req.user.id],db);
    await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,'Tagged Pending — awaiting stock: '+reason],db);
    await log(db,req.user.id,'execution_held',a.id,{reason});
  }); res.json({ok:true});
});
// Lift the Pending (out of stock) tag without changing the submission status.
app.post('/api/assignments/:id/unhold', async (req,res) => {
  requireReviewer(req);
  await transaction(async db => {
    const a = await accessAssignment(req.user,req.params.id,db,true);
    if(!a.awaiting_stock) return;
    await q("UPDATE assignments SET awaiting_stock=false,reviewed_at=now(),reviewed_by=$2,version=version+1 WHERE id=$1",[a.id,req.user.id],db);
    await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,'Pending (out of stock) tag removed.'],db);
    await log(db,req.user.id,'execution_unheld',a.id,{});
  }); res.json({ok:true});
});
app.post('/api/assignments/:id/comments', async (req,res) => {
  if(req.user.role==='Area Manager') fail(403,'Area Managers have viewing access only.');
  const body = str(req.body.body,3000); if(!body) fail(400,'Enter a comment.');
  await transaction(async db=>{const a=await accessAssignment(req.user,req.params.id,db,true);await q('INSERT INTO comments(id,assignment_id,user_id,body) VALUES($1,$2,$3,$4)',[uuid(),a.id,req.user.id,body],db);});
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
// Completion checks access, processes the image with no transaction open (so slow
// uploads cannot hold row locks or pool connections), then re-checks under locks.
async function checkUpload(user,photoId,db=pool,lock=false) {
  const parent=(await q('SELECT audit_id,kind FROM photos WHERE id=$1',[photoId],db)).rows[0];
  if(!parent)fail(404,'Upload not found.');
  await accessAudit(user,parent.audit_id,db,lock?(parent.kind==='memo'?true:'share'):false);
  const p = (await q('SELECT * FROM photos WHERE id=$1'+(lock?' FOR UPDATE':''),[photoId],db)).rows[0];
  if(!p||p.user_id!==user.id) fail(404,'Upload not found.');
  if(p.kind==='memo') requireAudit({user});
  else {
    if(!isStore(user)) fail(403,'Store access is required.');
    const a = await accessAssignment(user,p.assignment_id,db,lock);
    if(!editable(a)) fail(409,'The deadline has passed or this submission is locked.');
  }
  return p;
}
async function sanitizeUpload(p) {
  const object = await s3.send(new GetObjectCommand({Bucket:config.bucket,Key:p.staging_key}));
  if(!object.ContentLength||object.ContentLength>p.max_bytes||object.ContentLength!==p.bytes) { object.Body?.destroy(); fail(400,'Uploaded photo size does not match.'); }
  const input = Buffer.from(await object.Body.transformToByteArray());
  let output;
  try {
    const image = sharp(input,{limitInputPixels:25000000,animated:false,failOn:'error'});
    const metadata = await image.metadata();
    if(!['jpeg','webp','png'].includes(metadata.format)||metadata.pages>1) fail(400,'Unsupported image content.');
    const side=p.max_bytes>config.standardBytes?2400:1600;
    // Downscaling plus the device-side WebP pass soften fine detail (shelf labels, price tags).
    // A light sharpen restores clarity; clone() branches the pipeline so each encode starts clean.
    const pipeline=image.rotate().resize({width:side,height:side,fit:'inside',withoutEnlargement:true}).sharpen({sigma:0.7});
    output = await pipeline.clone().webp({quality:86}).toBuffer();
    if(output.length>p.max_bytes) output = await pipeline.clone().webp({quality:70}).toBuffer();
    if(output.length>p.max_bytes) fail(400,'Photo is still too large. Try standard compression again.');
  } catch(e) { if(e.status) throw e; fail(400,'Image could not be decoded. Choose a valid photo.'); }
  return output;
}
const thumbKeyFor = key => key.replace(/\.webp$/,'.thumb.webp');
// Removes an attempt's files unless the database accepted them. If that cannot be
// confirmed, the files are kept.
async function discardUpload(photoId,key) {
  try {
    const row=(await q('SELECT object_key FROM photos WHERE id=$1',[photoId])).rows[0];
    if(row?.object_key!==key) for(const Key of [key,thumbKeyFor(key)]) await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key}));
  } catch { console.error('Unused photo file could not be removed.'); }
}
app.post('/api/photos/:id/complete', async (req,res) => {
  if(!s3) fail(503,'Photo storage is not configured.');
  const photoId=id(req.params.id);
  const pending=await checkUpload(req.user,photoId);
  if(pending.state==='ready') return res.json({ok:true});
  if(Date.now()-new Date(pending.created_at).getTime()>3600000) fail(410,'Upload expired. Select the photo again.');
  const output=await sanitizeUpload(pending);
  // Photo grids load this small copy; the full photo loads only when opened.
  const thumb=await sharp(output).resize({width:560,height:560,fit:'inside',withoutEnlargement:true}).sharpen({sigma:0.6}).webp({quality:78}).toBuffer();
  // Each attempt writes its own key, so a late duplicate cannot overwrite an accepted photo.
  const key=pending.object_key.replace(/\.webp$/,'-'+crypto.randomBytes(8).toString('hex')+'.webp');
  const thumbKey=thumbKeyFor(key);
  let accepted;
  try {
    await s3.send(new PutObjectCommand({Bucket:config.bucket,Key:key,Body:output,ContentType:'image/webp',CacheControl:'private, max-age=300'}));
    await s3.send(new PutObjectCommand({Bucket:config.bucket,Key:thumbKey,Body:thumb,ContentType:'image/webp',CacheControl:'private, max-age=300'}));
    accepted = await transaction(async db => {
      const p=await checkUpload(req.user,photoId,db,true);
      if(p.state==='ready') return false;
      await q("UPDATE photos SET state='ready',object_key=$1,bytes=$2,thumb_key=$3,content_type='image/webp' WHERE id=$4",[key,output.length,thumbKey,p.id],db);
      if(p.assignment_id) await markExecutionPhotosChanged(p.assignment_id,db);
      else await q('UPDATE audits SET version=version+1,updated_at=now(),updated_by=$1 WHERE id=$2',[req.user.id,p.audit_id],db);
      await log(db,req.user.id,'photo_added',p.id,{kind:p.kind,assignment:p.assignment_id});
      return true;
    });
  } catch(e) { await discardUpload(photoId,key); throw e; }
  if(!accepted) await discardUpload(photoId,key);
  res.json({ok:true});
});
// Sign photo links against a shared time window so the same photo yields a
// byte-identical URL to every request within that window; the browser can then
// reuse its cached copy across reloads instead of fetching it again. The
// trade-off is that a leaked link stays valid for up to PHOTO_URL_TTL seconds
// (30 min) instead of 5. ResponseCacheControl tells the browser how long to
// keep the image, matched to the window so it refetches when the URL rotates.
const PHOTO_URL_WINDOW = 900, PHOTO_URL_TTL = 1800;
function signPhoto(Key) {
  const windowMs = PHOTO_URL_WINDOW * 1000, windowStart = Math.floor(Date.now() / windowMs) * windowMs;
  return getSignedUrl(s3, new GetObjectCommand({ Bucket: config.bucket, Key, ResponseCacheControl: 'private, max-age=' + PHOTO_URL_WINDOW }),
    { expiresIn: PHOTO_URL_TTL, signingDate: new Date(windowStart) });
}
async function photoViewURLs(user, photoIds) {
  if(!s3) fail(503,'Photo storage is not configured.');
  const photos = (await q(`SELECT p.id,p.object_key,p.thumb_key FROM photos p JOIN audits r ON r.id=p.audit_id WHERE r.deleted_at IS NULL AND p.id=ANY($1::uuid[]) AND p.state='ready'
    AND ($2::boolean OR EXISTS(SELECT 1 FROM assignments a JOIN user_stores us ON us.store_id=a.store_id
      WHERE us.user_id=$3 AND a.audit_id=p.audit_id AND (p.assignment_id IS NULL OR a.id=p.assignment_id)))`,[photoIds,isAudit(user),user.id])).rows;
  if(photos.length!==photoIds.length) fail(403,'One or more photos are unavailable or outside your assigned stores.');
  const sign=signPhoto;
  // Photos saved before thumbnails existed fall back to the full image.
  return Promise.all(photos.map(async p=>{const url=await sign(p.object_key);return{id:p.id,url,thumbUrl:p.thumb_key?await sign(p.thumb_key):url};}));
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
    const parent=(await q('SELECT audit_id FROM photos WHERE id=$1',[id(req.params.id)],db)).rows[0];
    if(!parent)fail(404,'Photo not found.');
    await accessAudit(req.user,parent.audit_id,db,'share');
    const p = (await q("SELECT * FROM photos WHERE id=$1 AND state='ready' FOR UPDATE",[id(req.params.id)],db)).rows[0];
    if(!p) fail(404,'Photo not found.');
    if(p.kind==='memo') fail(409,'Published memo attachments are preserved. Create a new RS for revised instructions.');
    if(!isStore(req.user)) fail(403,'Only store users can change execution photos.');
    const a = await accessAssignment(req.user,p.assignment_id,db,true);
    if(!editable(a)) fail(409,'Submission is locked. Ask RS Audit to reopen it.');
    await q('UPDATE photos SET removed=true WHERE id=$1',[p.id],db);
    await markExecutionPhotosChanged(a.id,db);
    await log(db,req.user.id,'photo_removed',p.id,{assignment:a.id});
  }); res.json({ok:true});
});
// Removes files left by completion attempts that stopped before saving.
async function removeStrayUploads(p,keep=[]) {
  try {
    const prefix=p.object_key.replace(/(-[0-9a-f]{16})?\.webp$/,'-');
    const found=await s3.send(new ListObjectsV2Command({Bucket:config.bucket,Prefix:prefix}));
    for(const item of found.Contents||[]) if(!keep.includes(item.Key)) await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:item.Key}));
  } catch { console.error('Stray photo files could not be checked.'); }
}
async function cleanup() {
  let removed=0;
  if(s3) {
    const pending = (await q("SELECT * FROM photos WHERE state='pending' AND created_at<now()-interval '1 day' ORDER BY created_at LIMIT 100")).rows;
    for(const p of pending) {
      await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.staging_key}));
      await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.object_key}));
      await removeStrayUploads(p);
      await q("DELETE FROM photos WHERE id=$1 AND state='pending'",[p.id]); removed++;
    }
    const ready = (await q("SELECT id,staging_key,object_key,thumb_key FROM photos WHERE state='ready' AND staging_key<>'' AND created_at<now()-interval '1 hour' LIMIT 100")).rows;
    for(const p of ready) { await removeStrayUploads(p,[p.object_key,p.thumb_key]); await s3.send(new DeleteObjectCommand({Bucket:config.bucket,Key:p.staging_key})); await q("UPDATE photos SET staging_key='' WHERE id=$1",[p.id]); }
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

// Original icon generated using the built-in ImageGen tool. Embedded to preserve two maintained source files.
// Generation prompt: Use case: logo-brand. Asset type: final production PWA app icon for PG RS Execution, an internal retail standards and store execution audit app. Create ONE square 1024 by 1024 app icon, not a mockup, no grid, no presentation sheet. Full-bleed solid deep navy background #10294c right to all four edges, opaque, square canvas without rounded outer corners (the operating system will mask it). In the central 62 percent of the canvas, create one distinctive, exceptionally clean geometric emblem: a minimal white storefront outline, with a modest three-segment awning and an asymmetric confident golden-yellow verification check #ffcf35 integrated across its lower right corner. Think refined identity for a serious retail operations product, precision and clarity, broad bold strokes, restrained proportions, generous negative space, instantly recognizable at 32px. The white store and yellow check must read as one coherent original symbol with no tiny details. Flat vector-like raster artwork with sharp smooth edges. No words, no letters, no numbers, no sparkle, no gradients, no 3D, no shadows, no photos, no decorative circles, no device framing, no watermark. The symbol must fit entirely inside a centered circle of diameter 68 percent of the canvas so home-screen adaptive masking never clips it.
const APP_ICON_BASE64 = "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";
const ICON_VERSION = hash(APP_ICON_BASE64).slice(0,12);

// All frontend styles and scripts are served from this file.
const CSS = `
[hidden]{display:none!important}button:disabled{cursor:not-allowed!important}.mobile-dismiss{display:none}.drawer-shade{display:none}@media(max-width:760px){.mobile-dismiss{display:block;position:absolute;right:8px;top:6px;border:0;background:transparent;color:white;font-size:26px;width:36px;height:36px}.shell:has(.sidebar.open) .drawer-shade{display:block;position:fixed;inset:0;border:0;background:#07172e77;z-index:19}}
:root{--navy:#10294c;--navy-dark:#0a1d38;--yellow:#ffcf35;--ink:#172e4d;--muted:#68778c;--line:#e1e7ef;--bg:#f4f6fa;--green:#167b59;--radius:16px;font-family:Inter,Segoe UI,Arial,sans-serif;color:var(--ink);background:var(--bg);font-synthesis:none}
*{box-sizing:border-box}body{margin:0}button,input,textarea,select{font:inherit}button,a,input,select,textarea{-webkit-tap-highlight-color:transparent}button,a{touch-action:manipulation}button{cursor:pointer}button:disabled{opacity:.55;cursor:wait}button:focus-visible,a:focus-visible{outline:3px solid #5a8de0;outline-offset:3px}a{color:inherit}h1,h2,h3,p{margin-top:0}h1{font-size:30px;letter-spacing:-1px;margin-bottom:8px}h2{font-size:21px;letter-spacing:-.4px}h3{font-size:16px}p{line-height:1.6}small,.muted{color:var(--muted)}small{font-size:12px}.eyebrow{text-transform:uppercase;letter-spacing:1.8px;font-size:11px;font-weight:800;color:var(--muted)}.shell{display:grid;grid-template-columns:245px 1fr;min-height:100dvh}.sidebar{background:var(--navy);color:white;position:fixed;inset:0 auto 0 0;width:245px;display:flex;flex-direction:column;padding:30px 20px;z-index:20}.brand{display:flex;gap:12px;align-items:center;text-decoration:none}.mark{width:43px;height:43px;border-radius:12px;background:var(--yellow);color:var(--navy);display:grid;place-items:center;font-weight:900;font-size:18px;flex-shrink:0}.brand strong{display:block;font-size:16px}.brand small{color:#a5b6cf;display:block;margin-top:4px;font-size:10px;letter-spacing:1.5px}.nav-label{color:#a4b6cf;margin:43px 14px 12px;font-size:10px;letter-spacing:1.8px}.nav{display:grid;gap:7px}.nav a{display:flex;align-items:center;gap:12px;text-decoration:none;color:#c3cfe1;padding:13px 15px;border-radius:10px;font-size:13px;font-weight:600}.nav a.active{background:var(--yellow);color:var(--navy)}.nav a:hover{background:#ffffff12}.nav a.active:hover{background:var(--yellow)}.nav svg{width:19px;height:19px}.side-bottom{margin-top:auto;border-top:1px solid #ffffff20;padding-top:20px}.avatar{display:grid;place-items:center;background:#e9eef5;color:var(--navy);width:36px;height:36px;border-radius:50%;font-size:12px;font-weight:800;flex-shrink:0}.user-row{display:flex;align-items:center;gap:10px}.user-row small{display:block;color:#a5b6cf;margin-top:4px;font-size:10px}.logout{margin-top:15px;color:#cad5e6;background:none;border:0;font-size:12px;padding:8px}.workspace{grid-column:2;min-width:0}.topbar{height:78px;background:#fff;border-bottom:1px solid var(--line);display:flex;align-items:center;justify-content:space-between;padding:0 38px;gap:12px}.topbar small{font-size:12px}.top-right{display:flex;align-items:center;gap:16px}.online{font-size:11px;background:#eef8f2;color:#227352;padding:7px 10px;border-radius:20px}.dot{display:inline-block;width:6px;height:6px;background:#36a875;border-radius:50%;margin-right:6px}.main{padding:35px 38px 60px;max-width:1550px;margin:auto}.pagehead{display:flex;align-items:center;justify-content:space-between;gap:20px;margin-bottom:27px}.pagehead p{color:var(--muted);margin:0;font-size:13px}.btn{border:1px solid var(--line);border-radius:9px;padding:11px 16px;background:#fff;color:var(--ink);font-size:12px;font-weight:700;display:inline-flex;align-items:center;justify-content:center;gap:8px;min-height:42px;text-decoration:none}.btn svg{width:16px;height:16px}.btn-primary{background:var(--navy);color:#fff;border-color:var(--navy)}.btn-yellow{background:var(--yellow);border-color:var(--yellow);color:var(--navy)}.btn-danger{color:#ac3347;border-color:#f0d6dc;background:#fff7f8}.btn-small{padding:7px 10px;min-height:34px;font-size:11px}.actions{display:flex;gap:9px;align-items:center;flex-wrap:wrap}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:17px;margin-bottom:27px}.stat{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:21px;position:relative}.stat small{display:block;margin-bottom:15px;font-size:12px}.stat strong{font-size:30px;letter-spacing:-1px}.stat .stat-icon{position:absolute;right:17px;top:17px;background:#f1f4f9;border-radius:10px;padding:9px;color:var(--navy)}.stat-icon svg{display:block;width:18px;height:18px}.stat .caption{font-size:10px;color:var(--muted);margin-top:9px}.stat.gold{border-top:3px solid var(--yellow)}.panel{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:24px;margin-bottom:22px}.panelhead{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:18px}.panelhead h2{margin:0;font-size:17px}.panelhead p{margin:6px 0 0;font-size:12px;color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px}.task{background:#fff;border:1px solid var(--line);border-radius:var(--radius);padding:22px;display:flex;flex-direction:column;gap:15px;transition:box-shadow .2s}.task:hover{box-shadow:0 8px 24px #10294c0a}.task h3{font-size:17px;margin:0;line-height:1.4}.task p{font-size:12px;color:var(--muted);margin:0;white-space:pre-line;overflow-wrap:anywhere}.task .desc{display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;min-height:38px}.task .taskfoot{display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--line);padding-top:15px;margin-top:auto;font-size:11px}.taskfoot a{text-decoration:none;font-weight:800}.progress{height:5px;background:#edf1f6;border-radius:4px;overflow:hidden}.progress span{display:block;height:100%;background:var(--yellow)}.badge{font-size:10px;font-weight:700;padding:6px 9px;border-radius:6px;display:inline-block;background:#edf1f7;color:#52667e;white-space:nowrap}.badge.verified{background:#eaf6ef;color:#16734b}.badge.pending_review{background:#fff6d7;color:#8c6713}.badge.needs_correction,.badge.overdue{background:#fff0eb;color:#ab543c}.badge.pending{background:#fff6d7;color:#8c6713}.badge.approved{background:#eaf6ef;color:#16734b}.badge.rejected{background:#fbecef;color:#a73a50}.badge.exempt{background:#eef0fb;color:#464c8c}.badge.awaiting_stock{background:#fff1df;color:#9a5a16;margin-left:6px}.task-top-right{display:flex;align-items:center;gap:8px}.rs-bell{position:relative;background:#fff6d7;border:1px solid #f0dca0;color:#8c6713;border-radius:9px;width:34px;height:34px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;padding:0}.rs-bell:hover{background:#ffeeb0}.rs-bell svg{width:17px;height:17px}.rs-bell-count{position:absolute;top:-7px;right:-7px;background:#d4473f;color:#fff;font-size:10px;font-weight:800;min-width:18px;height:18px;border-radius:9px;display:inline-flex;align-items:center;justify-content:center;padding:0 5px;border:2px solid #fff}.rs-filter{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.store-comments{display:inline-flex;align-items:center;gap:4px;margin-top:6px;background:#fff6d7;color:#8c6713;border-radius:6px;padding:3px 7px;font-size:11px;font-weight:700}.store-comments svg{width:13px;height:13px}.notif-list{display:grid;gap:10px;max-height:60dvh;overflow:auto}.notif-item{display:block;width:100%;text-align:left;border:1px solid var(--line);border-radius:11px;padding:13px 15px;background:#fff}.notif-item:hover{background:#f7f9fc;border-color:#cdd9e8}.notif-item-top{display:flex;justify-content:space-between;align-items:center;gap:10px}.notif-item-top strong{font-size:13px}.notif-item .rs-bell-count{position:static;border:0;margin:0}.notif-item small{display:block;color:var(--muted);margin-top:4px;font-size:11px}.notif-item p{font-size:12px;margin:8px 0 0;color:var(--ink);white-space:pre-wrap;overflow-wrap:anywhere;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}.notice{border:1px solid #ead795;background:#fff9e5;border-radius:11px;padding:14px 17px;font-size:12px;line-height:1.7;margin-bottom:22px}.notice.info{background:#ecf2fb;border-color:#d1deef}.empty{padding:48px 20px;text-align:center}.empty .emptyicon{margin:0 auto 18px;background:#eff3f9;border-radius:18px;width:64px;height:64px;display:grid;place-items:center}.emptyicon svg{width:28px;height:28px;color:#7a90ad}.empty h3{margin-bottom:8px}.empty p{font-size:13px;color:var(--muted);max-width:420px;margin:0 auto 20px}.toolbar{display:flex;justify-content:space-between;gap:12px;margin-bottom:18px;flex-wrap:wrap}.search{max-width:340px;min-width:200px}.field{margin-bottom:17px}.field label{display:block;font-size:12px;font-weight:700;margin-bottom:8px}.field input,.field textarea,.field select,input.search{width:100%;border:1px solid #d9e1eb;border-radius:9px;padding:11px 12px;color:var(--ink);background:white;font-size:13px;min-height:43px;outline:none}.field input:focus,.field textarea:focus,.field select:focus,input.search:focus{border-color:#809cbe;box-shadow:0 0 0 3px #10294c0a}.field textarea{min-height:110px;resize:vertical}.field small{display:block;margin-top:6px;line-height:1.5}.field select[multiple]{min-height:150px}.field-row{display:grid;grid-template-columns:1fr 1fr;gap:16px}.table-wrap{overflow:auto}table{width:100%;border-collapse:collapse;text-align:left;font-size:12px}th{background:#f7f9fc;color:#6b7a8e;font-size:10px;text-transform:uppercase;letter-spacing:.8px;padding:13px 14px;white-space:nowrap}td{padding:15px 14px;border-bottom:1px solid #edf0f5;vertical-align:middle}td strong{font-size:12px}td small{display:block;margin-top:5px}tr:last-child td{border-bottom:0}.code{font-family:Consolas,monospace;color:#5b6d85;font-size:12px}.pager{display:flex;align-items:center;justify-content:flex-end;gap:13px;margin-top:18px;font-size:11px;color:var(--muted)}.dropzone{border:2px dashed #cfd9e7;background:#f9fbfd;border-radius:13px;padding:35px 20px;text-align:center;margin-bottom:20px}.dropzone svg{width:32px;height:32px;color:#7b8faa;margin-bottom:10px}.dropzone p{font-size:12px;color:var(--muted);margin:10px 0 0}.file-label{cursor:pointer}.split{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(280px,1fr);gap:22px}.photos{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:12px}.photo{border:1px solid var(--line);border-radius:11px;overflow:hidden;background:#f6f8fb}.photo img{width:100%;height:145px;object-fit:cover;display:block;cursor:zoom-in}.photo div{padding:9px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:10px}.photo span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.photo button{background:none;border:0;color:#ad4354;font-size:11px;min-width:35px;min-height:32px}.comment{padding:15px 0;border-bottom:1px solid var(--line)}.comment p{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;margin:9px 0}.comment-head{display:flex;justify-content:space-between;font-size:11px;gap:10px}.timeline{padding:12px 0;border-bottom:1px solid var(--line);font-size:12px}.timeline small{display:block;margin-top:6px}.back{font-size:12px;color:var(--muted);display:inline-flex;align-items:center;gap:6px;text-decoration:none;margin-bottom:20px}.back svg{width:15px}.detail-title{white-space:pre-wrap;overflow-wrap:anywhere}.instructions{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13px;line-height:1.8}.modal-backdrop{position:fixed;inset:0;background:#07172e88;z-index:100;display:flex;align-items:center;justify-content:center;padding:24px}.modal{background:#fff;border-radius:19px;max-width:620px;width:100%;max-height:90dvh;overflow:auto;padding:28px;box-shadow:0 20px 100px #06132640}.modal.wide{max-width:850px}.modalhead{display:flex;justify-content:space-between;gap:15px;align-items:center;margin-bottom:23px}.modalhead h2{margin:0}.close{border:0;background:#f0f3f8;border-radius:50%;font-size:22px;color:var(--muted);width:34px;height:34px}.modal img.full{max-width:100%;max-height:70dvh;object-fit:contain;display:block;margin:auto}.formerror{background:#fff0f2;color:#a52f48;border-radius:8px;padding:12px;font-size:12px;white-space:pre-line;margin-bottom:15px}.toast{position:fixed;bottom:26px;right:26px;background:var(--navy);color:#fff;box-shadow:0 8px 35px #10294c30;border-left:4px solid var(--yellow);padding:15px 20px;border-radius:10px;font-size:12px;z-index:200;max-width:90vw}.auth-page{min-height:100dvh;display:grid;grid-template-columns:1fr 1fr}.auth-story{background:var(--navy);color:#fff;padding:60px 65px;display:flex;flex-direction:column;position:relative;overflow:hidden}.auth-story:after{content:'';position:absolute;width:450px;height:450px;right:-180px;bottom:-220px;border:65px solid #ffffff06;border-radius:50%;pointer-events:none}.auth-copy{margin:auto 0;padding:55px 0}.auth-copy .eyebrow{color:var(--yellow);margin-bottom:22px}.auth-copy h1{font-size:51px;line-height:1.12;letter-spacing:-1.9px;max-width:480px}.auth-copy h1 em{font-style:normal;color:var(--yellow)}.auth-copy p{color:#afbed2;max-width:360px;font-size:14px;margin-top:24px}.auth-features{display:flex;gap:25px;margin-top:40px;flex-wrap:wrap}.auth-features div{border-left:2px solid var(--yellow);padding-left:12px;font-size:12px;color:#dbe4f0;line-height:1.6}.auth-footer{font-size:10px;color:#8fa3bf;letter-spacing:1px}.auth-form{padding:45px;display:flex;align-items:center;justify-content:center;background:#fff}.auth-inner{max-width:420px;width:100%}.auth-inner h2{font-size:29px;margin-bottom:10px}.auth-inner>.muted{font-size:13px;margin-bottom:27px}.auth-inner .btn{width:100%;font-size:13px}.auth-switch{font-size:12px;text-align:center;margin-top:22px;color:var(--muted)}.auth-switch a{font-weight:700;color:var(--navy)}.checklist{display:grid;gap:9px;font-size:12px;margin:15px 0}.checklist span{padding:9px 12px;border-radius:7px;background:#f0f4f9}.checkbox{display:flex;gap:9px;align-items:center;font-size:12px;margin:15px 0}.checkbox input{accent-color:var(--navy);width:17px;height:17px}.loading{padding:60px;text-align:center;color:var(--muted);font-size:13px}.spinner{display:inline-block;width:18px;height:18px;border:2px solid #d5dfec;border-top-color:var(--navy);border-radius:50%;animation:spin 1s linear infinite;margin-right:9px;vertical-align:middle}@keyframes spin{to{transform:rotate(360deg)}}.mobile-menu{display:none;background:none;border:0;padding:8px}.mobile-menu svg{width:23px;height:23px}.mobile-brand{display:none}.import-summary{display:flex;gap:16px;margin-bottom:18px;font-size:12px}.import-summary strong{font-size:22px;display:block;margin-bottom:4px}.step-label{font-size:10px;color:var(--muted);text-transform:uppercase;letter-spacing:1px;margin-bottom:15px}.offline{background:#fff0cc;color:#7a5b09;padding:10px;text-align:center;font-size:12px}.upload-row{padding:10px 0;font-size:12px;border-bottom:1px solid var(--line)}.upload-row progress{width:100%;height:7px;accent-color:var(--navy)}.upload-preview{display:flex;align-items:center;gap:14px;margin-bottom:18px}.upload-preview img{width:110px;height:100px;border-radius:10px;object-fit:cover}.store-checks{max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:9px;padding:10px}.store-checks label{display:flex;align-items:center;gap:9px;font-size:12px;padding:8px}.store-checks input{accent-color:var(--navy)}.danger-zone{margin-top:22px;border-top:1px solid var(--line);padding-top:18px}.danger-zone h3{font-size:13px;color:#ac3347;margin-bottom:6px}.danger-zone p{font-size:12px;color:var(--muted);margin:0 0 14px;line-height:1.6}
@media(min-width:1500px){.main{padding-top:42px}}@media(max-width:1100px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.sidebar{width:210px;padding:25px 15px}.shell{grid-template-columns:210px 1fr}.main{padding:28px 24px}.topbar{padding:0 24px}.stats{gap:10px}.stat{padding:18px 14px}.stat .stat-icon{display:none}.auth-story{padding:45px}.auth-copy h1{font-size:42px}.split{grid-template-columns:1fr}}
@media(max-width:760px){.shell{display:block}.sidebar{transform:translateX(-100%);transition:transform .2s;width:245px}.sidebar.open{transform:translateX(0);box-shadow:15px 0 70px #10294c44}.workspace{width:100%}.topbar{height:65px;padding:0 17px}.topbar>.muted{display:none}.mobile-menu{display:block}.mobile-brand{display:block;font-size:13px;font-weight:800}.top-right{gap:8px}.top-right>.avatar{display:none}.top-right>small{display:none}.main{padding:25px 17px 45px}.pagehead{align-items:flex-start;gap:12px;margin-bottom:22px}.pagehead h1{font-size:25px}.pagehead p{font-size:12px}.pagehead>.actions{justify-content:flex-end}.pagehead .btn{padding:10px 12px;font-size:11px}.stats{grid-template-columns:1fr 1fr;gap:11px;margin-bottom:23px}.stat{padding:16px}.stat strong{font-size:27px}.stat small{margin-bottom:10px}.grid{grid-template-columns:1fr}.panel{padding:18px}.panelhead{align-items:flex-start}.panelhead h2{font-size:16px}.panelhead .actions{justify-content:flex-end}.auth-page{display:block}.auth-story{padding:25px}.auth-copy{padding:35px 0 15px}.auth-copy h1{font-size:34px;max-width:330px}.auth-copy p{margin-top:18px;font-size:12px}.auth-features,.auth-footer{display:none}.auth-form{padding:32px 24px}.auth-inner h2{font-size:25px}.auth-inner>.muted{margin-bottom:23px}.modal-backdrop{padding:12px}.modal{padding:22px;max-height:94dvh}.modalhead h2{font-size:19px}.field-row{grid-template-columns:1fr;gap:0}.photos{grid-template-columns:repeat(2,minmax(0,1fr))}.photo img{height:145px}.toolbar .search{max-width:none;flex:1}.toast{bottom:16px;right:16px}.online{font-size:10px}.task{padding:20px}}
`;

// Visual refinements stay in this file; no font/CDN/illustration requests are
// needed. Progress visuals below always use the current user's actual counts.
const POLISH_CSS = `
:root{--bg:#f5f7fa;--ink:#152b47;--muted:#68788d;--line:#e2e8ef;--radius:13px;font-family:ui-sans-serif,system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;font-size:14px}
body{background:var(--bg)}h1{font-size:29px;font-weight:740;letter-spacing:-1px;line-height:1.2}h2{font-weight:700}button,input,select,textarea{font-family:inherit}.btn{font-size:12px;font-weight:650;border-radius:8px;min-height:42px;transition:background .14s,border-color .14s}.btn-primary:hover{background:#1c3c63;border-color:#1c3c63}.btn-yellow:hover{background:#f3c22d;border-color:#f3c22d}.btn-small{min-height:36px}.btn svg{stroke-width:1.8}.sidebar{padding:30px 19px;background:#10294c;border-right:1px solid #0d2342}.brand{gap:11px}.brand-icon{width:44px;height:44px;object-fit:cover;border-radius:12px;box-shadow:0 0 0 1px #ffffff18;flex-shrink:0}.brand strong{font-size:14px;font-weight:730;letter-spacing:-.25px}.brand small{font-size:9px;letter-spacing:1.6px;color:#9badc6;margin-top:6px}.nav-label{margin:39px 14px 13px;font-size:9px;font-weight:700;color:#8da2bf}.nav{gap:5px}.nav a{position:relative;border-radius:8px;min-height:45px;padding:12px 14px;font-weight:550;font-size:12px;color:#b9c8dc}.nav a.active{background:#ffcf3515;color:#ffde74}.nav a.active:before{content:'';position:absolute;left:0;top:13px;bottom:13px;width:3px;background:var(--yellow);border-radius:0 3px 3px 0}.nav a.active:hover{background:#ffcf3522}.nav a:hover{background:#ffffff08;color:#fff}.nav svg{width:18px;height:18px}.side-bottom{padding-top:19px}.user-row strong{font-weight:650}.avatar{background:#e8eef7}.sidebar-install{width:100%;margin-top:16px;background:#ffffff0b;border-color:#ffffff20;color:#fff}.logout{font-size:11px;padding-left:0;color:#a9bcd4}.logout:hover{color:#fff}.topbar{background:#fff;height:80px;padding:0 38px}.topbar>small.muted{font-size:11px;letter-spacing:.05px}.top-right{gap:20px}.live-clock{display:flex;flex-direction:column;align-items:flex-end;gap:3px;white-space:nowrap;min-width:140px;line-height:1.35}.live-clock>span{font-size:10px;font-weight:500;color:#768398}.live-clock>strong{font-size:13px;font-weight:700;color:var(--navy);font-variant-numeric:tabular-nums;letter-spacing:.15px}.main{padding:34px 38px 56px;max-width:1500px}.pagehead{margin-bottom:25px}.pagehead p{margin-top:10px;max-width:610px;font-size:12px;line-height:1.6}.pagehead h1{margin:0}.panel{border-radius:13px;padding:24px;box-shadow:0 2px 4px #10294c02}.panelhead h2{font-size:17px;letter-spacing:-.3px}.panelhead p{font-size:11px}.badge{font-size:9px;font-weight:650;border-radius:5px;letter-spacing:.1px;padding:5px 8px}.badge.pending_review{background:#fdf4d8;color:#8a681a}.badge.overdue,.badge.needs_correction{background:#fbefe9;color:#a45c3d}.badge.verified,.badge.approved{background:#ebf5ef;color:#237b55}.notice{border-radius:9px;padding:13px 16px;font-size:11px}.notice.info{background:#eff4fb;border-color:#dbe5f2}.stats{gap:16px;margin-bottom:31px}.stat{border-radius:12px;padding:21px 22px;border:1px solid var(--line);box-shadow:0 2px 5px #10294c02}.stat.gold{border-top:1px solid var(--line)}.stat small{font-size:11px;font-weight:550;margin-bottom:15px}.stat strong{font-size:30px;font-weight:730;letter-spacing:-1px}.stat .caption{font-size:9px;margin-top:10px}.stat .stat-icon{padding:8px;top:16px;right:16px;border-radius:9px;background:#f1f4f9}.stat:nth-child(2) .stat-icon{color:#237b55;background:#edf6f1}.stat:nth-child(4) .stat-icon{color:#a47523;background:#fbf5e9}.stat:nth-child(2) strong{color:#237b55}.stat:nth-child(4) strong{color:#9a6b22}.overview-brief{display:flex;justify-content:space-between;align-items:center;gap:28px;background:#fff;border:1px solid #dce4ee;border-radius:14px;padding:27px 30px;margin-bottom:20px;position:relative;overflow:hidden}.brief-content{max-width:650px}.brief-kicker{font-size:9px;font-weight:750;letter-spacing:1.7px;color:#8c6c20;text-transform:uppercase;margin:0 0 11px;display:flex;align-items:center;gap:8px}.brief-kicker:before{content:'';width:16px;height:3px;background:var(--yellow);border-radius:2px}.brief-content h2{font-size:23px;line-height:1.3;letter-spacing:-.7px;margin:0 0 10px;font-weight:730}.brief-content p{font-size:12px;color:var(--muted);margin:0;line-height:1.7;max-width:600px}.brief-scope{display:flex;align-items:center;gap:7px;margin-top:17px;font-size:10px;color:#6e7f94}.brief-scope svg{width:14px;height:14px}.completion-visual{display:flex;align-items:center;gap:20px;flex-shrink:0;padding-left:28px;border-left:1px solid var(--line)}.completion-ring{width:108px;height:108px;position:relative;flex-shrink:0}.completion-ring svg{width:100%;height:100%;transform:rotate(-90deg)}.completion-ring .ring-center{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px}.ring-center strong{font-size:23px;letter-spacing:-.8px;color:var(--navy);font-weight:750}.ring-center small{font-size:8px;text-transform:uppercase;letter-spacing:1px;color:#7b899b}.completion-detail strong{display:block;font-size:13px;line-height:1.6}.completion-detail p{font-size:10px;line-height:1.8;color:var(--muted);margin:5px 0 0}.completion-detail .completion-key{display:flex;align-items:center;gap:6px;margin-top:9px;font-size:9px;color:#718198}.completion-key i{width:6px;height:6px;border-radius:2px;background:var(--yellow);display:inline-block}.grid{gap:17px}.task{padding:0;border-radius:13px;gap:0;box-shadow:0 2px 5px #10294c02;overflow:hidden}.task:hover{box-shadow:0 7px 20px #10294c0a;border-color:#cbd7e6}.task-top{padding:20px 20px 15px;display:flex;justify-content:space-between;align-items:center;gap:12px}.task-symbol{display:grid;place-items:center;width:36px;height:36px;border-radius:9px;background:#f0f4fa;color:#476384}.task-symbol svg{width:19px;height:19px}.task-body{padding:0 20px 20px;display:flex;flex-direction:column;gap:12px;flex:1}.task h3{font-size:15px;line-height:1.5;font-weight:710;letter-spacing:-.2px}.task p{font-size:11px;line-height:1.7}.task .desc{min-height:38px}.task-deadline{border-top:1px solid #edf1f6;padding-top:13px;display:flex;align-items:flex-start;gap:8px;color:#65778e}.task-deadline svg{width:14px;height:14px;flex-shrink:0;margin-top:2px}.task-deadline strong{display:block;font-size:9px;font-weight:550;color:#8793a4;margin-bottom:3px}.task-deadline span{font-size:10px;line-height:1.6}.task-progress-label{display:flex;justify-content:space-between;align-items:center;font-size:10px;color:#687b92;margin-bottom:9px}.task-progress-label strong{color:#294563;font-size:10px}.progress{height:4px;border-radius:3px;background:#edf1f6}.progress span{background:#284a72;border-radius:3px}.task .taskfoot{padding:13px 20px;margin-top:0;border-color:#e8edf4;background:#fbfcfe;font-size:10px;min-height:49px}.taskfoot a{font-weight:700;display:inline-flex;align-items:center;gap:5px;font-size:10px}.taskfoot a svg{width:13px;height:13px}.taskfoot>span{max-width:150px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.task-progress-wrap{margin-top:auto;padding-top:2px}.table-wrap{border-radius:8px}th{background:#f3f6fa;font-size:9px;font-weight:650;color:#738399;letter-spacing:.7px;padding:14px}td{font-size:11px;padding:16px 14px;border-color:#edf1f6}td strong{font-size:11px;font-weight:650}td small{font-size:10px;line-height:1.5}tbody tr:hover{background:#fafbfd}.code{font-size:11px;font-weight:600;letter-spacing:.3px}.search{border-radius:8px!important;min-height:42px!important;font-size:12px!important}.field label{font-size:11px;font-weight:650}.field input,.field textarea,.field select{border-radius:8px;min-height:44px;font-size:12px;background:#fff}.field input:focus,.field textarea:focus,.field select:focus{border-color:#587da8;box-shadow:0 0 0 3px #10294c08}.field small{font-size:10px}.modal{border-radius:16px;padding:28px}.modalhead h2{font-size:20px;font-weight:730}.close{width:34px;height:34px;flex-shrink:0}.dropzone{border-width:1px;border-color:#c9d5e4;background:#f7f9fc;border-radius:10px;padding:29px 20px}.dropzone p{font-size:11px}.photos{gap:13px}.photo{border-radius:10px;background:#fff}.photo img{height:170px;background:#f0f3f8}.photo div{padding:10px 11px;min-height:48px}.photo span{font-size:10px;color:#63738a}.photo button{font-size:10px;min-height:36px;font-weight:650}.comment{padding:17px 0}.comment-head strong{font-size:11px;font-weight:700}.comment p{font-size:12px;line-height:1.8}.comment small{font-size:9px}.timeline{padding:15px 0;font-size:11px}.timeline strong{font-size:11px;font-weight:650}.empty{padding:48px 20px}.empty .emptyicon{width:62px;height:62px;border-radius:14px;background:#eff3f9;border:1px solid #e6ecf4}.emptyicon svg{stroke-width:1.4}.empty h3{font-size:15px;font-weight:680;letter-spacing:-.2px}.empty p{font-size:12px;line-height:1.8}.auth-page{grid-template-columns:minmax(450px,.94fr) minmax(500px,1.06fr)}.auth-story{background:#10294c;padding:48px 55px;min-height:100dvh}.auth-story:after{display:none}.auth-story .brand-icon{width:48px;height:48px;border-radius:13px}.auth-story .brand strong{font-size:17px}.auth-story .brand small{font-size:9px}.auth-copy{padding:55px 0 40px}.auth-copy .eyebrow{font-size:9px;letter-spacing:2px;color:#e4c25d;margin-bottom:20px}.auth-copy h1{font-size:43px;line-height:1.16;letter-spacing:-1.6px;font-weight:740;max-width:430px}.auth-copy h1 em{color:#ffdc69}.auth-copy>p{font-size:12px;line-height:1.9;color:#adc0d9;max-width:365px;margin-top:22px}.auth-workflow{margin-top:38px;padding:25px 0 0;border-top:1px solid #ffffff18;display:grid;gap:18px;max-width:360px}.auth-step{display:flex;align-items:center;gap:14px}.auth-step>.step-number{font-size:9px;font-weight:600;color:#829ab9;letter-spacing:.5px;width:17px;flex-shrink:0}.auth-step>.step-icon{height:32px;width:32px;display:grid;place-items:center;color:#d8e4f5;border:1px solid #ffffff16;border-radius:8px;background:#ffffff04}.step-icon svg{width:16px;height:16px}.auth-step strong{font-size:11px;font-weight:600;color:#e4edf9}.auth-step small{font-size:9px;color:#91a8c6;display:block;margin-top:4px;line-height:1.5}.auth-footer{font-size:9px;letter-spacing:1.1px;color:#849ebf;line-height:1.7}.auth-form{padding:45px 55px;background:#fff}.auth-inner{max-width:390px}.auth-inner>.eyebrow{font-size:9px;letter-spacing:1.8px;color:#8594a8}.auth-inner h2{font-size:28px;line-height:1.3;letter-spacing:-.8px;font-weight:740}.auth-inner>.muted{font-size:12px;line-height:1.8;max-width:365px;margin-bottom:28px}.auth-inner .btn{min-height:46px;font-size:12px}.auth-switch{font-size:11px;line-height:1.8;margin-top:24px}.auth-switch a{text-underline-offset:3px}.auth-inner .field{margin-bottom:18px}.auth-inner .field input{height:46px}.auth-features{display:none}.toast{font-size:11px;line-height:1.7;border-radius:9px;padding:13px 18px;box-shadow:0 10px 35px #10294c22}.formerror{font-size:12px;line-height:1.7;border-radius:8px}.pager{font-size:10px}.header-icon{width:29px;height:29px;border-radius:8px;flex-shrink:0}
@media(max-width:1200px){.overview-brief{gap:20px;padding:24px}.completion-visual{gap:14px;padding-left:20px}.completion-detail{display:none}.auth-story{padding:40px}.auth-copy h1{font-size:39px}}
@media(max-width:1100px){.sidebar{padding:27px 14px}.brand{gap:9px}.brand-icon{width:38px;height:38px;border-radius:10px}.brand strong{font-size:12px}.brand small{font-size:8px;letter-spacing:1.1px}.main{padding:28px 24px 48px}.topbar{padding:0 24px}.stat{padding:19px 17px}.auth-page{grid-template-columns:minmax(370px,1fr) minmax(390px,1fr)}.auth-story{padding:35px}.auth-form{padding:40px}.auth-copy h1{font-size:36px}.auth-story .brand strong{font-size:15px}}
@media(max-width:900px){.overview-brief{padding:22px;gap:20px}.brief-content h2{font-size:21px}.completion-ring{width:94px;height:94px}.ring-center strong{font-size:21px}.stat .caption{font-size:9px;line-height:1.6}.topbar>small.muted{max-width:260px}.auth-page{grid-template-columns:minmax(330px,1fr) minmax(350px,1fr)}.auth-story{padding:30px}.auth-form{padding:32px}.auth-copy h1{font-size:33px}.auth-copy>p{font-size:11px}}
@media(max-width:760px){h1{font-size:25px}.topbar{height:70px;padding:0 16px;gap:8px}.mobile-menu{padding:6px;width:30px;flex-shrink:0}.mobile-menu svg{width:21px;height:21px}.mobile-brand{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:720;letter-spacing:-.25px;margin-right:auto}.top-right{gap:0;flex-shrink:0}.top-right #install{display:none!important}.live-clock{min-width:0;gap:3px}.live-clock>span{font-size:8px;letter-spacing:-.1px}.live-clock>strong{font-size:11px;font-weight:700;letter-spacing:0}.header-icon{width:28px;height:28px;border-radius:8px}.main{padding:25px 16px 44px}.pagehead{gap:14px;margin-bottom:22px}.pagehead h1{font-size:25px;line-height:1.25}.pagehead p{font-size:11px;margin-top:9px;line-height:1.7}.pagehead .btn{font-size:10px;min-height:40px;padding:9px 11px}.overview-brief{padding:21px 18px;gap:15px;margin-bottom:16px;align-items:center;border-radius:12px}.brief-kicker{font-size:8px;letter-spacing:1.2px;margin-bottom:10px}.brief-content h2{font-size:18px;line-height:1.4;letter-spacing:-.45px;margin-bottom:9px}.brief-content p{font-size:10px;line-height:1.8}.brief-scope{font-size:9px;margin-top:12px;line-height:1.5;align-items:flex-start}.brief-scope svg{width:12px;height:12px;flex-shrink:0;margin-top:1px}.completion-visual{padding:0;border:0;gap:0}.completion-ring{width:79px;height:79px}.ring-center strong{font-size:19px}.ring-center small{font-size:6px;letter-spacing:.7px}.stats{gap:11px;margin-bottom:26px}.stat{padding:17px 16px;border-radius:11px}.stat strong{font-size:27px}.stat small{font-size:10px;margin-bottom:12px}.stat .caption{font-size:8px;margin-top:7px;line-height:1.6}.grid{gap:15px}.panel{padding:18px;border-radius:12px}.panelhead{gap:12px}.panelhead h2{font-size:16px}.panelhead p{font-size:10px;line-height:1.6}.panelhead .btn{font-size:10px;padding:8px 10px;white-space:nowrap}.task-top{padding:18px 18px 14px}.task-body{padding:0 18px 18px}.task h3{font-size:16px}.task p{font-size:11px}.task .desc{min-height:0}.task .taskfoot{padding:13px 18px}.task-deadline span{font-size:10px}.task-progress-label{font-size:10px}.photos{gap:10px}.photo img{height:145px}.photo div{padding:8px}.photo button{font-size:9px}.modal{padding:22px;border-radius:14px}.modalhead h2{font-size:19px}.auth-page{display:block}.auth-story{padding:25px 24px;min-height:0}.auth-story .brand-icon{height:42px;width:42px;border-radius:11px}.auth-story .brand strong{font-size:15px}.auth-story .brand small{font-size:8px;letter-spacing:1.3px}.auth-copy{padding:33px 0 10px}.auth-copy .eyebrow{font-size:8px;margin-bottom:14px;letter-spacing:1.6px}.auth-copy h1{font-size:32px;max-width:340px;line-height:1.15;letter-spacing:-1px;margin-bottom:0}.auth-copy>p{font-size:11px;line-height:1.8;margin-top:17px;max-width:330px;margin-bottom:0}.auth-workflow{display:none}.auth-form{padding:32px 24px 40px}.auth-inner{max-width:420px}.auth-inner h2{font-size:25px}.auth-inner>.muted{font-size:11px;margin-bottom:25px}.auth-inner .field input{font-size:13px}.auth-inner .field label{font-size:11px}.auth-inner .btn{font-size:12px}.sidebar{padding:28px 19px}.sidebar .brand-icon{width:42px;height:42px}.sidebar .brand strong{font-size:14px}.sidebar .brand small{font-size:9px}.sidebar .nav a{font-size:12px}.notice{font-size:11px}.pager{gap:9px;flex-wrap:wrap}.toolbar .search{min-width:0;width:100%}}
@media(max-width:360px){.topbar{padding:0 12px;gap:6px}.mobile-brand{font-size:11px;gap:6px}.header-icon{width:25px;height:25px}.live-clock>span{font-size:7px}.live-clock>strong{font-size:10px}.completion-ring{width:68px;height:68px}.brief-content h2{font-size:17px}.overview-brief{padding:18px 15px;gap:10px}.brief-content p{font-size:9px}.ring-center strong{font-size:17px}}
.task p{font-size:12px}.task-deadline span{font-size:11px}.task-deadline strong{font-size:9px}.task .taskfoot,.taskfoot a{font-size:11px}.stat .caption{font-size:10px}.stat small{font-size:12px}.badge{font-size:10px}td,td strong{font-size:12px}.comment small{font-size:10px}.nav a{font-size:13px}
.memo-edit-photos .photo img{height:110px}.memo-edit-photos .photo div{min-height:32px;padding:8px 10px}.field .memo-removal{display:flex;align-items:center;gap:8px;padding:10px;margin:0;font-size:11px;font-weight:500}.field .memo-removal input[type=checkbox]{width:17px;min-height:17px;height:17px;margin:0;padding:0;flex:none;accent-color:var(--navy)}
@media(max-width:760px){.pagehead p,.brief-content p,.panelhead p{font-size:12px}.brief-scope{font-size:10px}.stat small{font-size:11px}.stat .caption{font-size:10px}.task p{font-size:12px}.task-deadline span{font-size:11px}.task .taskfoot,.taskfoot a{font-size:11px}.live-clock>span{font-size:9px}.live-clock>strong{font-size:12px}.field input,.field select,.field textarea,input.search,.auth-inner .field input{font-size:16px!important}.field label,.auth-inner .field label{font-size:12px}.btn-small{min-height:40px}.sidebar .nav a{font-size:13px}.auth-copy>p,.auth-inner>.muted,.auth-switch{font-size:12px}}
@media(max-width:360px){.live-clock>span{font-size:8px}.live-clock>strong{font-size:11px}.brief-content p{font-size:11px}}
@media(max-width:600px){
table.cards,table.cards tbody,table.cards tr,table.cards td{display:block}
table.cards thead{display:none}
table.cards tr{border:1px solid var(--line);border-radius:11px;background:#fff;padding:6px 15px;margin-bottom:12px;box-shadow:0 2px 5px #10294c02}
table.cards td{position:relative;min-height:40px;padding:11px 0 11px 42%;text-align:right;border-bottom:1px solid #f1f4f8;overflow-wrap:anywhere;font-size:12px}
table.cards td:last-child{border-bottom:0}
table.cards td::before{content:attr(data-label);position:absolute;left:0;top:11px;width:38%;padding-right:10px;text-align:left;font-size:10px;font-weight:650;letter-spacing:.5px;text-transform:uppercase;line-height:1.4;color:var(--muted)}
table.cards td small{display:block;margin-top:3px}
table.cards td.cell-action{padding:12px 0 4px;text-align:center}
table.cards td.cell-action::before{display:none}
table.cards td.cell-action .btn{width:100%}
}
.task-taxon{font-size:10px;font-weight:650;letter-spacing:.3px;color:#6e7f94;text-transform:uppercase;margin:-4px 0 2px}
.task-nomemo{display:inline-block;font-size:10px;font-weight:700;letter-spacing:.3px;color:#8a5a00;background:#fff4d6;border:1px solid #f0d58a;border-radius:6px;padding:2px 8px;margin:2px 0 6px;text-transform:uppercase}
.notice.warn{background:#fff4d6;border-color:#f0d58a;color:#7a5200}
.badge.late{background:#fbe1d2;color:#9a4a16;margin-left:6px}
.late-note{color:#9a4a16;font-weight:650}
.tax-row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.tax-row input,.tax-row select{flex:1;min-width:150px}.tax-cat{padding:11px 0;border-bottom:1px solid var(--line)}.tax-cat:last-child{border-bottom:0}.tax-cat ul{margin:6px 0 0;padding-left:18px;font-size:12px;color:#53647c}.tax-cat li{margin:4px 0}
.brand .brand-region{color:#ffde74;text-transform:none;letter-spacing:.2px;font-size:9px;font-weight:650;margin-top:3px}
.guide-flow{overflow-x:auto;margin:2px 0}.guide-flow svg{width:100%;min-width:700px;height:auto;display:block}
.guide-roles{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}
.role-card{border:1px solid var(--line);border-radius:12px;padding:18px}.role-card .role-head{display:flex;align-items:center;gap:11px;margin-bottom:11px}.role-card .role-ic{width:36px;height:36px;border-radius:9px;background:#f0f4fa;color:#2d4763;display:grid;place-items:center;flex-shrink:0}.role-card .role-ic svg{width:18px;height:18px}.role-card h3{margin:0;font-size:14px}.role-card ul{margin:0;padding-left:18px;font-size:12px;color:#53647c;line-height:1.75}.role-card li{margin:3px 0}
.guide-steps{display:grid;gap:15px}.guide-step{display:grid;grid-template-columns:34px 1fr;gap:14px;align-items:start}.guide-step .gnum{width:30px;height:30px;border-radius:50%;background:var(--navy);color:#fff;display:grid;place-items:center;font-weight:700;font-size:13px}.guide-step h3{margin:0 0 5px;font-size:14px;font-weight:700}.guide-step p{margin:0;font-size:12px;color:#53647c;line-height:1.75}.guide-step .who{font-size:9px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;color:#6e7f94;margin-left:9px;background:#eef2f8;padding:3px 8px;border-radius:5px;vertical-align:middle}
.param-title{font-size:14px;margin:20px 0 10px}.param-title:first-child{margin-top:4px}.param-key{text-align:left;width:230px;color:#43546b}
.guide-legend{display:flex;flex-direction:column;gap:11px}.guide-legend .l{display:flex;align-items:center;gap:10px;font-size:12px;color:#53647c}
@media(max-width:700px){.guide-roles{grid-template-columns:1fr}.param-key{width:auto}}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important;scroll-behavior:auto!important}}
`;

function frontend(brandAssets) {
  'use strict';
  const root = document.getElementById('app');
  const brandIconURL=brandAssets.icon;
  const appLogo=(className='brand-icon')=>'<img class="'+className+'" src="'+brandIconURL+'" alt="" width="44" height="44" decoding="async">';
  const state = { user:null, health:null, stores:[], storageConfigured:false, csv:null, preview:null, taxonomy:null, route:'', page:1, renderGeneration:0 };
  let navigationController;
  const photoURLCache=new Map();
  const displayDate=new Intl.DateTimeFormat('en-PH',{timeZone:'Asia/Manila',month:'short',day:'numeric',year:'numeric',hour:'numeric',minute:'2-digit'});
  const clockDateFormat=new Intl.DateTimeFormat('en-PH',{timeZone:'Asia/Manila',weekday:'short',month:'short',day:'numeric',year:'numeric'});
  const clockTimeFormat=new Intl.DateTimeFormat('en-PH',{timeZone:'Asia/Manila',hour:'numeric',minute:'2-digit',second:'2-digit',hour12:true});
  let clockOffset=0,clockSyncedAt=0;
  function tickLiveClock(){
    if(document.visibilityState==='hidden')return;
    const clock=document.getElementById('live-clock');if(!clock)return;
    const now=new Date(Date.now()+clockOffset),dateText=clockDateFormat.format(now),timeText=clockTimeFormat.format(now);
    const dateNode=clock.querySelector('[data-clock-date]'),timeNode=clock.querySelector('[data-clock-time]');
    if(dateNode.textContent!==dateText)dateNode.textContent=dateText;
    if(timeNode.textContent!==timeText)timeNode.textContent=timeText;
    clock.dateTime=now.toISOString();
  }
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
    layers:'<path d="m12 3 9 5-9 5-9-5 9-5Z"/><path d="m3 12 9 5 9-5"/>',
    book:'<path d="M4 19.5V5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2z"/><path d="M8 7h8M8 11h6"/>',
    trash:'<path d="M4 7h16M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2m2 0v12a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V7M10 11v6M14 11v6"/>',
    bell:'<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9M13.73 21a2 2 0 0 1-3.46 0"/>',
    chat:'<path d="M21 11.5a8.38 8.38 0 0 1-.9 3.8 8.5 8.5 0 0 1-7.6 4.7 8.38 8.38 0 0 1-3.8-.9L3 21l1.9-5.7a8.38 8.38 0 0 1-.9-3.8 8.5 8.5 0 0 1 4.7-7.6 8.38 8.38 0 0 1 3.8-.9h.5a8.48 8.48 0 0 1 8 8v.5Z"/>',
  };
  const icon = name => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(icons[name]||icons.clipboard)+'</svg>';
  const esc = value => String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
  const admin = () => state.user?.role==='Regional Manager';
  const auditor = () => admin()||state.user?.role==='RS Audit';
  const reviewer = () => state.user?.role==='RS Audit';
  const storeUser = () => ['Store Manager','Store Officer'].includes(state.user?.role);
  const date = value => displayDate.format(new Date(value));
  const lateBy=(from,to)=>{let ms=new Date(from).getTime()-new Date(to).getTime();if(!(ms>0))return '';const d=Math.floor(ms/864e5);ms-=d*864e5;const h=Math.floor(ms/36e5);ms-=h*36e5;const m=Math.floor(ms/6e4);const parts=[];if(d)parts.push(d+'d');if(h)parts.push(h+'h');if(!d&&m)parts.push(m+'m');return parts.join(' ')||'under 1m';};
  const lateBadge=(submittedLate,submittedAt,deadline)=>(submittedLate&&submittedAt)?'<span class="badge late">Late · '+esc(lateBy(submittedAt,deadline))+'</span>':'';
  const labels = {not_submitted:'Not submitted',pending_review:'Pending review',needs_correction:'Needs correction',verified:'Executed / Verified'};
  const badge = (status,text) => '<span class="badge '+esc(status)+'">'+esc(text||labels[status]||status)+'</span>';
  const button = (text,action,cls='',ico='',attributes='') => '<button class="btn '+cls+'" data-action="'+action+'" '+attributes+'>'+(ico?icon(ico):'')+text+'</button>';
  // Per-RS notification bell: shows the count of stores' unread comments and opens the list.
  const commentBell = (auditId,count) => count>0 ? '<button class="rs-bell" data-action="rs-comments:'+auditId+'" aria-label="'+count+' unread comment'+(count===1?'':'s')+' — view stores" title="Unread comments">'+icon('bell')+'<span class="rs-bell-count">'+(count>99?'99+':count)+'</span></button>' : '';
  async function api(path,options={}) {
    const headers = {...options.headers};
    const signal=options.signal || (!options.method || options.method==='GET' ? navigationController?.signal : undefined);
    if(options.body && typeof options.body!=='string') { headers['Content-Type']='application/json'; options.body=JSON.stringify(options.body); }
    if(state.user?.csrf) headers['X-CSRF-Token']=state.user.csrf;
    const r = await fetch('/api'+path,{...options,headers,signal,credentials:'same-origin',cache:'no-store'});
    const body = await r.json().catch(()=>({error:'The server returned an unreadable response.'}));
    if(signal?.aborted)throw new DOMException('Navigation cancelled.','AbortError');
    if(Number.isFinite(body.serverTime)){clockOffset=body.serverTime-Date.now();clockSyncedAt=Date.now();tickLiveClock();}
    if(!r.ok) { if(r.status===401 && state.user && !path.startsWith('/auth/')) {state.user=null;location.hash='#/login';} const error=new Error(body.error||'Request failed.');error.existingAuditId=body.existingAuditId;throw error; }
    return body;
  }
  function toast(text) { document.querySelector('.toast')?.remove(); const el=document.createElement('div');el.className='toast';el.setAttribute('role','status');el.textContent=text;document.body.append(el);setTimeout(()=>el.remove(),6000); }
  function errorIn(form,e) { let box=form.querySelector('.formerror');if(!box){box=document.createElement('div');box.className='formerror';box.setAttribute('role','alert');form.prepend(box);}box.textContent=e.message;if(e.existingAuditId){const link=document.createElement('a');link.className='btn btn-small';link.style.marginTop='10px';link.href='#/audits/'+encodeURIComponent(e.existingAuditId);link.textContent='Open existing RS';box.append(document.createElement('br'),link);}box.scrollIntoView({block:'nearest'}); }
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
    if(auditor()) nav.push(['categories','layers','Categories']);
    if(admin()) nav.push(['stores','store','Store directory'],['users','users','Account approvals'],['activity','clock','Activity log'],['settings','settings','Setup & maintenance']);
    nav.push(['guide','book','User guide']);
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
      tickLiveClock();
      return;
    }
    root.innerHTML='<div class="shell"><aside class="sidebar"><a class="brand" href="#/dashboard">'+appLogo()+'<span><strong>PG RS Execution</strong><small>RETAIL STANDARDS</small><small class="brand-region">CMNV Region</small></span></a><div class="nav-label">WORKSPACE</div><nav class="nav">'+nav.map(([path,ico,label])=>'<a href="#/'+path+'" class="'+(active===path?'active':'')+'">'+icon(ico)+label+'</a>').join('')+' </nav><div class="side-bottom"><div class="user-row"><span class="avatar">'+esc(state.user.name.split(' ').map(x=>x[0]).slice(0,2).join(''))+'</span><div><strong style="font-size:12px">'+esc(state.user.name)+'</strong><small>'+esc(state.user.role)+'</small></div></div><button class="btn sidebar-install" id="install-sidebar" hidden>Install app</button><button class="logout" data-action="logout">Sign out →</button></div></aside><div class="workspace"><header class="topbar"><button class="mobile-menu" data-action="menu" aria-label="Toggle navigation">'+icon('menu')+'</button><span class="mobile-brand">'+appLogo('header-icon')+'<span>PG RS Execution</span></span><small class="muted">Retail operations / '+esc(nav.find(x=>x[0]===active)?.[2]||'Execution details')+'</small><div class="top-right"><time class="live-clock" id="live-clock" aria-live="off" title="Asia/Manila"><span data-clock-date></span><strong data-clock-time></strong></time><button class="btn btn-small" id="install" hidden>Install app</button></div></header><div id="offline" class="offline" '+(navigator.onLine?'hidden':'')+'>You’re offline. Reconnect to load or save changes.</div><main class="main" id="main">'+content+'</main></div></div>';
    const dismiss=document.createElement('button');dismiss.className='mobile-dismiss';dismiss.dataset.action='menu';dismiss.setAttribute('aria-label','Close navigation');dismiss.textContent='×';document.querySelector('.sidebar').prepend(dismiss);
    const shade=document.createElement('button');shade.className='drawer-shade';shade.dataset.action='menu';shade.setAttribute('aria-label','Close navigation');document.querySelector('.shell').prepend(shade);
    state.visibleRoute=state.route;
    tickLiveClock();
    wireInstall();
  }
  function authPage(register=false) {
    const configured=state.health?.databaseConfigured;
    root.innerHTML='<div class="auth-page"><section class="auth-story"><a class="brand" href="#/login">'+appLogo()+'<span><strong>PG RS Execution</strong><small>RETAIL STANDARDS</small><small class="brand-region">CMNV Region</small></span></a><div class="auth-copy"><div class="eyebrow">ONE STANDARD. EVERY STORE.</div><h1>Retail standards.<br><em>Executed<br>with clarity.</em></h1><p>From the first instruction to the final review, keep every store working to the same standard.</p><div class="auth-workflow">'+[['01','clipboard','Issue the standard','Clear instructions, memo photos and deadlines.'],['02','store','Capture store execution','One shared submission, with photo evidence.'],['03','check','Review with confidence','A clear record of execution and corrections.']].map(([n,ico,title,copy])=>'<div class="auth-step"><span class="step-number">'+n+'</span><span class="step-icon">'+icon(ico)+'</span><span><strong>'+title+'</strong><small>'+copy+'</small></span></div>').join('')+'</div></div><div class="auth-footer">PG RS EXECUTION · RETAIL OPERATIONS WORKSPACE</div></section><section class="auth-form"><div class="auth-inner"><div class="eyebrow" style="margin-bottom:15px">'+(register?'JOIN YOUR TEAM':'WELCOME BACK')+'</div><h2>'+(register?'Request an account':'Sign in to your workspace')+'</h2><p class="muted">'+(register?'Your Regional Manager will approve your position and store access.':'Monitor standards. Capture execution. Keep stores aligned.')+'</p>'+
      (!configured?'<div class="notice"><strong>Your workspace is ready to connect.</strong><br>Configure the cloud database before creating accounts or signing in.</div><div class="checklist"><span>1. Connect Neon with DATABASE_URL</span><span>2. Set APP_ORIGIN to your website address</span><span>3. Set ADMIN_EMAIL and ADMIN_PASSWORD</span><span>4. Connect your private Cloudflare R2 bucket</span></div><p class="muted" style="font-size:12px">Setup details are included at the beginning of index.js. No sample accounts or records are created.</p>':
      (!register&&state.registrationReceipt?'<div class="notice info" role="status"><strong>Account request received</strong><br><span>'+esc(state.registrationReceipt)+' is awaiting Regional Manager approval.</span></div>':'')+'<form id="'+(register?'register':'login')+'">'+(register?field('Full name','name','text','','required maxlength="100" autocomplete="name"'):'')+field('Email address','email','email','','required autocomplete="email"')+field('Password','password','password','','required '+(register?'maxlength="72" ':'')+'autocomplete="'+(register?'new-password':'current-password')+'"')+(register?field('Confirm password','confirmPassword','password','','required maxlength="72" autocomplete="new-password" aria-describedby="password-match-hint"')+'<p id="password-match-hint" role="status" aria-live="polite" style="font-size:12px;margin-top:-8px"></p>':'')+(register?select('Requested position','role',['Store Manager','Store Officer','Area Manager','RS Audit'])+'<div id="registration-stores"><div class="field"><label for="store-search">Find your store</label><input id="store-search" placeholder="Search area, store ID or store name"></div><div id="store-picker"></div></div><p class="muted" style="font-size:11px">Store users select one store; Area Managers can select multiple stores.</p>':'')+'<button class="btn btn-yellow" type="submit">'+(register?'Request access':'Sign in')+icon('arrow')+'</button></form><div class="auth-switch">'+(register?'Already approved? <a href="#/login">Sign in</a>':'New to PG RS Execution? <a href="#/register">Request an account</a>')+'</div>')+'</div></section></div>';
    if(register&&configured) mountStorePicker(document.getElementById('store-picker'),[],'single').catch(e=>{if(e.name!=='AbortError'&&document.getElementById('register'))errorIn(document.getElementById('register'),e);});
  }
  let storeListCache=null;
  async function fetchStores(search='') {
    if(storeListCache&&storeListCache.search===search&&storeListCache.expires>Date.now())return storeListCache.rows;
    const rows=await api('/public/stores?all=1&search='+encodeURIComponent(search));
    storeListCache={search,rows,expires:Date.now()+60000};return rows;
  }
  async function mountStorePicker(container,selected=[],mode='multiple',search='') {
    const rows=await fetchStores(search);
    if(!container.isConnected)return;
    if(container.id==='store-picker')mode=document.getElementById('role').value==='Area Manager'?'multiple':'single';
    container.innerHTML='<div class="store-checks">'+(rows.length?rows.map(s=>'<label><input type="'+(mode==='single'?'radio':'checkbox')+'" name="storeIds" value="'+s.id+'" '+(selected.includes(s.id)?'checked':'')+'><span><strong>'+esc(s.code)+'</strong> · '+esc(s.name)+'<br><small>'+esc(s.area)+'</small></span></label>').join(''):'<p class="muted">No matching active stores. Ask your admin to add or import stores.</p>')+'</div>';
  }
  function overviewBrief(stats){
    const percent=stats.total?Math.round(stats.verified/stats.total*100):0,circumference=2*Math.PI*44;
    const scope=auditor()?'Across all assigned store executions':state.stores.length>2?state.stores.length+' assigned stores':state.stores.map(store=>store.name).join(' · ')||'Your assigned store executions';
    const heading=stats.total?'Store execution at a glance.':'Your next standard starts here.';
    const copy=stats.total?(stats.overdue?stats.overdue+' unverified execution'+(stats.overdue===1?' is':'s are')+' past the deadline. Open your standards to follow up.':stats.pending?stats.pending+' execution'+(stats.pending===1?' is':'s are')+' awaiting RS Audit review.':'Keep track of photo submissions, corrections and verified execution.'):'Issue clear instructions, collect photo evidence and keep every store aligned.';
    return '<section class="overview-brief" aria-label="Execution summary"><div class="brief-content"><div class="brief-kicker">Retail operations workspace</div><h2>'+heading+'</h2><p>'+esc(copy)+'</p><div class="brief-scope">'+icon('store')+'<span>'+esc(scope)+'</span></div></div><div class="completion-visual"><div class="completion-ring" role="img" aria-label="'+percent+' percent of assigned executions verified"><svg viewBox="0 0 108 108" fill="none" aria-hidden="true"><circle cx="54" cy="54" r="44" stroke="#edf1f6" stroke-width="7"/><circle cx="54" cy="54" r="44" stroke="#ffcf35" stroke-width="7" stroke-linecap="round" stroke-dasharray="'+circumference+'" stroke-dashoffset="'+(circumference*(1-percent/100))+'"/></svg><span class="ring-center"><strong>'+percent+'%</strong><small>Verified</small></span></div><div class="completion-detail"><strong>'+stats.verified+' of '+stats.total+'<br>executions verified</strong><span class="completion-key"><i></i>Current completion</span></div></div></section>';
  }
  async function dashboard(){
    const [stats,tasks]=await Promise.all([api('/dashboard'),api('/audits')]);
    if(state.route!=='dashboard')return;
    shell(head('Execution overview','A clear view of retail standards across your '+(auditor()?'stores.':'assigned stores.'),auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'')+overviewBrief(stats)+
      (!state.storageConfigured?'<div class="notice"><strong>Photo storage needs connecting.</strong> '+(admin()?'Open Setup & maintenance to see the required configuration.':'Your admin needs to connect photo storage before pictures can be uploaded.')+'</div>':'')+
      '<div class="stats">'+[['Assigned stores',stats.stores,'clipboard','Unique stores in your scope'],['Executed / Verified',stats.verified,'check','Reviewed and confirmed'],['Pending review',stats.pending,'clock','Waiting for RS Audit'],['Overdue',stats.overdue,'clock','Unverified past the deadline']].map(([label,count,ico,caption],i)=>'<div class="stat '+(i===1?'gold':'')+'"><small>'+label+'</small><span class="stat-icon">'+icon(ico)+'</span><strong>'+count+'</strong><div class="caption">'+caption+'</div></div>').join('')+'</div><div class="panelhead"><div><h2>Latest retail standards</h2><p>Instructions, deadlines and store progress</p></div><a class="btn btn-small" href="#/audits">View all '+icon('arrow')+'</a></div>'+taskCards(tasks.items));
  }
  function taskCards(items){
    if(!items.length)return '<div class="panel">'+empty('Your standards start here',auditor()?'Create your first retail standard and assign it to stores.':'Retail standards assigned to your store will appear here.',auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'')+'</div>';
    return '<div class="grid">'+items.map(t=>{
      const pct=Math.round(t.verified_count/Math.max(1,t.store_count)*100),complete=t.verified_count===t.store_count,past=new Date(t.deadline)<new Date();
      const deleted=!!t.deleted_at,status=deleted?'deleted':complete?'verified':past?'overdue':'pending_review';
      return '<article class="task"><div class="task-top"><span class="task-symbol">'+icon('clipboard')+'</span><span class="task-top-right">'+(deleted?'':commentBell(t.id,t.unread_comments))+badge(status,deleted?'Deleted':complete?'Completed':past?'Past original deadline':'In progress')+'</span></div><div class="task-body"><h3>'+esc(t.title)+'</h3>'+(t.category?'<div class="task-taxon">'+esc(t.category)+' · '+esc(t.department)+' · '+esc(t.subdepartment)+'</div>':'')+(auditor()&&!deleted&&!t.memo_count?'<div class="task-nomemo">⚠ No memo picture yet</div>':'')+'<p class="desc">'+esc(t.instructions)+'</p><div class="task-deadline">'+icon('clock')+'<span><strong>EXECUTION DEADLINE</strong>'+esc(date(t.deadline))+'<br><strong style="margin-top:7px">POSTED</strong>'+esc(date(t.created_at))+'</span></div><div class="task-progress-wrap"><div class="task-progress-label"><span>'+t.verified_count+' of '+t.store_count+' stores verified</span><strong>'+pct+'%</strong></div><div class="progress" role="progressbar" aria-label="Verified store executions" aria-valuenow="'+pct+'" aria-valuemin="0" aria-valuemax="100"><span style="width:'+pct+'%;'+(complete?'background:#2e8b63':'')+'"></span></div></div></div><div class="taskfoot"><span class="muted">'+esc(t.pending_count?t.pending_count+' awaiting review':t.creator)+'</span>'+(deleted?'<span class="actions">'+button('Restore RS','restore-audit:'+t.id,'btn-small')+button('Delete permanently','purge-audit:'+t.id,'btn-small btn-danger')+'</span>': '<a href="#/audits/'+t.id+'">View standard '+icon('arrow')+'</a>')+'</div></article>';
    }).join('')+'</div>';
  }
  async function audits(){
    const deleted=reviewer()&&state.showDeletedRS;
    const r=await api('/audits?page='+state.page+(deleted?'&deleted=1':''));
    state.auditList=r.items;
    const actions=(reviewer()?button(deleted?'Active RS':'Deleted RS','toggle-deleted'):'')+(auditor()?button('Create retail standard','new-audit','btn-primary','plus'):'');
    shell(head(deleted?'Deleted retail standards':'Retail standards',deleted?'Restore deleted standards with their store evidence and review history.':'Every instruction, deadline and execution in one place.',actions)+(deleted?'<div class="notice info">Deleted standards are hidden from active workspaces. Restoring one preserves its original submissions and deadlines.</div>':'')+(deleted&&!r.items.length?'<div class="panel">'+empty('No deleted retail standards','Deleted standards will appear here so RS Audit can restore them.')+'</div>':taskCards(r.items))+pager(state.page,r.total,12));setPagerLimits(state.page,r.total,12);
  }
  function storeResults(r){
    return (r.items.length?'<div class="table-wrap"><table class="cards"><thead><tr><th>Area</th><th>Store ID</th><th>Store name</th><th>Status</th><th></th></tr></thead><tbody>'+r.items.map(s=>'<tr><td data-label="Area">'+esc(s.area)+'</td><td class="code" data-label="Store ID">'+esc(s.code)+'</td><td data-label="Store name"><strong>'+esc(s.name)+'</strong></td><td data-label="Status">'+badge(s.active?'approved':'rejected',s.active?'Active':'Inactive')+'</td><td class="cell-action">'+button('Manage','edit-store:'+s.id,'btn-small')+'</td></tr>').join('')+'</tbody></table></div>':empty('Add your store network','Import a CSV with Area, Store ID and Store Name, or add stores individually.',button('Import store list','import','btn-primary','upload')))+pager(state.page,r.total);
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
  function accountFilters(counts){
    const selected=state.userFilter||'pending';
    return [['pending','Pending',counts.pending],['approved','Approved',counts.approved],['rejected','Rejected',counts.rejected],['all','All accounts',counts.all_accounts]].map(([value,label,count])=>'<button class="btn btn-small '+(selected===value?'btn-primary':'')+'" data-action="user-filter:'+value+'" aria-pressed="'+(selected===value)+'">'+label+' ('+count+')</button>').join('');
  }
  function accountResults(result){
    const rows=result.items,filter=state.userFilter||'pending';
    if(!rows.length)return empty(filter==='pending'?'No pending account requests':'No matching accounts',filter==='pending'?'Already registered emails will not create another request. Check All accounts to find an existing account and its status.':'Search by name or email, or choose another status.',filter==='pending'?button('View all accounts','user-filter:all','btn-primary'):'')+pager(state.page,result.total);
    return '<div class="table-wrap"><table class="cards"><thead><tr><th>Member</th><th>Position</th><th>Stores</th><th>Status</th><th></th></tr></thead><tbody>'+rows.map(u=>'<tr><td data-label="Member"><strong>'+esc(u.name)+'</strong><small>'+esc(u.email)+'</small></td><td data-label="Position">'+esc(u.role)+'</td><td data-label="Stores">'+esc(u.stores.map(s=>s.code).join(', ')||(u.role==='RS Audit'||u.role==='Regional Manager'?'All stores':'No store assigned'))+'</td><td data-label="Status">'+badge(u.status)+'</td><td class="cell-action">'+button('Review access','edit-user:'+u.id,'btn-small')+'</td></tr>').join('')+'</tbody></table></div>'+pager(state.page,result.total);
  }
  async function users(){
    const result=await api('/admin/users?meta=1&status='+(state.userFilter||'pending')+'&search='+encodeURIComponent(state.userSearch||'')+'&page='+state.page);
    state.userRows=result.items;state.approvalsRefreshed=Date.now();
    const summary=result.total+' matching accounts · '+result.counts.pending+' awaiting approval overall';
    if(document.getElementById('account-results')){
      document.getElementById('account-results').innerHTML=accountResults(result);
      document.getElementById('account-filters').innerHTML=accountFilters(result.counts);
      document.getElementById('account-summary').textContent=summary;
      setPagerLimits(state.page,result.total);return;
    }
    shell(head('Account approvals','Approve each person’s position and store access before they can sign in.',button('Refresh list','refresh','btn-primary'))+
      '<div class="panel"><div class="panelhead"><h2>Team access</h2></div><div class="actions" id="account-filters" style="margin-bottom:18px">'+accountFilters(result.counts)+'</div><div class="toolbar"><input class="search" id="account-search" aria-label="Search accounts" placeholder="Search name or email address" value="'+esc(state.userSearch||'')+'"><span class="muted" id="account-summary" style="font-size:12px;align-self:center">'+summary+'</span></div><div id="account-results">'+accountResults(result)+'</div></div>');setPagerLimits(state.page,result.total);
  }
  async function userModal(userId){const u=state.userRows.find(u=>u.id===userId);modal('Review account access','<form id="user-form" data-id="'+u.id+'"><p><strong>'+esc(u.name)+'</strong><br><small>'+esc(u.email)+'</small></p>'+select('Approved position','role',['Store Manager','Store Officer','Area Manager','RS Audit','Regional Manager'],u.role)+select('Account status','status',[['pending','Awaiting approval'],['approved','Approved'],['rejected','Rejected / access suspended']],u.status)+'<div class="field"><label>Assigned stores</label><div id="user-store-picker"><span class="spinner"></span>Loading stores…</div><small>Store Managers and Store Officers: one store. Area Managers: multiple stores. RS Audit and Regional Manager: access across all stores.</small></div><button class="btn btn-primary" type="submit">Save access</button></form>'+(u.id!==state.user.id?'<div class="danger-zone"><h3>Delete permanently</h3><p>Remove this account and its store assignments for good. Only accounts that have not created retail standards or execution records can be deleted; otherwise reject the account instead to block sign-in.</p>'+button('Delete this account permanently','delete-user:'+u.id,'btn-danger','trash')+'</div>':''));await mountStorePicker(document.getElementById('user-store-picker'),u.stores.map(s=>s.id));}
  function deleteUserModal(userId){const u=state.userRows.find(u=>u.id===userId);if(!u)return;modal('Delete account permanently?','<div class="notice warn">This permanently removes <strong>'+esc(u.name)+'</strong> ('+esc(u.email)+') and their store assignments. This cannot be undone.</div><p class="muted" style="font-size:13px">If this account has created retail standards or execution records, deletion is blocked — reject the account instead.</p><div class="actions">'+button('Keep account','close')+button('Delete permanently','confirm-delete-user:'+u.id,'btn-danger','trash')+'</div>');}
  async function loadTaxonomy(force){ if(!force&&state.taxonomy)return state.taxonomy; state.taxonomy=await api('/taxonomy'); return state.taxonomy; }
  function taxonOptions(items,current,placeholder){ return '<option value="">'+esc(placeholder)+'</option>'+items.map(i=>'<option value="'+i.id+'"'+(i.id===current?' selected':'')+'>'+esc(i.name)+'</option>').join(''); }
  function taxonomySelects(prefix,sel){
    sel=sel||{};
    const cats=(state.taxonomy&&state.taxonomy.categories)||[];
    const cat=cats.find(c=>c.id===sel.categoryId), deps=cat?cat.departments:[];
    const dep=deps.find(d=>d.id===sel.departmentId), subs=dep?dep.subdepartments:[];
    const sl=(label,level,name,items,current,disabled,placeholder)=>'<div class="field"><label for="'+prefix+'-'+level+'">'+label+'</label><select id="'+prefix+'-'+level+'" name="'+name+'" data-taxon="'+level+'" data-taxon-prefix="'+prefix+'" required'+(disabled?' disabled':'')+'>'+taxonOptions(items,current||'',placeholder)+'</select></div>';
    return '<div class="field-row">'+sl('Category','category','categoryId',cats,sel.categoryId,false,'Select a category')+sl('Department','department','departmentId',deps,sel.departmentId,!cat,cat?'Select a department':'Select a category first')+'</div>'+sl('Sub-department','subdepartment','subdepartmentId',subs,sel.subdepartmentId,!dep,dep?'Select a sub-department':'Select a department first');
  }
  function onTaxonomyCascade(selectEl){
    const prefix=selectEl.dataset.taxonPrefix,level=selectEl.dataset.taxon,scope=selectEl.form||document;
    const catSel=scope.querySelector('#'+prefix+'-category'),depSel=scope.querySelector('#'+prefix+'-department'),subSel=scope.querySelector('#'+prefix+'-subdepartment');
    const cats=(state.taxonomy&&state.taxonomy.categories)||[];
    if(level==='category'&&depSel){
      const cat=cats.find(c=>c.id===catSel.value);
      depSel.innerHTML=taxonOptions(cat?cat.departments:[],'',cat?'Select a department':'Select a category first');depSel.disabled=!cat;
      if(subSel){subSel.innerHTML=taxonOptions([],'','Select a department first');subSel.disabled=true;}
    } else if(level==='department'&&subSel){
      const cat=cats.find(c=>c.id===catSel.value),dep=cat&&cat.departments.find(d=>d.id===depSel.value);
      subSel.innerHTML=taxonOptions(dep?dep.subdepartments:[],'',dep?'Select a sub-department':'Select a department first');subSel.disabled=!dep;
    }
  }
  async function categoriesPage(){
    await loadTaxonomy(true);
    const cats=state.taxonomy.categories;
    const catOpts='<option value="">Select a category</option>'+cats.map(c=>'<option value="'+c.id+'">'+esc(c.name)+'</option>').join('');
    const tree=cats.length?cats.map(c=>'<div class="tax-cat"><strong>'+esc(c.name)+'</strong>'+(c.departments.length?'<ul>'+c.departments.map(d=>'<li>'+esc(d.name)+(d.subdepartments.length?' — <small>'+d.subdepartments.map(s=>esc(s.name)).join(', ')+'</small>':' <small class="muted">no sub-departments</small>')+'</li>').join('')+'</ul>':'<p class="muted" style="font-size:12px;margin:6px 0 0">No departments yet.</p>')+'</div>').join(''):empty('No categories yet','Add a category below, or import a CSV with Category, Department Name and Sub-Department Name.');
    shell(head('Categories','Manage the Category → Department → Sub-department list used when creating retail standards.',button('Import CSV','taxonomy-import','btn-yellow','upload'))+
      '<div class="panel"><h2>Add entries</h2><p class="muted" style="font-size:12px;margin-bottom:16px">Regional Manager and RS Audit can add entries. Departments belong to a category; sub-departments belong to a department.</p><div class="field-row">'+
        '<form id="add-category-form"><label for="new-cat">New category</label><div class="tax-row"><input id="new-cat" name="name" required maxlength="120" placeholder="Category name"><button type="submit" class="btn btn-primary btn-small">Add</button></div></form>'+
        '<form id="add-department-form"><label for="new-dep">New department</label><div class="tax-row"><select name="categoryId" required aria-label="Category">'+catOpts+'</select><input id="new-dep" name="name" required maxlength="120" placeholder="Department name"><button type="submit" class="btn btn-primary btn-small">Add</button></div></form>'+
      '</div>'+
      '<form id="add-subdepartment-form" style="margin-top:14px"><label for="new-sub">New sub-department</label><div class="tax-row"><select id="tsub-category" data-taxon="category" data-taxon-prefix="tsub" aria-label="Category">'+catOpts+'</select><select id="tsub-department" name="departmentId" data-taxon="department" data-taxon-prefix="tsub" required disabled aria-label="Department"><option value="">Select a category first</option></select><input id="new-sub" name="name" required maxlength="120" placeholder="Sub-department name"><button type="submit" class="btn btn-primary btn-small">Add</button></div></form>'+
      '</div>'+
      '<div class="panel"><h2>Current list</h2>'+tree+'</div>');
  }
  function taxonomyImportModal(){state.taxCsv=null;state.taxPreview=null;modal('Import categories','<p class="muted" style="font-size:13px">Upload a UTF-8 CSV with these columns, in this order.</p><div class="table-wrap" style="margin-bottom:16px"><table><thead><tr><th>Category</th><th>Department Name</th><th>Sub-Department Name</th></tr></thead><tbody><tr><td>Beverages</td><td>Soft Drinks</td><td>Carbonated</td></tr></tbody></table></div><div class="dropzone">'+icon('upload')+'<br><label class="btn btn-primary file-label">Choose CSV file<input type="file" id="taxonomy-csv" accept=".csv,text/csv" hidden></label><p>Up to 5,000 rows · 1 MB maximum</p></div><p class="muted" style="font-size:12px">From Excel, choose <strong>Save As → CSV UTF-8</strong>. Existing entries are kept; new ones are added.</p><div id="taxonomy-import-result"></div>',true);}
  async function taxonomyImportPreview(file){
    if(file.size>1024*1024)throw new Error('Choose a CSV smaller than 1 MB.');
    state.taxCsv=await file.text();state.taxPreview=await api('/taxonomy/import-preview',{method:'POST',body:{csv:state.taxCsv}});
    const r=state.taxPreview;
    modal('Review category import','<div class="import-summary"><div><strong>'+r.categories+'</strong>Categories</div><div><strong>'+r.departments+'</strong>Departments</div><div><strong>'+r.subdepartments+'</strong>Sub-departments</div></div><div class="table-wrap" style="max-height:350px"><table><thead><tr><th>Category</th><th>Department</th><th>Sub-department</th></tr></thead><tbody>'+r.rows.map(x=>'<tr><td>'+esc(x.category)+'</td><td>'+esc(x.department)+'</td><td>'+esc(x.subdepartment)+'</td></tr>').join('')+'</tbody></table></div>'+(r.total>r.rows.length?'<p class="muted" style="font-size:12px;margin-top:10px">Showing first '+r.rows.length+' of '+r.total+' rows.</p>':'')+'<div class="notice info" style="margin-top:14px">Existing entries are kept. New categories, departments and sub-departments are added.</div><div class="actions">'+button('Choose another file','taxonomy-import')+button('Import '+r.total+' rows','confirm-taxonomy-import','btn-yellow','check')+'</div>',true);
  }
  async function newAudit(){
    if(state.creatingAudit){toast('Please wait for the current RS creation to finish.');return;}
    await loadTaxonomy().catch(()=>{});
    const hasCats=((state.taxonomy&&state.taxonomy.categories)||[]).length>0;
    modal('Create retail standard','<form id="audit-form" data-request-id="'+crypto.randomUUID()+'">'+field('Retail standard title','title','text','','required maxlength="150" placeholder="e.g. Holiday display execution"')+textarea('Instructions','instructions','','required maxlength="12000" placeholder="Explain what stores need to execute and photograph."')+
      (hasCats?taxonomySelects('rs'):'<div class="notice">No categories yet. '+(auditor()?'Add Category, Department and Sub-department on the <a href="#/categories">Categories</a> page (or import a CSV) before creating a retail standard.':'Ask RS Audit to set up categories first.')+'</div>')+
      field('Deadline · Philippine time','deadline','datetime-local','','required')+'<label class="checkbox"><input type="checkbox" name="allStores" id="all-stores">Assign to all currently active stores</label><div id="audit-store-picker"></div><div class="notice info">You can attach memo pictures after creating this standard. Duplicate clicks and retries will not create another RS.</div>'+(hasCats?'<button type="submit" class="btn btn-yellow">Create retail standard</button>':'<a class="btn btn-yellow" href="#/categories">Go to Categories</a>')+'</form>');
    const picker=document.getElementById('audit-store-picker');
    if(picker&&!document.getElementById('all-stores').checked)mountStorePicker(picker).catch(e=>{if(e.name!=='AbortError'&&document.getElementById('audit-form'))errorIn(document.getElementById('audit-form'),e);});
  }
  function localDeadline(value){return new Date(new Date(value).getTime()+8*3600000).toISOString().slice(0,16);}
  async function editAudit(){
    const a=state.audit.audit,value=localDeadline(a.deadline);
    await loadTaxonomy().catch(()=>{});
    modal('Edit retail standard','<form id="edit-audit-form" data-id="'+a.id+'" data-version="'+a.version+'" data-deadline-value="'+value+'" data-original-deadline="'+esc(a.deadline)+'">'+field('Retail standard title','title','text',a.title,'required maxlength="150"')+textarea('Instructions','instructions',a.instructions,'required maxlength="12000"')+taxonomySelects('ers',{categoryId:a.category_id,departmentId:a.department_id,subdepartmentId:a.subdepartment_id})+field('Deadline · Philippine time','deadline','datetime-local',value,'required')+'<small class="muted">Store-specific correction deadlines stay unchanged.</small>'+
      (state.audit.photos.length?'<div class="field" style="margin-top:22px"><label>Memo pictures</label><div class="photos memo-edit-photos">'+state.audit.photos.map(p=>'<div class="photo"><img data-photo-img="'+p.id+'" data-no-preview alt="'+esc(p.filename)+'" loading="lazy" style="cursor:default"><div><span title="'+esc(p.filename)+'">'+esc(p.filename)+'</span></div><label class="memo-removal"><input type="checkbox" name="removeMemoIds" value="'+p.id+'">Remove memo</label></div>').join('')+'</div><small>You can attach new memo pictures after saving.</small></div>':'')+
      '<div class="notice info" style="margin-top:20px">Changes apply to all assigned stores. Existing execution photos, submissions and review history are preserved. Use Assign stores to add more stores.</div><div class="actions"><button type="submit" class="btn btn-primary">Save changes</button>'+button('Cancel','close')+'</div></form>',true);
    await loadPhotos(state.audit.photos);
  }
  function deleteAuditModal(){
    const a=state.audit.audit;
    modal('Delete retail standard?','<p><strong>'+esc(a.title)+'</strong></p><p class="muted" style="font-size:12px">This removes the RS from active store workspaces and stops further execution changes. Photos, submissions and review history are retained.</p><div class="notice info">RS Audit can restore it from the Deleted RS list.</div><div class="actions">'+button('Delete RS','confirm-delete-audit:'+a.id,'btn-danger','', 'data-version="'+a.version+'"')+button('Cancel','close')+'</div>');
  }
  function permanentDeleteModal(auditId){
    const t=(state.auditList||[]).find(x=>x.id===auditId);
    const bits=t?[t.store_count+' store assignment'+(t.store_count===1?'':'s'),(t.memo_count||0)+' memo picture'+((t.memo_count||0)===1?'':'s')]:null;
    modal('Delete permanently?','<p><strong>'+(t?esc(t.title):'This retail standard')+'</strong></p><div class="notice warn">⚠ <strong>This cannot be undone.</strong> It permanently removes the retail standard and all of its data — every store submission, execution photo, memo picture, comment and review record'+(bits?' ('+esc(bits.join(' · '))+')':'')+' — and deletes the stored photos from cloud storage. It cannot be restored afterward.</div><p class="muted" style="font-size:12px">To keep the history, use Restore instead.</p><div class="actions">'+button('Delete permanently','confirm-purge-audit:'+auditId,'btn-danger')+button('Cancel','close')+'</div>');
  }
  // Filter the RS store list by whether each store has submitted for review.
  function rsFilterPills(active){
    return '<div class="rs-filter" id="rs-filter">'+[['','All'],['submitted','Submitted'],['unsubmitted','Not yet submitted']].map(([value,label])=>'<button class="btn btn-small '+((active||'')===value?'btn-primary':'')+'" data-action="rs-filter:'+value+'" aria-pressed="'+((active||'')===value)+'">'+label+'</button>').join('')+'</div>';
  }
  function rsStoreResults(r,a){
    if(!r.assignments.length)return '<p class="muted" style="font-size:12px;padding:10px 2px">'+(state.auditStoreSearch?'No stores match “'+esc(state.auditStoreSearch)+'”.':state.auditStoreFilter?'No stores match this filter.':'No stores assigned to this retail standard yet.')+'</p>';
    return '<div class="table-wrap"><table class="cards"><thead><tr><th>Store</th><th>Area</th><th>Status</th><th>Submission</th><th></th></tr></thead><tbody>'+r.assignments.map(s=>'<tr><td data-label="Store"><strong>'+esc(s.store_name)+'</strong><small>'+esc(s.store_code)+'</small>'+(s.unread_comments>0?'<span class="store-comments" title="'+s.unread_comments+' unread comment'+(s.unread_comments===1?'':'s')+'">'+icon('chat')+s.unread_comments+'</span>':'')+'</td><td data-label="Area">'+esc(s.area)+'</td><td data-label="Status">'+badge(s.status)+(s.awaiting_stock?badge('awaiting_stock','Pending · Out of stock'):'')+(s.exempt?badge('exempt','No execution'):'')+lateBadge(s.submitted_late,s.submitted_at,s.correction_deadline||a.deadline)+(s.status!=='verified'&&!s.submitted_late&&!s.exempt&&!s.awaiting_stock&&new Date(s.correction_deadline||a.deadline)<new Date()?' '+badge('overdue','Overdue'):'')+'</td><td data-label="Submission">'+esc(s.awaiting_stock&&!s.submitted_at?'Waiting for stock':(s.submitted_at?date(s.submitted_at):'Not yet submitted'))+(s.submitted_late&&s.submitted_at?'<small class="late-note">Late by '+esc(lateBy(s.submitted_at,s.correction_deadline||a.deadline))+'</small>':'')+(s.awaiting_stock?'<small>No deadline — awaiting stock</small>':(s.correction_deadline?'<small>Correction due '+esc(date(s.correction_deadline))+'</small>':''))+'</td><td class="cell-action"><a class="btn btn-small" href="#/assignments/'+s.id+'">Open '+icon('arrow')+'</a></td></tr>').join('')+'</tbody></table></div>'+pager(state.page,r.total);
  }
  async function openRsComments(auditId){
    try{
      const data=await api('/audits/'+auditId+'/comment-notifications',{signal:new AbortController().signal});
      const body=data.items.length
        ? '<p class="muted" style="font-size:12px;margin:0 0 14px">Stores with unread comments. Open one to read and reply — it clears from the bell once opened.</p><div class="notif-list">'+data.items.map(i=>'<button class="notif-item" data-action="open-assignment:'+i.assignment_id+'"><div class="notif-item-top"><strong>'+esc(i.store_name)+'</strong><span class="rs-bell-count">'+i.unread+'</span></div><small>'+esc(i.store_code)+' · '+esc(i.area)+' · '+esc(date(i.last_at))+'</small><p>'+esc(i.preview)+'</p></button>').join('')+'</div>'
        : '<p class="muted">No unread comments — you’re all caught up.</p>';
      modal('Stores with comments',body);
    }catch(e){if(e.name!=='AbortError')toast(e.message);}
  }
  async function auditDetail(auditId){
    if(state.auditSearchFor!==auditId){state.auditSearchFor=auditId;state.auditStoreSearch='';state.auditStoreFilter='';}
    const search=state.auditStoreSearch||'',filter=state.auditStoreFilter||'';
    const r=await api('/audits/'+auditId+'?page='+state.page+'&store='+encodeURIComponent(search)+'&filter='+encodeURIComponent(filter)),a=r.audit;state.audit=r;
    const existing=document.getElementById('rs-store-results');
    if(existing){existing.innerHTML=rsStoreResults(r,a);const fp=document.getElementById('rs-filter');if(fp)fp.outerHTML=rsFilterPills(filter);setPagerLimits(state.page,r.total);return;}
    shell('<a class="back" href="#/audits">'+icon('back')+'Retail standards</a>'+head(esc(a.title),(a.category?esc(a.category)+' › '+esc(a.department)+' › '+esc(a.subdepartment)+' · ':'')+'Deadline: '+esc(date(a.deadline))+' · Posted '+esc(date(a.created_at))+' · Philippine time',commentBell(a.id,a.unread_comments)+(auditor()?button('Assign stores','assign-stores','', 'store'):'')+(reviewer()?button('Edit RS','edit-audit')+button('Delete RS','delete-audit','btn-danger'):''))+'<div class="panel"><div class="eyebrow" style="margin-bottom:15px">EXECUTION INSTRUCTIONS</div><p class="instructions">'+esc(a.instructions)+'</p><div class="panelhead" style="margin-top:25px"><h3 style="margin:0">Memo attachments</h3>'+(auditor()?button('Attach memo pictures','upload-memo','btn-small','upload'):'')+'</div><div class="photos" id="memo-photos">'+(r.photos.length?photoCards(r.photos,false):(auditor()?'<div class="notice warn">⚠ <strong>No memo pictures attached yet.</strong> Add the memo or reference photos that show stores exactly what to execute.</div>':'<p class="muted" style="font-size:12px">No memo pictures attached.</p>'))+'</div></div><div class="panel"><div class="panelhead"><div><h2>Store execution</h2><p>Review progress and open each store’s shared submission</p></div></div><div class="toolbar"><input class="search" id="rs-store-search" aria-label="Search stores in this RS" placeholder="Search store name or ID" value="'+esc(search)+'">'+rsFilterPills(filter)+'</div><div id="rs-store-results">'+rsStoreResults(r,a)+'</div></div>');setPagerLimits(state.page,r.total);loadPhotos(r.photos);if(state.promptMemo===a.id){state.promptMemo=null;if(auditor()&&!r.photos.length)memoReminder();}
  }
  function photoCards(photos,remove){return photos.map(p=>'<div class="photo" data-photo="'+p.id+'"><img data-photo-img="'+p.id+'" alt="'+esc(p.filename)+'" loading="lazy"><div><span>'+esc(p.filename)+'</span>'+(remove?'<button data-action="remove-photo:'+p.id+'" aria-label="Remove '+esc(p.filename)+'">Remove</button>':'')+'</div></div>').join('');}
  async function openPhoto(photo){
    // The full image loads only now, so renew its link if the page has been open a while.
    const cached=photoURLCache.get(photo.id);
    try{
      const url=cached&&cached.expires>Date.now()?cached.url:(await api('/photos/'+photo.id+'/view')).url;
      modal(photo.filename,'<img class="full" alt="'+esc(photo.filename)+'" src="'+esc(url)+'">',true);
    }catch(e){if(e.name!=='AbortError')toast(e.message);}
  }
  async function loadPhotos(photos){
    const signal=navigationController?.signal;
    const attach=(photo,links)=>document.querySelectorAll('[data-photo-img="'+photo.id+'"]').forEach(img=>{
      img.decoding='async';img.src=links.thumbUrl||links.url;
      img.onclick=img.hasAttribute('data-no-preview')?null:()=>openPhoto(photo);
    });
    const missing=[];
    for(const photo of photos){
      const cached=photoURLCache.get(photo.id);
      if(cached&&cached.expires>Date.now())attach(photo,cached);else missing.push(photo);
    }
    let cursor=0;
    async function worker(){
      while(cursor<missing.length&&!signal?.aborted){
        const batch=missing.slice(cursor,cursor+40);cursor+=40;
        try{
          const response=await api('/photos/urls?ids='+batch.map(p=>p.id).join(','),{signal});
          const byId=new Map(response.items.map(p=>[p.id,p]));
          for(const photo of batch){const item=byId.get(photo.id);if(item){const links={url:item.url,thumbUrl:item.thumbUrl,expires:Date.now()+840000};photoURLCache.set(photo.id,links);attach(photo,links);}}
          while(photoURLCache.size>500)photoURLCache.delete(photoURLCache.keys().next().value);
        }catch(e){if(e.name==='AbortError')return;batch.forEach(p=>document.querySelector('[data-photo="'+p.id+'"]')?.setAttribute('title',e.message));}
      }
    }
    await Promise.all([worker(),worker()]);
  }
  async function assignmentDetail(assignmentId){
    const r=await api('/assignments/'+assignmentId+'?page='+state.page);r.receivedAt=performance.now();state.assignment=r;const a=r.assignment;
    shell('<a class="back" href="#/audits/'+a.audit_id+'">'+icon('back')+esc(a.title)+'</a>'+head(esc(a.store_name),esc(a.area)+' · '+esc(a.store_code)+' · Shared store submission',badge(a.status)+(a.awaiting_stock?badge('awaiting_stock','Pending · Out of stock'):'')+(a.exempt?badge('exempt','No execution'):'')+lateBadge(a.submitted_late,a.submitted_at,a.correction_deadline||a.deadline))+
      (a.awaiting_stock?'<div id="execution-window" class="notice warn"><strong>Pending — tagged out of stock by RS Audit.</strong> No deadline applies. Add or update photos and submit any time stock arrives; this submission will <strong>not</strong> be tagged late.</div>':'<div id="execution-window" class="notice '+(r.canEdit?'info':'')+'"><strong>'+(r.canEdit?'Open for store updates':'Submission locked for editing')+'</strong> · '+(a.correction_deadline?'Correction deadline: ':'Deadline: ')+esc(date(a.correction_deadline||a.deadline))+' (Philippine time). '+(r.canEdit?'Changes to submitted photos require you to submit again.':'RS Audit can reopen this submission with a correction deadline.')+'</div>')+'<div class="split"><div><div class="panel"><div class="panelhead"><div><h2>Execution photos</h2><p>'+r.photos.length+' current photos · no fixed total photo limit</p></div>'+(r.canEdit?button('Add photos','upload-execution','btn-primary btn-small','plus'):'')+'</div>'+(r.photos.length?'<div class="photos">'+photoCards(r.photos,r.canEdit)+'</div>':empty('Show your store’s execution','Add clear photos of the completed retail standard.',r.canEdit?button('Select photos','upload-execution','btn-primary','upload'):''))+(storeUser()?'<div class="actions" style="margin-top:20px">'+button('Submit for review','submit-execution','btn-yellow','check',r.canSubmit?'':'disabled aria-disabled="true"')+button('No execution to photograph','submit-note','','',r.canSubmitNote?'':'disabled aria-disabled="true"')+'</div><p id="execution-submit-hint" class="muted" role="status" style="font-size:12px;margin-top:12px"></p>':'')+'</div>'+
      '<div class="panel"><div class="panelhead"><h2>Submission history</h2></div>'+(r.revisions.length?r.revisions.map(v=>'<div class="timeline"><div style="display:flex;justify-content:space-between;gap:10px"><strong>Version '+v.version+' · '+v.photo_count+' photos</strong>'+button('View','revision:'+v.version,'btn-small')+'</div><small>'+esc(v.name)+' · '+esc(date(v.created_at))+'</small></div>').join(''):'<p class="muted" style="font-size:12px">Submitted versions will be preserved here.</p>')+'</div></div><div>'+
      (reviewer()?'<div class="panel"><h2>Audit review</h2><p class="muted" style="font-size:12px">Review the current submitted version. Corrections and prior photos stay in history.</p><div class="actions">'+(a.status==='pending_review'?button('Review submission','review','btn-primary','check'):'')+button('Reopen / extend','reopen')+(a.status!=='verified'?(a.awaiting_stock?button('Clear Pending tag','unhold'):button('Tag Pending (out of stock)','hold')):'')+'</div>'+(a.awaiting_stock?'<p class="muted" style="font-size:12px;margin-top:12px">This store is tagged Pending — out of stock. It has no deadline and can submit any time without being tagged late.</p>':'<p class="muted" style="font-size:12px;margin-top:12px">If this store cannot execute yet (e.g. out of stock), tag it Pending — it can then submit any time with no deadline and no late tag.</p>')+'</div>':'')+
      '<div class="panel"><div class="panelhead"><h2>Discussion</h2><small>Store & RS Audit</small></div>'+(state.user.role!=='Area Manager'?'<form id="comment-form">'+textarea('Add a comment or reply','body','','required maxlength="3000" placeholder="Discuss execution or explain a correction…"')+'<button class="btn btn-primary btn-small" type="submit">Post comment</button></form>':'<p class="muted" style="font-size:12px">Viewing access for your assigned store.</p>')+(r.comments.length?r.comments.map(c=>'<div class="comment"><div class="comment-head"><strong>'+esc(c.name)+'</strong><small>'+esc(date(c.created_at))+'</small></div><small>'+esc(c.role)+'</small><p>'+esc(c.body)+'</p></div>').join(''):'<p class="muted" style="font-size:12px;margin-top:22px">No comments yet.</p>')+pager(state.page,r.comments.length===50?state.page*50+1:(state.page-1)*50+r.comments.length)+'</div></div></div>');setPagerLimits(state.page,r.comments.length===50?state.page*50+1:(state.page-1)*50+r.comments.length);syncExecutionControls();loadPhotos(r.photos);
  }
  let executionDeadlineTimer;
  function syncExecutionControls(){
    clearTimeout(executionDeadlineTimer);
    const r=state.assignment;
    if(!r||state.route!=='assignments/'+r.assignment.id||!storeUser())return;
    const a=r.assignment,now=(r.serverTime||Date.now())+(performance.now()-r.receivedAt);
    const deadline=new Date(a.correction_deadline||a.deadline).getTime();
    const remaining=deadline-now,past=remaining<=0&&!a.awaiting_stock;
    const open=r.canEdit;
    const submit=document.querySelector('[data-action="submit-execution"]');
    if(submit){submit.disabled=!open||!r.canSubmit||!!state.submittingExecution;submit.setAttribute('aria-disabled',String(submit.disabled));}
    const noteBtn=document.querySelector('[data-action="submit-note"]');
    if(noteBtn){noteBtn.disabled=!open||!r.canSubmitNote||!!state.submittingExecution;noteBtn.setAttribute('aria-disabled',String(noteBtn.disabled));}
    document.querySelectorAll('[data-action="upload-execution"],[data-action^="remove-photo:"]').forEach(b=>{b.disabled=!open;});
    const hint=document.getElementById('execution-submit-hint');
    if(hint)hint.textContent=!open?'This submission is locked. Ask RS Audit to reopen it.':
      a.awaiting_stock?(r.canSubmit?'Tagged Pending (out of stock) — submit your photos any time stock arrives. This will not be tagged late.':'Tagged Pending (out of stock) by RS Audit. Add photos when stock arrives, then Submit for review — no deadline, not tagged late.'):
      !r.photos.length?'Add execution photos, or — if this store has no execution to photograph — send a note for review instead (not tagged late).':
      !r.photoChanges?'Already sent for review. Add, replace or remove a photo before sending again.':
      past?'The deadline has passed — you can still submit, but it will be tagged LATE ('+(lateBy(now,deadline)||'under 1m')+' late).':'Your current photo changes are ready to submit.';
    const notice=document.getElementById('execution-window');
    if(notice&&open&&past){notice.className='notice warn';notice.innerHTML='<strong>Past deadline — new submissions are tagged late.</strong> '+(a.correction_deadline?'Correction deadline: ':'Deadline: ')+esc(date(a.correction_deadline||a.deadline))+' (Philippine time). You can still add photos and submit; the submission is marked late by how long it is past the deadline.';}
    if(!past&&open)executionDeadlineTimer=setTimeout(syncExecutionControls,Math.min(remaining+30,2147480000));
    if(open)executionDeadlineTimer=setTimeout(syncExecutionControls,Math.min(remaining+30,2147480000));
  }
  function noteSubmitModal(){modal('Send for review without photos','<div class="notice info">Use this when the standard does not apply to this store — nothing to execute or photograph. It will be sent to RS Audit for review and is <strong>not tagged late</strong>. RS Audit can reopen it if the store does need to execute.</div><form id="note-form">'+textarea('Notes / remarks','note','','required maxlength="3000" placeholder="e.g. Product not carried at this store, no allocation this cycle, no display space available."')+'<button type="submit" class="btn btn-yellow">Send for review</button></form>');}
  function holdModal(){modal('Tag store Pending (out of stock)','<div class="notice info">Use this when the store cannot execute yet — e.g. the item is out of stock or not delivered. The store can add or update photos and submit <strong>any time stock arrives, with no deadline</strong>, and the submission will <strong>not be tagged late</strong>.</div><form id="hold-form">'+textarea('Reason / remarks','reason','','required maxlength="3000" placeholder="e.g. No delivery yet on Hansung luncheon meat. Store will send photos once stock arrives."')+'<button type="submit" class="btn btn-primary">Tag Pending</button></form>');}
  function reviewModal(reopen=false){modal(reopen?'Reopen submission':'Review store execution','<form id="'+(reopen?'reopen-form':'review-form')+'">'+(reopen?'':select('Review outcome','status',[['verified','Executed / Verified'],['needs_correction','Needs correction']]))+textarea(reopen?'Reason for reopening':'Review comment','comment','','maxlength="3000" '+(reopen?'required':''))+field((reopen?'New correction deadline':'Correction deadline (required if correcting after deadline)')+' · Philippine time','deadline','datetime-local','',reopen?'required':'')+'<button type="submit" class="btn btn-primary">'+(reopen?'Reopen for correction':'Save review')+'</button></form>');}
  async function activity(){const rows=await api('/admin/activity?page='+state.page);shell(head('Activity log','Account decisions, store changes and execution history.')+'<div class="panel">'+(rows.length?'<div class="table-wrap"><table class="cards"><thead><tr><th>Activity</th><th>By</th><th>When · Philippine time</th><th>Details</th></tr></thead><tbody>'+rows.map(x=>'<tr><td data-label="Activity">'+esc(x.action.replace(/_/g,' '))+'</td><td data-label="By">'+esc(x.name||'System')+'</td><td data-label="When">'+esc(date(x.created_at))+'</td><td data-label="Details"><small style="max-width:300px;overflow-wrap:anywhere">'+esc(JSON.stringify(x.detail))+'</small></td></tr>').join('')+'</tbody></table></div>':empty('No recorded activity','Administrative actions will appear here.'))+pager(state.page,rows.length===50?state.page*50+1:(state.page-1)*50+rows.length)+'</div>');setPagerLimits(state.page,rows.length===50?state.page*50+1:(state.page-1)*50+rows.length);}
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
  function memoReminder(){modal('Attach memo pictures?','<p class="muted" style="font-size:13px">This retail standard has no memo pictures yet. Memo pictures show stores exactly what to execute and photograph. You can attach them now, or any time from this page.</p><div class="actions">'+button('Attach pictures now','upload-memo','btn-yellow','upload')+button('Skip for now','close')+'</div>');}
  async function showUpload(kind){
    loadCompression().catch(()=>{});
    const auditId=kind==='memo'?state.audit.audit.id:state.assignment.assignment.audit_id;
    modal(kind==='memo'?'Attach memo pictures':'Add execution photos','<p class="muted" style="font-size:13px">Photos are compressed on this device, previewed, then uploaded securely.</p><label class="checkbox"><input type="checkbox" id="detail-quality">Detail mode · up to 2400px / 2 MB per photo</label><div class="dropzone">'+icon('upload')+'<br><label class="btn btn-primary file-label">Choose pictures<input id="photo-files" type="file" accept="image/*" multiple hidden></label> <label class="btn file-label">Take a photo<input id="camera-file" type="file" accept="image/*" capture="environment" hidden></label><p>Standard mode: up to 1600px / 500 KB · aim for 350–450 KB</p></div><div id="upload-list" aria-live="polite"></div><div class="actions">'+button('Done','upload-done','btn-yellow')+'</div>');state.upload={kind,auditId,assignmentId:kind==='execution'?state.assignment.assignment.id:null,busy:false};
  }
  function compressJob(job,detail){
    if(job.filePromise)return job.filePromise;
    job.filePromise=(async()=>{
      const compressImage=await loadCompression();
      job.file=await compressImage(job.original,{maxSizeMB:detail?1.8:.45,maxWidthOrHeight:detail?2400:1600,useWebWorker:true,maxIteration:detail?10:8,initialQuality:detail?.82:.86,fileType:'image/webp',preserveExif:false,libURL:location.origin+'/compression.js',onProgress:p=>{if(job.onProgress)job.onProgress(p);}});
      return job.file;
    })().catch(e=>{job.filePromise=null;throw e;});
    return job.filePromise;
  }
  function prefetchSign(job,file,context,detail){
    if(job.uploaded||job.signPromise)return;
    if(job.signed&&job.signed.expires>Date.now())return;
    job.signPromise=api('/photos/presign',{method:'POST',body:{...context,bytes:file.size,contentType:file.type,filename:job.original.name,detail}})
      .then(s=>{s.expires=Date.now()+240000;job.signed=s;job.uploaded=false;job.signPromise=null;return s;})
      .catch(()=>{job.signPromise=null;});
  }
  function prepareAndPreview(job,detail,context){
    return new Promise((resolve,reject)=>{
      const original=job.original,url0=URL.createObjectURL(job.file||original),done=!!job.file;
      modal('Check photo clarity','<div class="upload-preview"><img id="pv-img" src="'+url0+'" alt="Photo preview"><div><strong>'+esc(original.name)+'</strong><p class="muted" style="font-size:12px" id="pv-meta">'+(done?Math.round(job.file.size/1024)+' KB · ready to upload':'Preparing photo on this device…')+'</p><div id="pv-compress"'+(done?' hidden':'')+' style="margin-top:8px"><progress id="pv-progress" max="100" value="0" style="width:100%"></progress><p class="muted" style="font-size:11px;margin-top:4px">Compressing… the Upload button turns on when this finishes.</p></div></div></div><img id="pv-full" src="'+url0+'" class="full" style="max-height:45dvh;margin-bottom:18px" alt="Photo detail preview"><div class="actions"><button class="btn btn-yellow" id="accept-photo"'+(done?'':' disabled aria-disabled="true"')+'>Upload this photo</button><button class="btn" id="skip-photo">Skip photo</button></div>',true);
      let currentUrl=url0,settled=false;
      const finish=value=>{if(settled)return;settled=true;job.onProgress=null;URL.revokeObjectURL(currentUrl);closeModal();resolve(value);};
      document.getElementById('skip-photo').onclick=()=>finish('skip');
      document.querySelector('.modal .close').onclick=()=>finish('skip');
      document.getElementById('accept-photo').onclick=()=>finish('accept');
      const onReady=file=>{
        const u=URL.createObjectURL(file),img=document.getElementById('pv-img'),full=document.getElementById('pv-full');
        if(img)img.src=u;if(full)full.src=u;URL.revokeObjectURL(currentUrl);currentUrl=u;
        const meta=document.getElementById('pv-meta');if(meta)meta.textContent=Math.round(file.size/1024)+' KB · ready to upload';
        const cmp=document.getElementById('pv-compress');if(cmp)cmp.hidden=true;
        const accept=document.getElementById('accept-photo');if(accept){accept.disabled=false;accept.setAttribute('aria-disabled','false');accept.focus();}
        prefetchSign(job,file,context,detail);
      };
      if(done){onReady(job.file);return;}
      job.onProgress=p=>{const bar=document.getElementById('pv-progress');if(bar)bar.value=p;};
      compressJob(job,detail).then(f=>{job.onProgress=null;if(!settled)onReady(f);},e=>{job.onProgress=null;if(!settled){settled=true;URL.revokeObjectURL(currentUrl);closeModal();reject(e);}});
    });
  }
  async function uploadFiles(files,retry=false){
    if(state.upload?.busy)return;
    const context={kind:state.upload.kind,auditId:state.upload.auditId,assignmentId:state.upload.assignmentId};
    const detail=retry?state.upload.detail:document.getElementById('detail-quality').checked;
    state.upload.detail=detail;state.upload.busy=true;
    const jobs=retry?files:[...files].map(f=>({original:f}));
    const uploadable=j=>j.original.type.startsWith('image/')&&j.original.size<=25*1024*1024;
    const failures=[];let completed=0;
    for(let i=0;i<jobs.length;i++){
      const job=jobs[i],original=job.original;
      try{
        if(!original.type.startsWith('image/'))throw new Error('Choose an image file.');
        if(original.size>25*1024*1024)throw new Error('Original photos must be smaller than 25 MB.');
        if(!job.approved){
          const next=jobs[i+1];if(next&&!next.file&&uploadable(next))compressJob(next,detail).catch(()=>{});
          if(await prepareAndPreview(job,detail,context)!=='accept')continue;
          job.approved=true;
        }
        const file=job.file;
        modal('Uploading photo','<p>'+esc(original.name)+'</p><progress id="upload-progress" max="100" value="0" style="width:100%"></progress><p class="muted" style="font-size:12px" id="upload-stage">Uploading directly to private storage…</p>');
        document.querySelector('.modal .close').disabled=true;
        if(job.signPromise)await job.signPromise.catch(()=>{});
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
  function guidePage(){
    const fill=c=>c==='navy'?'#10294c':c==='gold'?'#ffcf35':'#237b55',tcol=c=>c==='gold'?'#10294c':'#ffffff',rtcol=c=>c==='gold'?'#5a4a12':'#c9d7ea';
    const flow=[['1 · Create','RS Audit','navy'],['2 · Assign','RS Audit','navy'],['3 · Add photos','Store','gold'],['4 · Submit','Store','gold'],['5 · Review','RS Audit','navy'],['6 · Verified','Done','green']];
    const boxes=flow.map((s,i)=>{const x=12+164*i,cx=82+164*i;return '<rect x="'+x+'" y="20" width="140" height="60" rx="12" fill="'+fill(s[2])+'"/><text x="'+cx+'" y="46" text-anchor="middle" font-size="12.5" font-weight="700" fill="'+tcol(s[2])+'">'+s[0]+'</text><text x="'+cx+'" y="63" text-anchor="middle" font-size="9" letter-spacing=".5" fill="'+rtcol(s[2])+'">'+s[1].toUpperCase()+'</text>';}).join('');
    const arrows=[0,1,2,3,4].map(i=>'<line x1="'+(152+164*i)+'" y1="50" x2="'+(10+164*(i+1))+'" y2="50" stroke="#8aa0bd" stroke-width="2" marker-end="url(#gah)"/>').join('');
    const feedback='<path d="M738 80 C 738 158,410 158,410 82" fill="none" stroke="#d09a3a" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#gah2)"/><text x="574" y="150" text-anchor="middle" font-size="10" font-weight="600" fill="#9a6b22">Needs correction → store re-submits</text>';
    const svg='<div class="guide-flow"><svg viewBox="0 0 1000 172" role="img" aria-label="Retail standard lifecycle: create, assign, add photos, submit, review, verified, with a correction loop"><defs><marker id="gah" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0l6 3-6 3z" fill="#8aa0bd"/></marker><marker id="gah2" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto"><path d="M0 0l6 3-6 3z" fill="#d09a3a"/></marker></defs>'+arrows+feedback+boxes+'</svg></div>';
    const roles=[
      ['users','Regional Manager','Admin',['Approve new accounts','Manage the store directory (add / import stores)','Configure photo storage & run maintenance','Manage the Category list']],
      ['check','RS Audit','Reviewer & editor',['Create, edit, delete, restore & permanently delete standards','Build the Category → Department → Sub-department list (add or import CSV)','Attach memo pictures','Review submissions: Verify or request correction','Reopen or extend with a correction deadline']],
      ['grid','Area Manager','Read-only',['View standards and execution progress for assigned stores']],
      ['store','Store Manager / Officer','Executes',['Open each assigned standard','Add execution photos (compressed on your device)','Submit for review','Discuss corrections in comments']]];
    const roleCards=roles.map(r=>'<div class="role-card"><div class="role-head"><span class="role-ic">'+icon(r[0])+'</span><div><h3>'+r[1]+'</h3><small class="muted">'+r[2]+'</small></div></div><ul>'+r[3].map(x=>'<li>'+esc(x)+'</li>').join('')+'</ul></div>').join('');
    const steps=[
      ['Create the retail standard','RS Audit / Admin','Add a <strong>title</strong> and <strong>instructions</strong>, choose the <strong>Category → Department → Sub-department</strong>, set the <strong>execution deadline</strong> (Philippine time), and assign to all active stores or pick specific ones. Retries won’t create duplicates.'],
      ['Attach memo pictures','RS Audit','Add reference photos that show stores exactly what to execute. You’re prompted right after creating, and reminded on the standard until at least one is attached.'],
      ['Stores add execution photos','Store','Open the assigned standard and tap <strong>Add photos</strong>. Each photo is compressed on the device with a progress bar; <strong>Upload</strong> turns on once compression finishes. Check clarity, then upload.'],
      ['Submit for review','Store','Send the current photo set to RS Audit. After the deadline you can still submit — it is tagged <strong>Late · Nd Nh</strong>.'],
      ['RS Audit review','RS Audit','Mark <strong>Executed / Verified</strong>, or <strong>Needs correction</strong> with a correction deadline. RS Audit can also <strong>Reopen / extend</strong>. If corrections are requested the store re-submits (the loop above).'],
      ['Done, or clean up','RS Audit','Verified standards stay as the record. <strong>Delete</strong> hides a standard but keeps its history (restorable from Deleted RS). <strong>Delete permanently</strong> removes it and its photos for good.']];
    const stepHTML='<div class="guide-steps">'+steps.map((s,i)=>'<div class="guide-step"><div class="gnum">'+(i+1)+'</div><div><h3>'+esc(s[0])+'<span class="who">'+esc(s[1])+'</span></h3><p>'+s[2]+'</p></div></div>').join('')+'</div>';
    const ptable=(title,rows)=>'<h3 class="param-title">'+title+'</h3><div class="table-wrap"><table><tbody>'+rows.map(r=>'<tr><th class="param-key">'+r[0]+'</th><td>'+r[1]+'</td></tr>').join('')+'</tbody></table></div>';
    const params=ptable('Photos',[['Standard photo','Up to 1600 px · ~350–450 KB target · 500 KB max'],['Detail photo','Up to 2400 px · 2 MB max'],['Original file','Up to 25 MB before compression'],['Formats','JPEG, WebP or PNG · stored as WebP with auto thumbnails']])
      +ptable('Text &amp; structure',[['RS title','Up to 150 characters'],['Instructions','Up to 12,000 characters'],['Taxonomy','One Category, one Department and one Sub-department per standard'],['Category CSV','Columns: Category, Department Name, Sub-Department Name · 1–5,000 rows · each name ≤120 chars'],['Store CSV','Columns: Area, Store ID, Store Name · matching Store IDs update, omitted stores kept']])
      +ptable('Time &amp; deadlines',[['Time zone','Philippine time (Asia/Manila) throughout'],['Execution deadline','Set when the standard is created'],['Correction deadline','Optional · set by RS Audit when correcting or reopening'],['Late tagging','Submissions after the deadline are allowed and tagged Late · Nd Nh']])
      +ptable('Workflow',[['Standards list','12 per page'],['New accounts','Self-register, then wait for Regional Manager approval'],['Deletion','Delete = reversible (history kept) · Delete permanently = RS Audit, irreversible']]);
    const legend='<div class="guide-legend">'+[['not_submitted','No execution photos submitted yet'],['pending_review','Submitted — awaiting RS Audit review'],['needs_correction','RS Audit asked for changes'],['verified','Approved — executed and verified']].map(x=>'<span class="l">'+badge(x[0])+esc(x[1])+'</span>').join('')+'<span class="l"><span class="badge late">Late · 2d 3h</span>Submitted after the deadline</span><span class="l"><span class="badge overdue">Overdue</span>Past deadline, not yet submitted</span><span class="l"><span class="badge awaiting_stock">Pending · Out of stock</span>RS Audit tagged it; no deadline, submit when stock arrives</span></div>';
    shell(head('User guide','The complete PG RS Execution process, roles and parameters.')+
      '<div class="panel"><h2>How a retail standard flows</h2><p class="muted" style="font-size:12px;margin-bottom:14px">From creation to verified execution — with a correction loop when changes are needed.</p>'+svg+'</div>'+
      '<div class="panel"><h2>Who does what</h2><div class="guide-roles">'+roleCards+'</div></div>'+
      '<div class="panel"><h2>The process, step by step</h2>'+stepHTML+'</div>'+
      '<div class="panel"><h2>Parameters &amp; limits</h2>'+params+'</div>'+
      '<div class="panel"><h2>Status badges</h2>'+legend+'</div>');
  }
  async function render(){
    clearTimeout(executionDeadlineTimer);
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
      else if(auditor()&&route==='categories')await categoriesPage();
      else if(route==='guide')guidePage();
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
    form.querySelector('.formerror')?.remove();
    try{
      const data=Object.fromEntries(new FormData(form));const storeIds=[...form.querySelectorAll('[name="storeIds"]:checked')].map(x=>x.value);
      if(form.id==='login'){await api('/auth/login',{method:'POST',body:data});await loadMe();if(location.hash==='#/dashboard')await render();else location.hash='#/dashboard';}
      else if(form.id==='register'){const receipt=await api('/auth/register',{method:'POST',body:{...data,storeIds}});state.registrationReceipt=receipt.email;location.hash='#/login';toast('Account requested for '+receipt.email+'. Please wait for admin approval.');}
      else if(form.id==='store-form'){await api('/admin/stores'+(form.dataset.id?'/'+form.dataset.id:''),{method:form.dataset.id?'PATCH':'POST',body:{...data,active:form.elements.active?.checked??true}});storeListCache=null;closeModal();toast('Store saved.');await render();}
      else if(form.id==='user-form'){await api('/admin/users/'+form.dataset.id,{method:'PATCH',body:{...data,storeIds}});closeModal();toast('Account access updated.');await render();}
      else if(form.id==='audit-form'){
        if(state.creatingAudit)return;
        state.creatingAudit=true;if(submit)submit.textContent='Creating retail standard…';
        const close=form.closest('.modal')?.querySelector('.close');if(close)close.disabled=true;
        try{
          const result=await api('/audits',{method:'POST',body:{...data,storeIds,requestId:form.dataset.requestId,allStores:form.elements.allStores.checked,deadline:toUTC(data.deadline)}});
          state.showDeletedRS=false;if(!result.replayed)state.promptMemo=result.id;closeModal();location.hash='#/audits/'+result.id;
          toast(result.replayed?'This RS was already created. Opened the existing standard.':'Retail standard created.');
        }finally{state.creatingAudit=false;if(submit)submit.textContent='Create retail standard';if(close)close.disabled=false;}
      }
      else if(form.id==='edit-audit-form'){
        const removeMemoIds=[...form.querySelectorAll('[name="removeMemoIds"]:checked')].map(input=>input.value);
        const deadline=data.deadline===form.dataset.deadlineValue?form.dataset.originalDeadline:toUTC(data.deadline);
        await api('/audits/'+form.dataset.id,{method:'PATCH',body:{title:data.title,instructions:data.instructions,categoryId:data.categoryId,departmentId:data.departmentId,subdepartmentId:data.subdepartmentId,deadline,version:Number(form.dataset.version),removeMemoIds}});
        closeModal();await render();toast('RS updated. Existing store submissions and review history are preserved.');
      }
      else if(form.id==='comment-form'){await api('/assignments/'+state.assignment.assignment.id+'/comments',{method:'POST',body:data});await render();toast('Comment posted.');}
      else if(form.id==='note-form'){await api('/assignments/'+state.assignment.assignment.id+'/submit-note',{method:'POST',body:{note:data.note,version:state.assignment.assignment.version}});closeModal();await render();toast('Sent to RS Audit for review — not tagged late.');}
      else if(form.id==='review-form'){await api('/assignments/'+state.assignment.assignment.id+'/review',{method:'POST',body:{status:data.status,comment:data.comment,correctionDeadline:toUTC(data.deadline),version:state.assignment.assignment.version}});closeModal();await render();toast('Review saved.');}
      else if(form.id==='reopen-form'){await api('/assignments/'+state.assignment.assignment.id+'/reopen',{method:'POST',body:{deadline:toUTC(data.deadline),reason:data.comment}});closeModal();await render();toast('Submission reopened.');}
      else if(form.id==='hold-form'){await api('/assignments/'+state.assignment.assignment.id+'/hold',{method:'POST',body:{reason:data.reason}});closeModal();await render();toast('Store tagged Pending — awaiting stock.');}
      else if(form.id==='assign-form'){await api('/audits/'+state.audit.audit.id+'/assign',{method:'POST',body:{storeIds}});closeModal();await render();toast('Stores assigned.');}
      else if(form.id==='add-category-form'){await api('/taxonomy/categories',{method:'POST',body:{name:data.name}});state.taxonomy=null;await render();toast('Category added.');}
      else if(form.id==='add-department-form'){await api('/taxonomy/departments',{method:'POST',body:{categoryId:data.categoryId,name:data.name}});state.taxonomy=null;await render();toast('Department added.');}
      else if(form.id==='add-subdepartment-form'){await api('/taxonomy/subdepartments',{method:'POST',body:{departmentId:data.departmentId,name:data.name}});state.taxonomy=null;await render();toast('Sub-department added.');}
    }catch(e){errorIn(form,e);}finally{if(submit)submit.disabled=false;}
  });
  document.addEventListener('click',async event=>{
    const currentMenu=event.target.closest('.nav a');
    if(currentMenu&&currentMenu.getAttribute('href')===location.hash&&!state.upload?.busy){event.preventDefault();state.page=1;await render();return;}
    const target=event.target.closest('[data-action]');if(!target)return;const [action,value]=target.dataset.action.split(':');
    if(target.disabled)return;
    try{
      if(action==='close'){if(state.creatingAudit){toast('Please wait for RS creation to finish.');return;}if(state.upload?.busy){toast('Finish or skip the current photo first.');return;}state.upload=null;closeModal();}
      else if(action==='menu')document.querySelector('.sidebar').classList.toggle('open');
      else if(action==='logout'){await api('/auth/logout',{method:'POST',body:{}});navigationController?.abort();photoURLCache.clear();state.user=null;location.hash='#/login';authPage();}
      else if(action==='refresh')await render();
      else if(action==='rs-comments')await openRsComments(value);
      else if(action==='rs-filter'){state.auditStoreFilter=value||'';state.page=1;await render();}
      else if(action==='open-assignment'){closeModal();state.page=1;location.hash='#/assignments/'+value;}
      else if(action==='user-filter'){state.userFilter=value;state.page=1;await render();}
      else if(action==='page'){state.page=Math.max(1,Number(value));await render();}
      else if(action==='import')importModal();
      else if(action==='taxonomy-import')taxonomyImportModal();
      else if(action==='confirm-taxonomy-import'){target.disabled=true;const r=await api('/taxonomy/import',{method:'POST',body:{csv:state.taxCsv,digest:state.taxPreview.digest}});state.taxonomy=null;closeModal();toast('Imported '+r.categories+' categories, '+r.departments+' departments, '+r.subdepartments+' sub-departments.');await render();}
      else if(action==='add-store')storeModal();
      else if(action==='edit-store')storeModal(state.storeRows.find(s=>s.id===value));
      else if(action==='edit-user')await userModal(value);
      else if(action==='delete-user')deleteUserModal(value);
      else if(action==='confirm-delete-user'){target.disabled=true;await api('/admin/users/'+value,{method:'DELETE',body:{}});closeModal();await render();toast('Account permanently deleted.');}
      else if(action==='new-audit')await newAudit();
      else if(action==='edit-audit')await editAudit();
      else if(action==='delete-audit')deleteAuditModal();
      else if(action==='toggle-deleted'){state.showDeletedRS=!state.showDeletedRS;state.page=1;await render();}
      else if(action==='confirm-delete-audit'){
        target.disabled=true;await api('/audits/'+value,{method:'DELETE',body:{version:Number(target.dataset.version)}});
        closeModal();state.showDeletedRS=false;location.hash='#/audits';toast('RS deleted from active workspaces. Its history is retained in Deleted RS.');
      }
      else if(action==='restore-audit'){
        target.disabled=true;const restored=await api('/audits/'+value+'/restore',{method:'POST',body:{}});
        state.showDeletedRS=false;location.hash='#/audits/'+restored.id;toast('RS restored with its submissions and history.');
      }
      else if(action==='purge-audit')permanentDeleteModal(value);
      else if(action==='confirm-purge-audit'){target.disabled=true;await api('/audits/'+value+'/permanent',{method:'DELETE',body:{}});closeModal();await render();toast('Retail standard permanently deleted.');}
      else if(action==='confirm-import'){target.disabled=true;const r=await api('/admin/stores/import',{method:'POST',body:{csv:state.csv,digest:state.preview.digest}});storeListCache=null;closeModal();toast('Import complete: '+r.added+' added, '+r.updated+' updated.');await render();}
      else if(action==='assign-stores'){modal('Assign additional stores','<form id="assign-form"><p class="muted" style="font-size:12px">Existing assignments and deadlines remain. Select stores to add.</p><div id="assign-picker"></div><button type="submit" class="btn btn-primary" style="margin-top:18px">Assign selected stores</button></form>');await mountStorePicker(document.getElementById('assign-picker'));}
      else if(action==='upload-memo')await showUpload('memo');
      else if(action==='upload-execution')await showUpload('execution');
      else if(action==='upload-done'){if(!state.upload?.busy){state.upload=null;closeModal();await render();}}
      else if(action==='retry-uploads'){const failed=state.upload?.failed;if(failed?.length)await uploadFiles(failed,true);}
      else if(action==='remove-photo'){modal('Remove execution photo?','<p class="muted">The photo will be removed from the current submission. Previously submitted versions remain in history.</p>'+button('Remove photo','confirm-remove:'+value,'btn-danger'));}
      else if(action==='confirm-remove'){target.disabled=true;await api('/photos/'+value,{method:'DELETE'});closeModal();await render();toast('Photo removed. Submit the updated evidence for review.');}
      else if(action==='submit-execution'){
        if(state.submittingExecution||!state.assignment.canSubmit)return;
        state.submittingExecution=true;target.disabled=true;
        try{await api('/assignments/'+state.assignment.assignment.id+'/submit',{method:'POST',body:{version:state.assignment.assignment.version}});await render();toast('Submitted to RS Audit for review.');}
        finally{state.submittingExecution=false;syncExecutionControls();}
      }
      else if(action==='submit-note'){if(!state.assignment.canSubmitNote)return;noteSubmitModal();}
      else if(action==='review')reviewModal();
      else if(action==='reopen')reviewModal(true);
      else if(action==='hold')holdModal();
      else if(action==='unhold'){target.disabled=true;await api('/assignments/'+state.assignment.assignment.id+'/unhold',{method:'POST',body:{}});await render();toast('Pending tag removed.');}
      else if(action==='revision'){const r=await api('/assignments/'+state.assignment.assignment.id+'/revisions/'+value);modal('Submitted version '+r.version,'<p class="muted" style="font-size:12px">'+esc(r.name)+' · '+esc(date(r.created_at))+'</p><div class="photos">'+photoCards(r.photos,false)+'</div>',true);await loadPhotos(r.photos);}
      else if(action==='cleanup'){target.disabled=true;const r=await api('/admin/cleanup',{method:'POST',body:{}});toast('Cleanup complete. '+r.removed+' abandoned uploads removed.');}
    }catch(e){const parent=target.closest('.modal')||document.getElementById('main');errorIn(parent,e);}finally{if(target.isConnected&&action!=='submit-execution')target.disabled=false;}
  });
  let searchTimer;
  function checkPasswordConfirmation(form){
    const confirmation=form?.elements.confirmPassword;if(!confirmation)return;
    const mismatch=confirmation.value!==''&&confirmation.value!==form.elements.password.value;
    confirmation.setCustomValidity(mismatch?'Passwords do not match. Please re-enter both passwords.':'');
    const hint=form.querySelector('#password-match-hint');
    if(hint){hint.textContent=confirmation.value?(mismatch?'Passwords do not match.':'Passwords match.'):'Confirm your password by entering it again.';hint.style.color=mismatch?'#a52f48':'#167b59';}
  }
  document.addEventListener('input',event=>{
    if(event.target.closest('#register'))document.querySelector('#register .formerror')?.remove();
    if(['password','confirmPassword'].includes(event.target.name)&&event.target.closest('#register'))checkPasswordConfirmation(event.target.form);
    if(event.target.id==='directory-search'){
      clearTimeout(searchTimer);navigationController?.abort();state.storeSearch=event.target.value;state.page=1;
      document.getElementById('store-count').textContent='Searching…';
      searchTimer=setTimeout(()=>render(),300);
    }
    if(event.target.id==='rs-store-search'){
      clearTimeout(searchTimer);navigationController?.abort();state.auditStoreSearch=event.target.value.trim();state.page=1;
      searchTimer=setTimeout(()=>render(),300);
    }
    if(event.target.id==='account-search'){
      clearTimeout(searchTimer);navigationController?.abort();state.userSearch=event.target.value;state.page=1;
      document.getElementById('account-summary').textContent='Searching accounts…';searchTimer=setTimeout(()=>render(),300);
    }
    if(event.target.id==='store-search'){const value=event.target.value.trim().toLowerCase();document.querySelectorAll('#store-picker .store-checks label').forEach(label=>{label.hidden=!label.textContent.toLowerCase().includes(value);});}
  });
  document.addEventListener('change',async event=>{
    try{
      if(event.target.dataset&&event.target.dataset.taxon)onTaxonomyCascade(event.target);
      if(event.target.id==='taxonomy-csv'&&event.target.files[0])await taxonomyImportPreview(event.target.files[0]);
      if(event.target.id==='store-csv'&&event.target.files[0])await importPreview(event.target.files[0]);
      if(['photo-files','camera-file'].includes(event.target.id)&&event.target.files.length)await uploadFiles([...event.target.files]);
      if(event.target.id==='role'&&document.getElementById('register')){const role=event.target.value;document.getElementById('registration-stores').hidden=role==='RS Audit';document.querySelectorAll('#store-picker input').forEach(input=>{input.type=role==='Area Manager'?'checkbox':'radio';input.checked=false;});document.getElementById('store-search').value='';document.querySelectorAll('#store-picker label').forEach(label=>{label.hidden=false;});}
      if(event.target.id==='all-stores'){const container=document.getElementById('audit-store-picker');container.hidden=event.target.checked;if(!event.target.checked)await mountStorePicker(container);}
    }catch(e){errorIn(document.querySelector('.modal')||document.getElementById('register'),e);}
  });
  document.addEventListener('keydown',event=>{
    const m=document.querySelector('.modal');if(!m){if(event.key==='Escape')document.querySelector('.sidebar.open')?.classList.remove('open');return;}
    if(event.key==='Escape'&&!state.upload?.busy&&!state.creatingAudit)closeModal();
    if(event.key==='Tab'){const focus=[...m.querySelectorAll('button:not(:disabled),input:not([hidden]),textarea,select,a[href]')].filter(e=>e.offsetParent!==null);if(!focus.length)return;const first=focus[0],last=focus.at(-1);if(event.shiftKey&&document.activeElement===first){event.preventDefault();last.focus();}else if(!event.shiftKey&&document.activeElement===last){event.preventDefault();first.focus();}}
  });
  let installPrompt;
  function wireInstall(){
    for(const button of [document.getElementById('install'),document.getElementById('install-sidebar')].filter(Boolean)){
      button.hidden=!installPrompt;
      button.onclick=async()=>{if(!installPrompt)return;await installPrompt.prompt();installPrompt=null;wireInstall();};
    }
  }
  window.addEventListener('beforeinstallprompt',event=>{event.preventDefault();installPrompt=event;wireInstall();});
  window.addEventListener('online',()=>{const e=document.getElementById('offline');if(e)e.hidden=true;});
  window.addEventListener('offline',()=>{const e=document.getElementById('offline');if(e)e.hidden=false;});
  function refreshApprovalsOnReturn(){
    if(admin()&&state.route==='users'&&document.visibilityState==='visible'&&!document.querySelector('.modal')&&
      !document.getElementById('main')?.hasAttribute('aria-busy')&&Date.now()-(state.approvalsRefreshed||0)>3000)render();
  }
  window.addEventListener('focus',refreshApprovalsOnReturn);
  document.addEventListener('visibilitychange',refreshApprovalsOnReturn);
  setInterval(tickLiveClock,1000);
  document.addEventListener('visibilitychange',tickLiveClock);
  window.addEventListener('focus',()=>{tickLiveClock();if(Date.now()-clockSyncedAt>300000)api('/health').catch(()=>{});});
  window.addEventListener('hashchange',()=>{if(state.upload?.busy){toast('An upload is in progress.');return;}clearTimeout(searchTimer);closeModal();state.page=1;render();});
  window.addEventListener('beforeunload',event=>{if(state.upload?.busy){event.preventDefault();event.returnValue='';}});
  async function loadMe(){const me=await api('/me');state.user=me.user;state.stores=me.stores;state.storageConfigured=me.storageConfigured;}
  async function init(){root.innerHTML='<div class="loading"><span class="spinner"></span>Opening PG RS Execution…</div>';try{[state.health]=await Promise.all([api('/health'),loadMe().catch(()=>{state.user=null;})]);await render();}catch(e){root.innerHTML='<div class="loading">'+esc(e.message)+'</div>';}if('serviceWorker'in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});}
  init();
}

const CLIENT = '('+frontend.toString()+')('+JSON.stringify({icon:'/icon-64.png?v='+ICON_VERSION})+');';
const ASSET_VERSION=hash(CLIENT+CSS+POLISH_CSS+ICON_VERSION).slice(0,12);
const HTML = '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#10294c"><meta name="description" content="PG RS Execution — retail standards, store photo evidence and audit monitoring."><meta name="apple-mobile-web-app-capable" content="yes"><meta name="apple-mobile-web-app-title" content="PG RS Execution"><title>PG RS Execution</title><link rel="manifest" href="/manifest.webmanifest"><link rel="icon" type="image/png" sizes="32x32" href="/icon-32.png?v='+ICON_VERSION+'"><link rel="apple-touch-icon" sizes="180x180" href="/icon-180.png?v='+ICON_VERSION+'"><link rel="preload" as="image" href="/icon-64.png?v='+ICON_VERSION+'"><link rel="stylesheet" href="/styles.css?v='+ASSET_VERSION+'"><script src="/app.js?v='+ASSET_VERSION+'" defer></script></head><body><div id="app"></div><noscript>Enable JavaScript to use PG RS Execution.</noscript></body></html>';
const shellAssets=['/','/styles.css?v='+ASSET_VERSION,'/app.js?v='+ASSET_VERSION,...[32,64,180,192,512].map(size=>'/icon-'+size+'.png?v='+ICON_VERSION),'/icon-maskable-512.png?v='+ICON_VERSION];
const SW = 'const CACHE="pg-rs-shell-'+ASSET_VERSION+'";const SHELL='+JSON.stringify(shellAssets)+';'+
  'self.addEventListener("install",e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL)));self.skipWaiting();});'+
  'self.addEventListener("activate",e=>{e.waitUntil(caches.keys().then(keys=>Promise.all(keys.filter(k=>k.startsWith("pg-rs-shell-")&&k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()));});'+
  'self.addEventListener("fetch",e=>{const u=new URL(e.request.url);if(e.request.method!=="GET"||u.origin!==self.location.origin||u.pathname.startsWith("/api/"))return;if(e.request.mode==="navigate"){e.respondWith(fetch(e.request).catch(()=>caches.match("/")));return;}if(SHELL.includes(u.pathname+u.search))e.respondWith(caches.match(e.request).then(cached=>cached||fetch(e.request).then(r=>{if(r.ok){const copy=r.clone();caches.open(CACHE).then(c=>c.put(e.request,copy));}return r;})));});';
function assetCache(req,version){return req.query.v===version?'public, max-age=31536000, immutable':'no-cache';}
app.get('/',(req,res)=>res.type('html').set('Cache-Control','no-cache').send(HTML));
app.get('/styles.css',(req,res)=>res.type('css').set('Cache-Control',assetCache(req,ASSET_VERSION)).send(CSS+POLISH_CSS));
app.get('/app.js',(req,res)=>res.type('js').set('Cache-Control',assetCache(req,ASSET_VERSION)).send(CLIENT));
let compressionSource;
app.get('/compression.js',(req,res)=>{compressionSource ||= fs.readFileSync(require.resolve('browser-image-compression/dist/browser-image-compression.js'),'utf8');res.type('js').set('Cache-Control','public, max-age=86400').send(compressionSource);});
app.get('/sw.js',(req,res)=>res.type('js').set({'Cache-Control':'no-cache','Service-Worker-Allowed':'/'}).send(SW));
app.get('/manifest.webmanifest',(req,res)=>res.type('application/manifest+json').set('Cache-Control','no-cache').send({name:config.name,short_name:'PG RS',id:'/',start_url:'/',scope:'/',display:'standalone',background_color:'#f4f6fa',theme_color:'#10294c',description:'Retail standard execution and monitoring',icons:[{src:'/icon-192.png?v='+ICON_VERSION,sizes:'192x192',type:'image/png',purpose:'any'},{src:'/icon-512.png?v='+ICON_VERSION,sizes:'512x512',type:'image/png',purpose:'any'},{src:'/icon-maskable-512.png?v='+ICON_VERSION,sizes:'512x512',type:'image/png',purpose:'maskable'}]}));
const iconCache = new Map();
app.get([...Array.from([32,64,180,192,512],size=>'/icon-'+size+'.png'),'/icon-maskable-512.png'],async(req,res)=>{
  const size=Number(/(\d+)\.png$/.exec(req.path)[1]);
  if(!iconCache.has(size))iconCache.set(size,sharp(Buffer.from(APP_ICON_BASE64,'base64')).resize(size,size).png({compressionLevel:9}).toBuffer().catch(e=>{iconCache.delete(size);throw e;}));
  res.type('png').set('Cache-Control',assetCache(req,ICON_VERSION)).send(await iconCache.get(size));
});
app.use((req,res)=>res.status(404).json({error:'Page or endpoint not found.'}));
app.use((err,req,res,next)=>{
  if(res.headersSent)return next(err);
  const status=err.status|| (err.code==='23505'?409:err.code==='23503'?400:500);
  if(status>=500) console.error('Request failed:',req.method,req.path,err.code||err.name);
  res.status(status).json({error:status>=500?'The service is temporarily unavailable. Check cloud configuration and try again.':err.code==='23505'?(String(err.constraint||'').startsWith('audits_')?'A matching retail standard or creation request already exists. Refresh the RS list before trying again.':'That Store ID or account already exists.'):err.code==='23503'?'A referenced record is no longer available.':err.message,...(err.existingAuditId?{existingAuditId:err.existingAuditId}:{})});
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

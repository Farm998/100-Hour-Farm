import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { mkdirSync } from 'node:fs';
import { resolve, dirname, extname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const here = dirname(fileURLToPath(import.meta.url));
const dataDir = resolve(process.env.DATA_DIR || resolve(here, 'data'));
mkdirSync(dataDir, { recursive: true });
const db = new DatabaseSync(resolve(dataDir, 'users.db'));
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    display_name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL,
    remember INTEGER NOT NULL DEFAULT 0
  );
  CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions(user_id);
`);
const userColumns = new Set(db.prepare('PRAGMA table_info(users)').all().map(column => column.name));
if (!userColumns.has('is_admin')) db.exec('ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0');
if (!userColumns.has('access_until')) db.exec('ALTER TABLE users ADD COLUMN access_until INTEGER');
if (!userColumns.has('must_change_password')) db.exec('ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0');
if (!userColumns.has('is_deleted')) db.exec('ALTER TABLE users ADD COLUMN is_deleted INTEGER NOT NULL DEFAULT 0');
if (!userColumns.has('is_permanent')) db.exec('ALTER TABLE users ADD COLUMN is_permanent INTEGER NOT NULL DEFAULT 0');
if (!userColumns.has('previous_access_until')) db.exec('ALTER TABLE users ADD COLUMN previous_access_until INTEGER');
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS users_display_name_unique ON users(display_name COLLATE NOCASE)');
if (process.env.NODE_ENV !== 'production') {
  db.prepare(`UPDATE users SET is_admin = 1
    WHERE id = (SELECT MIN(id) FROM users)
      AND NOT EXISTS (SELECT 1 FROM users WHERE is_admin = 1)`).run();
}

const SESSION_TTL = 1000 * 60 * 60 * 12;
const REMEMBER_TTL = 1000 * 60 * 60 * 24 * 365 * 10;
const port = Number(process.env.PORT || 3001);
const host = process.env.HOST || '127.0.0.1';
const configuredOrigin = process.env.APP_ORIGIN ? new URL(process.env.APP_ORIGIN).origin : null;
const allowedOrigins = new Set(configuredOrigin
  ? [configuredOrigin]
  : [`http://127.0.0.1:${port}`, `http://localhost:${port}`]);
const secureCookies = process.env.NODE_ENV === 'production' || process.env.COOKIE_SECURE === 'true';

function sendJson(res, status, data, headers = {}) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
}

function cookieValue(req, name) {
  const cookie = req.headers.cookie || '';
  for (const part of cookie.split(';')) {
    const [key, ...value] = part.trim().split('=');
    if (key === name) return value.join('=');
  }
  return '';
}

function currentUser(req) {
  const token = cookieValue(req, 'northstar_session');
  if (!token) return null;
  const tokenHash = createHash('sha256').update(token).digest('hex');
  const session = db.prepare('SELECT user_id, expires_at, remember FROM sessions WHERE token_hash = ?').get(tokenHash);
  if (!session) return null;
  if (Number(session.expires_at) <= Date.now()) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  const user = db.prepare('SELECT id, display_name, email, is_admin, is_permanent, access_until, must_change_password FROM users WHERE id = ? AND is_deleted = 0').get(session.user_id) || null;
  if (session.remember && !hasAccess(user)) {
    db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  return user;
}

function hasAccess(user) {
  return Boolean(user && (user.is_admin || user.is_permanent || (Number(user.access_until) > Date.now())));
}

async function readJson(req) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 8_192) throw Object.assign(new Error('Request too large'), { status: 413 });
  }
  try { return JSON.parse(body || '{}'); }
  catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}

async function createSession(res, userId, remember = false) {
  const token = randomBytes(32).toString('base64url');
  const expiresAt = Date.now() + (remember ? REMEMBER_TTL : SESSION_TTL);
  const tokenHash = createHash('sha256').update(token).digest('hex');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, remember) VALUES (?, ?, ?, ?)')
    .run(tokenHash, userId, expiresAt, remember ? 1 : 0);
  const secureAttribute = secureCookies ? '; Secure' : '';
  res.setHeader('Set-Cookie', `northstar_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor((expiresAt - Date.now()) / 1000)}${secureAttribute}`);
}

function safeUser(row) {
  return {
    id: row.id,
    name: row.display_name,
    email: row.email,
    isAdmin: Boolean(row.is_admin),
    isPermanent: Boolean(row.is_permanent),
    accessUntil: row.access_until == null ? null : Number(row.access_until),
    hasAccess: hasAccess(row),
    mustChangePassword: Boolean(row.must_change_password)
  };
}

async function handleApi(req, res, pathname) {
  const origin = req.headers.origin;
  if (origin) {
    let requestOrigin;
    try { requestOrigin = new URL(origin).origin; }
    catch { return sendJson(res, 403, { error: 'คำขอมาจากเว็บไซต์ที่ไม่อนุญาต' }); }
    if (!allowedOrigins.has(requestOrigin)) {
      sendJson(res, 403, { error: 'คำขอมาจากเว็บไซต์ที่ไม่อนุญาต' });
      return;
    }
  }

  if (req.method === 'GET' && pathname === '/api/me') {
    const user = currentUser(req);
    sendJson(res, 200, { user: user ? safeUser(user) : null });
    return;
  }

  if (req.method === 'POST' && pathname === '/api/register') {
    const input = await readJson(req);
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    if (name.length < 1 || name.length > 80) return sendJson(res, 400, { error: 'กรุณากรอก ID 1–80 ตัวอักษร' });
    if (db.prepare('SELECT 1 AS yes FROM users WHERE display_name = ? COLLATE NOCASE AND is_deleted = 0').get(name)) {
      return sendJson(res, 409, { error: 'ID นี้มีผู้ใช้แล้ว กรุณาเลือก ID อื่น' });
    }
    const email = `id-${Buffer.from(name.toLowerCase(), 'utf8').toString('hex')}@local.invalid`;
    if (password.length < 8 || Buffer.byteLength(password, 'utf8') > 1024) return sendJson(res, 400, { error: 'รหัสผ่านต้องมีอย่างน้อย 8 ตัวอักษร' });
    const salt = randomBytes(16);
    const hash = await scrypt(password, salt, 64);
    try {
      const result = db.prepare('INSERT INTO users (display_name, email, password_salt, password_hash, access_until) VALUES (?, ?, ?, ?, ?)')
        .run(name, email, salt.toString('hex'), Buffer.from(hash).toString('hex'), Date.now() + 3 * 24 * 60 * 60 * 1000);
      const userId = Number(result.lastInsertRowid);
      const hasAdmin = db.prepare('SELECT 1 AS yes FROM users WHERE is_admin = 1 LIMIT 1').get();
      if (!hasAdmin && process.env.NODE_ENV !== 'production') {
        db.prepare('UPDATE users SET is_admin = 1, access_until = NULL WHERE id = ?').run(userId);
      }
      const user = db.prepare('SELECT id, display_name, email, is_admin, is_permanent, access_until, must_change_password FROM users WHERE id = ?').get(userId);
      if (!hasAccess(user)) {
        return sendJson(res, 201, {
          user: safeUser(user),
          requiresAdmin: true,
          message: 'สร้างบัญชีแล้ว รอแอดมินเพิ่มวันใช้งานก่อนเข้าสู่ระบบ'
        });
      }
      return sendJson(res, 201, {
        user: safeUser(user),
        requiresLogin: true,
        message: user.is_admin ? 'สร้างบัญชีแล้ว กรุณาเข้าสู่ระบบ' : 'สร้างบัญชีแล้ว ได้รับวันใช้งาน 3 วัน กรุณาเข้าสู่ระบบ'
      });
    } catch (error) {
      if (String(error.message).includes('UNIQUE constraint failed')) return sendJson(res, 409, { error: 'ID นี้มีบัญชีแล้ว กรุณาเลือก ID อื่น' });
      throw error;
    }
  }

  if (req.method === 'POST' && pathname === '/api/login') {
    const input = await readJson(req);
    const id = typeof input.id === 'string' ? input.id.trim() : '';
    const legacyEmail = typeof input.email === 'string' ? input.email.trim().toLowerCase() : '';
    const password = typeof input.password === 'string' ? input.password : '';
    const remember = input.remember === true;
    const row = db.prepare(`SELECT id, display_name, email, password_salt, password_hash, is_admin, is_permanent, access_until, must_change_password
      FROM users WHERE is_deleted = 0 AND (display_name = ? COLLATE NOCASE OR email = ? COLLATE NOCASE)`).get(id || legacyEmail, legacyEmail || id);
    let valid = false;
    if (row && password.length <= 1024) {
      const candidate = Buffer.from(await scrypt(password, Buffer.from(row.password_salt, 'hex'), 64));
      const expected = Buffer.from(row.password_hash, 'hex');
      valid = candidate.length === expected.length && timingSafeEqual(candidate, expected);
    }
    if (!valid) return sendJson(res, 401, { error: 'ID หรือรหัสผ่านไม่ถูกต้อง' });
    if (!hasAccess(row)) return sendJson(res, 403, { error: 'บัญชียังไม่มีวันใช้งานเหลือ ติดต่อแอดมินให้เพิ่มวันก่อน' });
    await createSession(res, row.id, remember);
    return sendJson(res, 200, { user: safeUser(row) });
  }

  if (pathname.startsWith('/api/admin/')) {
    const actor = currentUser(req);
    if (!actor?.is_admin) return sendJson(res, 403, { error: 'ต้องเข้าสู่ระบบด้วยบัญชีแอดมิน' });

    if (req.method === 'GET' && pathname === '/api/admin/users') {
      const users = db.prepare('SELECT id, display_name, email, created_at, is_admin, is_permanent, access_until FROM users WHERE is_deleted = 0 ORDER BY id').all();
      return sendJson(res, 200, { users: users.map(user => ({
        id: user.id,
        name: user.display_name,
        createdAt: user.created_at,
        isAdmin: Boolean(user.is_admin),
        isPermanent: Boolean(user.is_permanent),
        accessUntil: user.access_until == null ? null : Number(user.access_until),
        hasAccess: hasAccess(user)
      })) });
    }

    if (req.method === 'POST' && pathname === '/api/admin/grant-days') {
      const input = await readJson(req);
      const userId = Number(input.userId);
      const days = Number(input.days);
      if (!Number.isInteger(userId) || userId < 1 || !Number.isInteger(days) || days < 1 || days > 3650) {
        return sendJson(res, 400, { error: 'ระบุผู้ใช้และจำนวนวัน 1–3650 วันให้ถูกต้อง' });
      }
      const target = db.prepare('SELECT id, display_name, email, is_admin, is_permanent, access_until, previous_access_until FROM users WHERE id = ? AND is_deleted = 0').get(userId);
      if (!target) return sendJson(res, 404, { error: 'ไม่พบบัญชีผู้ใช้' });
      if (target.is_admin) return sendJson(res, 400, { error: 'บัญชีแอดมินไม่มีวันหมดอายุ' });
      const storedExpiry = target.is_permanent ? target.previous_access_until : target.access_until;
      const base = Number(storedExpiry) > Date.now() ? Number(storedExpiry) : Date.now();
      const accessUntil = base + days * 24 * 60 * 60 * 1000;
      if (target.is_permanent) {
        db.prepare('UPDATE users SET previous_access_until = ? WHERE id = ?').run(accessUntil, userId);
        return sendJson(res, 200, { user: safeUser({ ...target, previous_access_until: accessUntil }), daysAdded: days });
      }
      db.prepare('UPDATE users SET access_until = ? WHERE id = ?').run(accessUntil, userId);
      return sendJson(res, 200, { user: safeUser({ ...target, access_until: accessUntil }), daysAdded: days });
    }

    if (req.method === 'POST' && pathname === '/api/admin/permanent-access') {
      const input = await readJson(req);
      const userId = Number(input.userId);
      if (!Number.isInteger(userId) || userId < 1 || typeof input.permanent !== 'boolean') {
        return sendJson(res, 400, { error: 'ระบุผู้ใช้และสถานะวันใช้งานให้ถูกต้อง' });
      }
      const target = db.prepare('SELECT id, display_name, is_admin, is_permanent, access_until, previous_access_until FROM users WHERE id = ? AND is_deleted = 0').get(userId);
      if (!target) return sendJson(res, 404, { error: 'ไม่พบบัญชีผู้ใช้' });
      if (target.is_admin) return sendJson(res, 400, { error: 'บัญชีแอดมินใช้งานถาวรอยู่แล้ว' });
      if (input.permanent) {
        if (!target.is_permanent) {
          db.prepare('UPDATE users SET is_permanent = 1, previous_access_until = access_until WHERE id = ?').run(userId);
        }
        return sendJson(res, 200, { user: safeUser({ ...target, is_permanent: 1, previous_access_until: target.access_until }) });
      }
      if (!target.is_permanent) return sendJson(res, 200, { user: safeUser(target) });
      db.prepare('UPDATE users SET is_permanent = 0, access_until = previous_access_until, previous_access_until = NULL WHERE id = ?').run(userId);
      return sendJson(res, 200, {
        user: safeUser({ ...target, is_permanent: 0, access_until: target.previous_access_until, previous_access_until: null })
      });
    }

    if (req.method === 'POST' && pathname === '/api/admin/reset-password') {
      const input = await readJson(req);
      const userId = Number(input.userId);
      if (!Number.isInteger(userId) || userId < 1) return sendJson(res, 400, { error: 'ระบุบัญชีผู้ใช้ให้ถูกต้อง' });
      const target = db.prepare('SELECT id, display_name, is_admin FROM users WHERE id = ? AND is_deleted = 0').get(userId);
      if (!target) return sendJson(res, 404, { error: 'ไม่พบบัญชีผู้ใช้' });
      if (target.is_admin) return sendJson(res, 400, { error: 'ใช้ปุ่มนี้รีเซ็ตรหัสผ่านบัญชีแอดมินไม่ได้' });
      const temporaryPassword = randomBytes(9).toString('base64url');
      const salt = randomBytes(16);
      const hash = await scrypt(temporaryPassword, salt, 64);
      db.prepare('UPDATE users SET password_salt = ?, password_hash = ?, must_change_password = 1 WHERE id = ?')
        .run(salt.toString('hex'), Buffer.from(hash).toString('hex'), userId);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
      return sendJson(res, 200, { name: target.display_name, temporaryPassword });
    }

    if (req.method === 'POST' && pathname === '/api/admin/delete-user') {
      const input = await readJson(req);
      const userId = Number(input.userId);
      if (!Number.isInteger(userId) || userId < 1) return sendJson(res, 400, { error: 'ระบุบัญชีผู้ใช้ให้ถูกต้อง' });
      const target = db.prepare('SELECT id, display_name, is_admin FROM users WHERE id = ? AND is_deleted = 0').get(userId);
      if (!target) return sendJson(res, 404, { error: 'ไม่พบบัญชีผู้ใช้' });
      if (target.is_admin) return sendJson(res, 400, { error: 'ลบบัญชีแอดมินไม่ได้' });
      const retiredName = `deleted-${userId}-${randomBytes(8).toString('hex')}`;
      const retiredEmail = `${retiredName}@local.invalid`;
      const salt = randomBytes(16);
      const passwordHash = randomBytes(64);
      db.prepare(`UPDATE users SET display_name = ?, email = ?, password_salt = ?, password_hash = ?,
        access_until = 0, is_permanent = 0, previous_access_until = NULL, must_change_password = 0, is_deleted = 1 WHERE id = ?`)
        .run(retiredName, retiredEmail, salt.toString('hex'), passwordHash.toString('hex'), userId);
      db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
      return sendJson(res, 200, { ok: true, deletedName: target.display_name });
    }
    return sendJson(res, 404, { error: 'ไม่พบคำสั่งแอดมิน' });
  }

  if (req.method === 'POST' && pathname === '/api/logout') {
    const token = cookieValue(req, 'northstar_session');
    if (token) {
      const tokenHash = createHash('sha256').update(token).digest('hex');
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
    }
    res.setHeader('Set-Cookie', 'northstar_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
    return sendJson(res, 200, { ok: true });
  }

  if (req.method === 'POST' && pathname === '/api/change-password') {
    const user = currentUser(req);
    if (!user) return sendJson(res, 401, { error: 'กรุณาเข้าสู่ระบบใหม่' });
    const input = await readJson(req);
    const currentPassword = typeof input.currentPassword === 'string' ? input.currentPassword : '';
    const newPassword = typeof input.newPassword === 'string' ? input.newPassword : '';
    if (newPassword.length < 8 || Buffer.byteLength(newPassword, 'utf8') > 1024) {
      return sendJson(res, 400, { error: 'รหัสผ่านใหม่ต้องมีอย่างน้อย 8 ตัวอักษร' });
    }
    const row = db.prepare('SELECT password_salt, password_hash FROM users WHERE id = ?').get(user.id);
    const candidate = Buffer.from(await scrypt(currentPassword, Buffer.from(row.password_salt, 'hex'), 64));
    const expected = Buffer.from(row.password_hash, 'hex');
    if (candidate.length !== expected.length || !timingSafeEqual(candidate, expected)) {
      return sendJson(res, 401, { error: 'รหัสผ่านปัจจุบันไม่ถูกต้อง' });
    }
    const salt = randomBytes(16);
    const hash = await scrypt(newPassword, salt, 64);
    db.prepare('UPDATE users SET password_salt = ?, password_hash = ?, must_change_password = 0 WHERE id = ?')
      .run(salt.toString('hex'), Buffer.from(hash).toString('hex'), user.id);
    return sendJson(res, 200, { ok: true, user: safeUser({ ...user, must_change_password: 0 }) });
  }
  sendJson(res, 404, { error: 'ไม่พบเส้นทางที่เรียก' });
}

async function bootstrapProductionAdmin() {
  if (process.env.NODE_ENV !== 'production') return;
  if (db.prepare('SELECT 1 AS yes FROM users WHERE is_admin = 1 AND is_deleted = 0 LIMIT 1').get()) return;

  const name = typeof process.env.ADMIN_ID === 'string' ? process.env.ADMIN_ID.trim() : '';
  const password = typeof process.env.ADMIN_PASSWORD === 'string' ? process.env.ADMIN_PASSWORD : '';
  if (!name || name.length > 80 || password.length < 12 || Buffer.byteLength(password, 'utf8') > 1024) {
    throw new Error('Production startup requires ADMIN_ID and an ADMIN_PASSWORD with at least 12 characters when no admin exists.');
  }

  const email = `id-${Buffer.from(name.toLowerCase(), 'utf8').toString('hex')}@local.invalid`;
  const existing = db.prepare('SELECT id FROM users WHERE display_name = ? COLLATE NOCASE AND is_deleted = 0').get(name);
  if (existing) {
    db.prepare('UPDATE users SET is_admin = 1, access_until = NULL WHERE id = ?').run(existing.id);
    return;
  }

  const salt = randomBytes(16);
  const hash = await scrypt(password, salt, 64);
  db.prepare('INSERT INTO users (display_name, email, password_salt, password_hash, is_admin, access_until) VALUES (?, ?, ?, ?, 1, NULL)')
    .run(name, email, salt.toString('hex'), Buffer.from(hash).toString('hex'));
}

const mimeTypes = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.json': 'application/json; charset=utf-8', '.png': 'image/png' };
const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${host}:${port}`);
    if (req.method === 'GET' && url.pathname === '/healthz') return sendJson(res, 200, { ok: true });
    if (url.pathname.startsWith('/api/')) return await handleApi(req, res, url.pathname);
    if (req.method !== 'GET' && req.method !== 'HEAD') return sendJson(res, 405, { error: 'Method not allowed' });
    const requested = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname);
    if (requested === '/1.html' || requested === '/123456.html') {
      res.writeHead(302, { Location: '/ฟาม.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    const user = currentUser(req);
    if (['/ฟาม.html', '/admin.html', '/expired.html', '/change-password.html'].includes(requested) && !user) {
      res.writeHead(302, { Location: '/', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (user?.must_change_password && requested !== '/change-password.html') {
      res.writeHead(302, { Location: '/change-password.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (requested === '/change-password.html' && !user?.must_change_password) {
      res.writeHead(302, { Location: '/ฟาม.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (requested === '/ฟาม.html' && !hasAccess(user)) {
      res.writeHead(302, { Location: '/expired.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (requested === '/admin.html' && !user.is_admin) {
      res.writeHead(302, { Location: hasAccess(user) ? '/ฟาม.html' : '/expired.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (requested === '/expired.html' && hasAccess(user)) {
      res.writeHead(302, { Location: '/ฟาม.html', 'Cache-Control': 'no-store' });
      return res.end();
    }
    const filePath = resolve(here, `.${requested}`);
    if (filePath !== here && !filePath.startsWith(here + sep)) return sendJson(res, 403, { error: 'Forbidden' });
    const content = await readFile(filePath);
    res.writeHead(200, { 'Content-Type': mimeTypes[extname(filePath)] || 'application/octet-stream', 'X-Content-Type-Options': 'nosniff' });
    if (req.method === 'HEAD') return res.end();
    res.end(content);
  } catch (error) {
    if (error.code === 'ENOENT') return sendJson(res, 404, { error: 'ไม่พบไฟล์' });
    if (!res.headersSent) sendJson(res, error.status || 500, { error: error.status ? error.message : 'เกิดข้อผิดพลาดในระบบ' });
    else res.end();
    if (!error.status) console.error(error);
  }
});

await bootstrapProductionAdmin();
server.listen(port, host, () => {
  console.log(`Northstar พร้อมใช้งานที่ http://${host}:${port}`);
  console.log(`ฐานข้อมูล SQLite: ${resolve(dataDir, 'users.db')}`);
});

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    server.close(() => { db.close(); process.exit(0); });
  });
}

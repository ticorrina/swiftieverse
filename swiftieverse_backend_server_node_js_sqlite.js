import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = process.env.DATA_DIR || './data';
const COOKIE_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TRUST_PROXY = process.env.TRUST_PROXY === '1';

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(path.join(DATA_DIR, 'swiftieverse.db'));

// =========================================================================
// 1. SQLITE SCHEMA (WAL Mode + Foreign Keys)
// =========================================================================
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    fav_era TEXT DEFAULT 'lover',
    bio TEXT DEFAULT '',
    location TEXT DEFAULT '',
    anthem TEXT DEFAULT '',
    profile_song_id TEXT DEFAULT 'enchanted',
    top5 TEXT DEFAULT '[]',
    status TEXT DEFAULT '',
    birthday TEXT DEFAULT '',
    joined TEXT NOT NULL,
    avatar_type TEXT DEFAULT 'color',
    avatar_value TEXT DEFAULT '#ec4899',
    cover_type TEXT DEFAULT 'preset',
    cover_value TEXT DEFAULT 'linear-gradient(135deg, #f9a8d4 0%, #f472b6 50%, #ec4899 100%)',
    accent_color TEXT DEFAULT '#ec4899',
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    era TEXT NOT NULL,
    mood TEXT DEFAULT '',
    privacy TEXT DEFAULT 'Public',
    content TEXT DEFAULT '',
    image TEXT DEFAULT '',
    reactions TEXT DEFAULT '{"like":[],"love":[],"cry":[],"sparkle":[]}',
    reposts TEXT DEFAULT '[]',
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    author_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    from_user TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    to_user TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    text TEXT NOT NULL,
    time_label TEXT NOT NULL,
    read INTEGER DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS friendships (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    friend_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (user_id, friend_id)
  );
`);

// =========================================================================
// 2. SECURITY & HELPERS (Same pattern as LinkPulse)
// =========================================================================
const buckets = new Map();
function rateLimit(ip) {
  const now = Date.now();
  const entry = buckets.get(ip) || { count: 0, resetAt: now + 60_000 };
  if (now > entry.resetAt) {
    entry.count = 0;
    entry.resetAt = now + 60_000;
  }
  entry.count += 1;
  buckets.set(ip, entry);
  return entry.count <= 120;
}

function getClientIp(req) {
  if (TRUST_PROXY) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.length > 0) return xff.split(',')[0].trim();
  }
  return req.socket.remoteAddress || 'unknown';
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, key] = String(stored || '').split(':');
  if (!salt || !key) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(key, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function hashToken(token) {
  return crypto.createHmac('sha256', COOKIE_SECRET).update(token).digest('hex');
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  return Object.fromEntries(
    header.split(';').map(p => p.trim()).filter(Boolean).map(p => {
      const idx = p.indexOf('=');
      return [p.slice(0, idx), decodeURIComponent(p.slice(idx + 1))];
    })
  );
}

function formatUser(row) {
  if (!row) return null;
  const friends = db.prepare('SELECT friend_id FROM friendships WHERE user_id = ?').all(row.id).map(r => r.friend_id);
  return {
    id: row.id,
    name: row.name,
    username: row.username,
    email: row.email,
    favEra: row.fav_era,
    bio: row.bio,
    location: row.location,
    anthem: row.anthem,
    profileSongId: row.profile_song_id,
    top5: JSON.parse(row.top5 || '[]'),
    status: row.status,
    birthday: row.birthday,
    joined: row.joined,
    avatarType: row.avatar_type,
    avatarValue: row.avatar_value,
    coverType: row.cover_type,
    coverValue: row.cover_value,
    accentColor: row.accent_color,
    online: true,
    friends,
    friendRequests: [],
  };
}

function getSessionUser(req) {
  const token = parseCookies(req).sv_session;
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.*, s.expires_at
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?
  `).get(hashToken(token));
  if (!row || row.expires_at < Date.now()) {
    if (row) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    return null;
  }
  return formatUser(row);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', chunk => {
      size += chunk.length;
      if (size > 2_000_000) {
        reject(new Error('Payload too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf8');
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function createSessionCookie(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000;
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)').run(
    hashToken(token),
    userId,
    expiresAt
  );
  const secureFlag = TRUST_PROXY ? '; Secure' : '';
  return `sv_session=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secureFlag}`;
}

// =========================================================================
// 3. HTTP SERVER & ROUTES
// =========================================================================
const server = http.createServer(async (req, res) => {
  if (!rateLimit(getClientIp(req))) {
    return sendJson(res, 429, { error: 'Rate limit exceeded' });
  }

  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;

  // Health check
  if (req.method === 'GET' && pathname === '/healthz') {
    return sendJson(res, 200, { status: 'ok', time: new Date().toISOString() });
  }

  // Serve SwiftieVerse frontend
  if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    try {
      const html = fs.readFileSync(path.join(process.cwd(), 'index.html'), 'utf8');
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    } catch {
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('index.html not found next to server.mjs');
    }
  }

  // Auth: Register
  if (req.method === 'POST' && pathname === '/api/auth/register') {
    try {
      const b = await readJsonBody(req);
      const email = String(b.email || '').trim().toLowerCase();
      const username = String(b.username || '').trim().replace(/^@/, '').toLowerCase();
      const password = String(b.password || '');
      const name = String(b.name || '').trim() || username;
      if (!email.includes('@') || !username || password.length < 6) {
        return sendJson(res, 400, { error: 'Valid email, username, and 6+ char password required' });
      }
      const existing = db.prepare('SELECT id FROM users WHERE email = ? OR username = ?').get(email, username);
      if (existing) return sendJson(res, 409, { error: 'Email or username already registered' });

      const id = 'u_' + crypto.randomUUID();
      const joined = new Date().toLocaleDateString('en-US', { month: 'long', year: 'numeric' });
      db.prepare(`
        INSERT INTO users (id, name, username, email, password_hash, fav_era, birthday, joined, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(id, name, username, email, hashPassword(password), b.favEra || 'lover', b.birthday || '', joined, new Date().toISOString());

      const user = formatUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id));
      return sendJson(res, 201, { user }, { 'Set-Cookie': createSessionCookie(id) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Auth: Login
  if (req.method === 'POST' && pathname === '/api/auth/login') {
    try {
      const { email, password } = await readJsonBody(req);
      const iden = String(email || '').trim().toLowerCase();
      const row = db.prepare('SELECT * FROM users WHERE email = ? OR username = ?').get(iden, iden);
      if (!row || !verifyPassword(String(password || ''), row.password_hash)) {
        return sendJson(res, 401, { error: 'Invalid credentials' });
      }
      return sendJson(res, 200, { user: formatUser(row) }, { 'Set-Cookie': createSessionCookie(row.id) });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Auth: Logout
  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const token = parseCookies(req).sv_session;
    if (token) db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    return sendJson(res, 200, { ok: true }, { 'Set-Cookie': 'sv_session=; HttpOnly; Path=/; Max-Age=0' });
  }

  // Authenticated bootstrap endpoint (loads users, posts, comments, messages)
  if (req.method === 'GET' && pathname === '/api/bootstrap') {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });

    const users = db.prepare('SELECT * FROM users ORDER BY created_at ASC').all().map(formatUser);
    const posts = db.prepare('SELECT * FROM posts ORDER BY created_at DESC').all().map(p => {
      const comments = db.prepare('SELECT * FROM comments WHERE post_id = ? ORDER BY created_at ASC').all(p.id).map(c => ({
        id: c.id,
        authorId: c.author_id,
        text: c.text,
        time: new Date(c.created_at).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' }),
      }));
      return {
        id: p.id,
        authorId: p.author_id,
        era: p.era,
        mood: p.mood,
        privacy: p.privacy,
        content: p.content,
        image: p.image,
        createdAt: p.created_at,
        reactions: JSON.parse(p.reactions || '{}'),
        reposts: JSON.parse(p.reposts || '[]'),
        comments,
      };
    });
    const messages = db.prepare('SELECT * FROM messages WHERE from_user = ? OR to_user = ? ORDER BY created_at ASC').all(me.id, me.id).map(m => ({
      id: m.id,
      from: m.from_user,
      to: m.to_user,
      text: m.text,
      time: m.time_label,
      read: Boolean(m.read),
    }));

    return sendJson(res, 200, { me, users, posts, messages });
  }

  // Update Profile (Bio, Era, Accent, Cover, Avatar, Profile Song, Top 5)
  if (req.method === 'PUT' && pathname === '/api/profile') {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });
    const b = await readJsonBody(req);
    db.prepare(`
      UPDATE users SET
        name = ?, location = ?, bio = ?, fav_era = ?, accent_color = ?,
        profile_song_id = ?, anthem = ?, top5 = ?, status = ?,
        avatar_type = ?, avatar_value = ?, cover_type = ?, cover_value = ?
      WHERE id = ?
    `).run(
      b.name || me.name, b.location || '', b.bio || '', b.favEra || me.favEra, b.accentColor || me.accentColor,
      b.profileSongId || me.profileSongId, b.anthem || '', JSON.stringify(b.top5 || []), b.status || '',
      b.avatarType || me.avatarType, b.avatarValue || me.avatarValue, b.coverType || me.coverType, b.coverValue || me.coverValue,
      me.id
    );
    return sendJson(res, 200, { user: formatUser(db.prepare('SELECT * FROM users WHERE id = ?').get(me.id)) });
  }

  // Create Post
  if (req.method === 'POST' && pathname === '/api/posts') {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });
    const b = await readJsonBody(req);
    const id = 'p_' + crypto.randomUUID();
    const now = Date.now();
    db.prepare(`
      INSERT INTO posts (id, author_id, era, mood, privacy, content, image, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `).run(id, me.id, b.era || 'lover', b.mood || '', b.privacy || 'Public', b.content || '', b.image || '', now);
    return sendJson(res, 201, { id, authorId: me.id, era: b.era, mood: b.mood, privacy: b.privacy, content: b.content, image: b.image, createdAt: now, reactions: { like: [], love: [], cry: [], sparkle: [] }, reposts: [], comments: [] });
  }

  // Add Comment
  if (req.method === 'POST' && pathname.match(/^\/api\/posts\/([^/]+)\/comments$/)) {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });
    const postId = pathname.split('/')[3];
    const { text } = await readJsonBody(req);
    const id = 'c_' + crypto.randomUUID();
    db.prepare('INSERT INTO comments (id, post_id, author_id, text, created_at) VALUES (?, ?, ?, ?, ?)').run(id, postId, me.id, String(text || '').trim(), Date.now());
    return sendJson(res, 201, { id, authorId: me.id, text, time: 'Just now' });
  }

  // Send Private Message
  if (req.method === 'POST' && pathname === '/api/messages') {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });
    const { to, text } = await readJsonBody(req);
    const id = 'm_' + crypto.randomUUID();
    const timeLabel = new Date().toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    db.prepare('INSERT INTO messages (id, from_user, to_user, text, time_label, read, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)').run(id, me.id, to, String(text || '').trim(), timeLabel, Date.now());
    return sendJson(res, 201, { id, from: me.id, to, text, time: timeLabel, read: false });
  }

  // Toggle Friend
  if (req.method === 'POST' && pathname === '/api/friends/toggle') {
    const me = getSessionUser(req);
    if (!me) return sendJson(res, 401, { error: 'Unauthorized' });
    const { targetId } = await readJsonBody(req);
    const exists = db.prepare('SELECT 1 FROM friendships WHERE user_id = ? AND friend_id = ?').get(me.id, targetId);
    if (exists) {
      db.prepare('DELETE FROM friendships WHERE (user_id = ? AND friend_id = ?) OR (user_id = ? AND friend_id = ?)').run(me.id, targetId, targetId, me.id);
    } else {
      db.prepare('INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)').run(me.id, targetId);
      db.prepare('INSERT OR IGNORE INTO friendships (user_id, friend_id) VALUES (?, ?)').run(targetId, me.id);
    }
    return sendJson(res, 200, { friends: db.prepare('SELECT friend_id FROM friendships WHERE user_id = ?').all(me.id).map(r => r.friend_id) });
  }

  return sendJson(res, 404, { error: 'Not found' });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`SwiftieVerse listening on http://0.0.0.0:${PORT}`);
});
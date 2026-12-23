'use strict';

/* =========================================================
   UAA · 令牌与会话
   - access_token: JWT(RS256)，默认 15 分钟，不落库
   - refresh_token: 默认 7 天，一次性使用（轮换），用哈希存
   - id_token: JWT，证明认证事实
   - 会话：内存（并发多端），PRD 要求 Redis；此处内存实现，落盘异步备份
   - jti 黑名单：内存 Set（TTL 到令牌自然过期）
   ========================================================= */
const crypto = require('crypto');
const store = require('./store');
const C = require('./crypto');

/* 内存态 */
const sessions = new Map();       // session_id -> session obj
const refreshStore = new Map();   // refresh_token_hash -> { userId, appCode, sessionId, exp, used }
const jtiBlacklist = new Map();   // jti -> exp(ms)
const authCodes = new Map();      // code -> { ... } 授权码（5分钟）
const refreshTokenCurrent = new Map(); // userId|appCode -> current refresh hash（用于检测重复使用）

const NOW = () => Date.now();
const SEC = 1000;

/* ---------------- 配置（默认值） ---------------- */
function cfg() {
  const d = store.getDb();
  const c = d.sys_config || {};
  return {
    accessTtlSec: c.accessTtlSec || 900,        // 15 分钟
    refreshTtlSec: c.refreshTtlSec || 7 * 24 * 3600, // 7 天
    sessionIdleSec: c.sessionIdleSec || 30 * 60,     // 30 分钟空闲
    sessionAbsSec: c.sessionAbsSec || 8 * 3600       // 8 小时绝对
  };
}

/* ---------------- 会话 ---------------- */
function createSession(userId, appCode, ip, userAgent) {
  const sid = crypto.randomBytes(24).toString('hex');
  const now = NOW();
  const c = cfg();
  const s = {
    session_id: sid, user_id: userId, app_code: appCode || null,
    ip: ip || '', user_agent: userAgent || '',
    created_at: now, last_active_at: now,
    expires_at: now + c.sessionAbsSec * SEC,
    idle_expires_at: now + c.sessionIdleSec * SEC,
    revoked: false
  };
  sessions.set(sid, s);
  return s;
}

function getSession(sid) {
  if (!sid) return null;
  const s = sessions.get(sid);
  if (!s || s.revoked) return null;
  const now = NOW();
  if (now > s.expires_at) { sessions.delete(sid); return null; }
  if (now > s.idle_expires_at) { sessions.delete(sid); return null; }
  // 滑动空闲
  const c = cfg();
  s.last_active_at = now;
  s.idle_expires_at = now + c.sessionIdleSec * SEC;
  return s;
}

function revokeSession(sid) { const s = sessions.get(sid); if (s) { s.revoked = true; sessions.delete(sid); } }

function listSessions() {
  const out = [];
  for (const [sid, s] of sessions) {
    if (s.revoked) continue;
    if (NOW() > s.expires_at) { sessions.delete(sid); continue; }
    out.push(s);
  }
  return out.sort((a, b) => b.last_active_at - a.last_active_at);
}

/* 强制下线：撤销该用户（或该用户+应用）的全部会话 + 令牌黑名单 */
function revokeUserSessions(userId, appCode) {
  const d = store.getDb();
  const u = (d.sys_user || []).find(x => x.id === userId || x.sub === userId);
  const sub = u ? u.sub : String(userId);
  const revokedSids = [];
  for (const [sid, s] of sessions) {
    if (s.user_id === userId && (!appCode || s.app_code === appCode)) {
      s.revoked = true; sessions.delete(sid); revokedSids.push(sid);
    }
  }
  // 按 sub 记录黑名单时间点：在 verify 时判断 iat <= revokeAt
  revokePoints.set(sub + '|' + (appCode || '*'), NOW());
  return revokedSids;
}
/* 用户级吊销点：iat <= revokeAt 的令牌一律失效 */
const revokePoints = new Map();

/* ---------------- jti 黑名单 ---------------- */
function blacklistJti(jti, expMs) {
  if (!jti || !expMs) return;
  jtiBlacklist.set(jti, expMs);
}
function isBlacklisted(jti) {
  const exp = jtiBlacklist.get(jti);
  if (exp === undefined) return false;
  if (NOW() > exp) { jtiBlacklist.delete(jti); return false; }
  return true;
}

/* ---------------- 授权码 ---------------- */
function createAuthCode(obj) {
  const code = crypto.randomBytes(24).toString('hex');
  authCodes.set(code, Object.assign({}, obj, { code, created_at: NOW(), exp: NOW() + 5 * 60 * SEC, used: false }));
  return code;
}
function getAuthCode(code) {
  const a = authCodes.get(code);
  if (!a) return null;
  if (a.used || NOW() > a.exp) return null;
  return a;
}
function consumeAuthCode(code) {
  const a = authCodes.get(code);
  if (!a) return null;
  if (a.used || NOW() > a.exp) return null;
  a.used = true;
  return a;
}

/* ---------------- 令牌签发 ---------------- */
function issuer() { return process.env.UAA_ISSUER || ('http://localhost:' + (process.env.UAA_PORT || 4000)); }

function getUserRoles(userId, appCode) {
  const d = store.getDb();
  const out = [];
  (d.sys_user_role || []).forEach((ur) => {
    if (ur.user_id !== userId) return;
    const role = (d.sys_role || []).find(r => r.id === ur.role_id);
    if (!role) return;
    if (appCode) {
      if (role.app_code === appCode || ur.app_code === appCode) out.push(role.role_code);
    } else {
      if (!role.app_code) out.push(role.role_code);
    }
  });
  return out;
}

function signAccessToken(user, app, sessionId, opts) {
  const keys = store.loadAllSigningKeys();
  const cur = keys[0];
  const now = Math.floor(NOW() / 1000);
  const ttl = (app && app.access_ttl) ? app.access_ttl : cfg().accessTtlSec;
  const payload = {
    iss: issuer(),
    sub: user.sub,
    aud: app ? app.app_code : 'uaa-admin',
    exp: now + ttl,
    iat: now,
    nbf: now,
    jti: crypto.randomUUID(),
    client_id: app ? app.client_id : 'uaa-admin',
    tenant_id: user.tenant_id || 'T001',
    name: user.display_name,
    preferred_username: user.username,
    employee_no: user.employee_no || '',
    roles: getUserRoles(user.id, null),
    app_roles: app ? getUserRoles(user.id, app.app_code) : [],
    scope: (opts && opts.scope) || 'openid profile',
    amr: (opts && opts.amr) || ['pwd'],
    auth_time: (opts && opts.auth_time) || now,
    sid: sessionId || null
  };
  return { token: C.signJwt(payload, cur.privateKey, cur.kid), payload, kid: cur.kid };
}

function signIdToken(user, app, sessionId, opts) {
  const keys = store.loadAllSigningKeys();
  const cur = keys[0];
  const now = Math.floor(NOW() / 1000);
  const payload = {
    iss: issuer(),
    sub: user.sub,
    aud: app ? app.app_code : 'uaa-admin',
    exp: now + 900,
    iat: now,
    nbf: now,
    jti: crypto.randomUUID(),
    client_id: app ? app.client_id : 'uaa-admin',
    name: user.display_name,
    preferred_username: user.username,
    nonce: (opts && opts.nonce) || undefined,
    auth_time: (opts && opts.auth_time) || now,
    amr: (opts && opts.amr) || ['pwd'],
    sid: sessionId || null
  };
  return C.signJwt(payload, cur.privateKey, cur.kid);
}

function issueRefreshToken(userId, appCode, sessionId) {
  const raw = crypto.randomBytes(40).toString('hex');
  const hash = C.sha256Hex(raw);
  const c = cfg();
  const exp = NOW() + c.refreshTtlSec * SEC;
  refreshStore.set(hash, { userId, appCode, sessionId, exp, used: false });
  refreshTokenCurrent.set(userId + '|' + appCode, hash);
  return { token: raw, hash, exp };
}

/* 刷新令牌：一次性使用（轮换），检测到旧值重复使用 => 撤销该用户该应用下全部令牌 */
function rotateRefreshToken(raw) {
  const hash = C.sha256Hex(raw);
  const rec = refreshStore.get(hash);
  if (!rec) return { error: 'invalid_grant' };
  if (rec.used) {
    // 重放检测：撤销该用户该应用全部令牌
    revokeUserSessions(rec.userId, rec.appCode);
    return { error: 'invalid_grant', replay: true };
  }
  if (NOW() > rec.exp) { refreshStore.delete(hash); return { error: 'invalid_grant' }; }
  rec.used = true;
  // 签发新 refresh（轮换）
  const next = issueRefreshToken(rec.userId, rec.appCode, rec.sessionId);
  return { userId: rec.userId, appCode: rec.appCode, sessionId: rec.sessionId, refresh: next };
}

function revokeRefreshToken(raw) {
  const hash = C.sha256Hex(raw);
  const rec = refreshStore.get(hash);
  if (rec) { rec.used = true; refreshStore.delete(hash); return true; }
  return false;
}

function revokeAllRefreshForUser(userId, appCode) {
  for (const [h, rec] of refreshStore) {
    if (rec.userId === userId && (!appCode || rec.appCode === appCode)) refreshStore.delete(h);
  }
}

/* ---------------- 令牌校验（供 userinfo / introspect 使用） ---------------- */
function verifyAccessToken(token) {
  const keys = store.loadAllSigningKeys();
  const dec = C.decodeJwt(token);
  if (!dec) return { valid: false, reason: 'invalid_token' };
  // 按 kid 找公钥
  let pub = null;
  for (const k of keys) { if (k.kid === dec.header.kid) { pub = k.publicKey; break; } }
  if (!pub) return { valid: false, reason: 'invalid_token' };
  if (!C.verifyJwtSignature(token, pub)) return { valid: false, reason: 'invalid_token' };
  const p = dec.payload;
  const now = Math.floor(NOW() / 1000);
  if (p.exp && now > p.exp + 60) return { valid: false, reason: 'token_expired' };
  if (p.nbf && now + 60 < p.nbf) return { valid: false, reason: 'invalid_token' };
  if (isBlacklisted(p.jti)) return { valid: false, reason: 'invalid_token' };
  // 用户级吊销点
  const rp = revokePoints.get(p.sub + '|' + '*') || revokePoints.get(p.sub + '|' + p.aud);
  if (rp && (p.iat * 1000) <= rp) return { valid: false, reason: 'invalid_token' };
  return { valid: true, payload: p, header: dec.header };
}

module.exports = {
  cfg, createSession, getSession, revokeSession, listSessions, revokeUserSessions,
  blacklistJti, isBlacklisted,
  createAuthCode, getAuthCode, consumeAuthCode,
  issuer, signAccessToken, signIdToken, issueRefreshToken, rotateRefreshToken,
  revokeRefreshToken, revokeAllRefreshForUser, verifyAccessToken, getUserRoles,
  sessions, refreshStore, authCodes, jtiBlacklist, revokePoints
};

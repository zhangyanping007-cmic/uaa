'use strict';

/* =========================================================
   UAA · 管理端 API（/api/v1/*）
   对齐 PRD 第 7 章（接口清单）与 3.2（权限矩阵）
   鉴权：管理端 access_token（Bearer），接口级 RBAC
   ========================================================= */
const store = require('./store');
const C = require('./crypto');
const T = require('./tokens');
const A = require('./auth');
const U = require('./util');

const NOW = () => Date.now();

/* ------------------ 管理端会话（登录后发管理端 token） ------------------ */
// 管理端 token 也是 JWT（aud = 'uaa-admin'），带 roles（平台角色）
function issueAdminToken(user, sessionId) {
  const keys = store.loadAllSigningKeys();
  const cur = keys[0];
  const now = Math.floor(NOW() / 1000);
  const payload = {
    iss: T.issuer(), sub: user.sub, aud: 'uaa-admin', exp: now + 8 * 3600, iat: now, nbf: now,
    jti: crypto.randomUUID(), client_id: 'uaa-admin',
    name: user.display_name, preferred_username: user.username,
    roles: T.getUserRoles(user.id, null), scope: 'openid profile', amr: ['pwd'], auth_time: now,
    sid: sessionId || null, admin: true
  };
  return { token: C.signJwt(payload, cur.privateKey, cur.kid), payload };
}

/* 校验管理端 token，返回 payload 或 null */
function verifyAdminToken(req) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return null;
  const token = auth.slice(7);
  const v = T.verifyAccessToken(token);
  if (!v.valid) return null;
  if (v.payload.aud !== 'uaa-admin') return null;
  return v.payload;
}

/* 检查角色是否拥有权限 */
function hasRole(payload, allowed) {
  const roles = payload.roles || [];
  return roles.some(r => allowed.includes(r));
}

/* ------------------ 用户序列化（列表脱敏） ------------------ */
function userPublic(u, opts) {
  const o = opts || {};
  const out = {
    id: u.id, sub: u.sub, username: u.username, displayName: u.display_name,
    status: u.status, statusText: A.STATUS_TEXT[u.status] || '',
    employeeNo: u.employee_no || '', orgId: u.org_id,
    mustChangePwd: !!u.must_change_pwd, lastLoginAt: u.last_login_at,
    mobile: o.raw ? u.mobile_enc : U.maskMobile(u.mobile_enc),
    email: u.email || '', remark: u.remark || '',
    createdAt: u.created_at, updatedAt: u.updated_at,
    appRoles: (function(){ const d=store.getDb(); return (d.sys_user_role||[]).filter(x=>x.user_id===u.id && x.app_code).map(x=>x.app_code); })()
  };
  if (o.raw) out.roleCodes = T.getUserRoles(u.id, null);
  return out;
}

/* ------------------ 用户创建 ------------------ */
function createUser(input, operator, ip) {
  const d = store.getDb();
  const username = String(input.username || '').trim();
  const displayName = String(input.displayName || input.display_name || '').trim();
  if (!/^[A-Za-z0-9_]{4,32}$/.test(username)) return { error: '登录名需为 4-32 位字母数字下划线' };
  if (!displayName || displayName.length < 2 || displayName.length > 32) return { error: '姓名需为 2-32 字符' };
  if (d.sys_user.some(u => u.username && u.username.toLowerCase() === username.toLowerCase() && !u.deleted_at)) return { error: '登录名已存在' };
  let mobile = String(input.mobile || '').trim();
  if (mobile && !/^1\d{10}$/.test(mobile)) return { error: '手机号格式不正确' };
  if (mobile && d.sys_user.some(u => u.mobile_hash === C.sha256Hex(mobile) && !u.deleted_at)) return { error: '手机号已存在' };
  const email = String(input.email || '').trim();
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return { error: '邮箱格式不正确' };
  if (email && d.sys_user.some(u => u.email && u.email.toLowerCase() === email.toLowerCase() && !u.deleted_at)) return { error: '邮箱已存在' };

  // 初始密码：留空则默认密码
  let initial = String(input.initialPassword || '').trim();
  const defPwd = (store.getDb().sys_config && store.getDb().sys_config.defaultPassword) || 'Init@2026';
  if (!initial) initial = defPwd;
  else {
    const v = A.validatePassword(initial, { username, mobile, employeeNo: input.employeeNo });
    if (!v.ok) return { error: v.message };
  }

  const uid = store.nextId('user');
  const sub = U.genSub() || ('U' + uid);
  const now = new Date().toISOString();
  const user = {
    id: uid, sub, tenant_id: 'T001', username, display_name: displayName,
    mobile_enc: mobile, mobile_hash: mobile ? C.sha256Hex(mobile) : '',
    email, employee_no: String(input.employeeNo || '').trim(), org_id: input.orgId || null,
    status: 0, must_change_pwd: true, pwd_updated_at: now, last_login_at: null,
    source: input.source || 'manual', created_by: operator ? operator.id : 0, remark: input.remark || '',
    created_at: now, updated_at: now
  };
  d.sys_user.push(user);
  d.sys_user_credential.push({
    id: uid, user_id: uid, password_hash: C.hashPassword(initial), algo: 'scrypt',
    fail_count: 0, locked_until: null, pwd_expire_at: null, version: 1
  });
  d.sys_password_history.push({ id: store.nextId('user'), user_id: uid, password_hash: C.hashPassword(initial), created_at: now });
  // 分配角色（默认普通用户；可传 appRoles）
  assignRoles(uid, input.appRoles, operator);
  A.audit(operator ? operator.id : 0, 'user.create', 'user', uid, null, { username, displayName }, ip);
  store.save();
  return { user, sub, initialPassword: initial };
}

function assignRoles(userId, appRoles, operator) {
  const d = store.getDb();
  // 默认普通用户
  const defaultRole = d.sys_role.find(r => r.role_code === 'user' && r.role_type === 1);
  if (defaultRole && !d.sys_user_role.some(x => x.user_id === userId && x.role_id === defaultRole.id)) {
    d.sys_user_role.push({ id: store.nextId('user'), user_id: userId, role_id: defaultRole.id, app_code: null, granted_by: operator ? operator.id : 0, granted_at: new Date().toISOString() });
  }
  if (Array.isArray(appRoles)) {
    appRoles.forEach(ar => {
      if (!ar || !ar.appCode || !Array.isArray(ar.roleCodes)) return;
      ar.roleCodes.forEach(code => {
        let role = d.sys_role.find(r => r.role_code === code && r.app_code === ar.appCode);
        if (!role) {
          role = { id: store.nextId('role'), role_code: code, role_name: code, role_type: 2, app_code: ar.appCode, remark: '应用角色' };
          d.sys_role.push(role);
        }
        if (!d.sys_user_role.some(x => x.user_id === userId && x.role_id === role.id)) {
          d.sys_user_role.push({ id: store.nextId('user'), user_id: userId, role_id: role.id, app_code: ar.appCode, granted_by: operator ? operator.id : 0, granted_at: new Date().toISOString() });
        }
      });
    });
  }
}

/* ------------------ 用户查询/列表 ------------------ */
function listUsers(filter, page, size, scopeIds) {
  const d = store.getDb();
  let list = d.sys_user.filter(u => !u.deleted_at);
  if (scopeIds) list = list.filter(u => scopeIds.includes(u.id));
  const f = filter || {};
  if (f.keyword) {
    const k = f.keyword.toLowerCase();
    list = list.filter(u => (u.username || '').toLowerCase().includes(k) || (u.display_name || '').toLowerCase().includes(k)
      || (u.employee_no || '').toLowerCase().includes(k) || (u.mobile_enc || '').includes(f.keyword));
  }
  if (f.username) list = list.filter(u => (u.username || '').toLowerCase().includes(f.username.toLowerCase()));
  if (f.status !== undefined && f.status !== '') list = list.filter(u => String(u.status) === String(f.status));
  if (f.orgId !== undefined && f.orgId !== '') list = list.filter(u => String(u.org_id) === String(f.orgId));
  if (f.mobile) list = list.filter(u => (u.mobile_enc || '').includes(f.mobile) || (u.mobile_hash || '') === C.sha256Hex(f.mobile));
  const total = list.length;
  const p = Math.max(1, parseInt(page, 10) || 1);
  const sz = Math.min(200, Math.max(1, parseInt(size, 10) || 20));
  const rows = list.slice((p - 1) * sz, p * sz).map(u => userPublic(u));
  return { total, page: p, size: sz, list: rows };
}

function getUserDetail(id) {
  const u = A.findUserById(id);
  if (!u || u.deleted_at) return null;
  const out = userPublic(u, { raw: false });
  out.roleCodes = T.getUserRoles(u.id, null);
  out.appRoles = (function(){
    const d = store.getDb();
    const m = {};
    (d.sys_user_role || []).filter(x => x.user_id === u.id && x.app_code).forEach(x => {
      (m[x.app_code] = m[x.app_code] || []).push((d.sys_role.find(r => r.id === x.role_id) || {}).role_code);
    });
    return m;
  })();
  return out;
}

/* ------------------ 状态机 ------------------ */
/* 允许的状态流转（PRD 4.2.1） */
const TRANSITIONS = {
  0: [1, 2, 3, 4],   // 待激活 → 正常/锁定/停用/注销
  1: [2, 3, 4],      // 正常 → 锁定/停用/注销
  2: [1, 2, 3, 4],   // 锁定 → 正常(解锁)/停用/注销
  3: [1, 4],         // 停用 → 启用/注销
  4: []              // 注销 → 不可流转
};
function changeStatus(id, action, operator, ip) {
  // action: enable|disable|unlock|lock
  const d = store.getDb();
  const u = A.findUserById(id);
  if (!u || u.deleted_at) return { error: '用户不存在' };
  const cred = A.getUserCredential(u.id);
  let target = null;
  if (action === 'enable') target = 1;
  else if (action === 'disable') target = 3;
  else if (action === 'unlock') target = 1;
  else if (action === 'lock') target = 2;
  else return { error: '未知操作' };
  if (!TRANSITIONS[u.status].includes(target) && u.status !== target) {
    return { error: `不允许从「${A.STATUS_TEXT[u.status]}」流转到目标状态` };
  }
  const before = u.status;
  u.status = target;
  u.updated_at = new Date().toISOString();
  if (target === 1 && cred) { cred.fail_count = 0; cred.locked_until = null; }
  if (target === 3 || target === 2) { T.revokeUserSessions(u.id); T.revokeAllRefreshForUser(u.id); }
  A.audit(operator ? operator.id : 0, 'user.status', 'user', u.id, { status: before }, { status: target }, ip);
  store.save();
  return { ok: true, userPublic: userPublic(u) };
}

/* 逻辑删除 */
function deleteUser(id, operator, ip) {
  const d = store.getDb();
  const u = A.findUserById(id);
  if (!u || u.deleted_at) return { error: '用户不存在' };
  if (operator && u.id === operator.id) return { error: '不能删除自己' };
  // 不能删除最后一个超级管理员
  const isSuper = T.getUserRoles(u.id, null).includes('super_admin');
  if (isSuper) {
    const count = d.sys_user.filter(x => !x.deleted_at && T.getUserRoles(x.id, null).includes('super_admin')).length;
    if (count <= 1) return { error: '不能删除最后一个超级管理员' };
  }
  u.status = A.USER_STATUS.DELETED;
  u.deleted_at = new Date().toISOString();
  u.updated_at = u.deleted_at;
  T.revokeUserSessions(u.id);
  T.revokeAllRefreshForUser(u.id);
  A.audit(operator ? operator.id : 0, 'user.delete', 'user', u.id, null, null, ip);
  store.save();
  return { ok: true };
}

/* 重置密码：返回 12 位临时密码（一次性展示） */
function resetPassword(id, mode, operator, ip) {
  const d = store.getDb();
  const u = A.findUserById(id);
  if (!u || u.deleted_at) return { error: '用户不存在' };
  const temp = C.randomPassword(12);
  const cred = A.getUserCredential(u.id);
  if (!cred) return { error: '凭据不存在' };
  cred.password_hash = C.hashPassword(temp);
  cred.fail_count = 0; cred.locked_until = null;
  cred.version = (cred.version || 0) + 1;
  u.must_change_pwd = true;
  u.updated_at = new Date().toISOString();
  d.sys_password_history.push({ id: store.nextId('user'), user_id: u.id, password_hash: cred.password_hash, created_at: new Date().toISOString() });
  // 立即失效该用户所有在线会话
  T.revokeUserSessions(u.id);
  T.revokeAllRefreshForUser(u.id);
  A.audit(operator ? operator.id : 0, 'user.reset_password', 'user', u.id, null, { mode: mode || 'temp' }, ip);
  store.save();
  return { ok: true, tempPassword: temp };
}

/* ------------------ 应用注册 ------------------ */
function createApp(input, operator, ip) {
  const d = store.getDb();
  const appCode = String(input.appCode || '').trim();
  const appName = String(input.appName || '').trim();
  if (!/^[a-z0-9][a-z0-9_-]{2,40}$/i.test(appCode)) return { error: '应用编码格式不正确' };
  if (!appName) return { error: '应用名称必填' };
  if (d.sys_app.some(a => a.app_code === appCode)) return { error: '应用编码已存在' };
  const clientId = appCode;
  const secret = C.randomToken(24);
  const now = new Date().toISOString();
  const id = store.nextId('app');
  const app = {
    id, app_code: appCode, app_name: appName, client_id: clientId,
    client_secret_hash: C.sha256Hex(secret), client_secret_hash_prev: [],
    redirect_uris: Array.isArray(input.redirectUris) ? input.redirectUris : [],
    post_logout_uris: Array.isArray(input.postLogoutUris) ? input.postLogoutUris : [],
    backchannel_logout_uri: input.backchannelLogoutUri || '',
    scopes: input.scopes || ['openid', 'profile'],
    access_ttl: input.accessTtl || 900, refresh_ttl: input.refreshTtl || 7 * 24 * 3600,
    require_mfa: false, ip_whitelist: input.ipWhitelist || [], status: 1,
    public_client: !!input.publicClient, created_by: operator ? operator.id : 0,
    created_at: now, updated_at: now
  };
  d.sys_app.push(app);
  A.audit(operator ? operator.id : 0, 'app.create', 'app', id, null, { appCode, appName }, ip);
  store.save();
  return { app, secret }; // secret 只在此刻明文返回一次
}
function updateApp(id, input, operator, ip) {
  const d = store.getDb();
  const app = d.sys_app.find(a => a.id === id);
  if (!app) return { error: '应用不存在' };
  const fields = ['app_name', 'redirect_uris', 'post_logout_uris', 'backchannel_logout_uri', 'scopes', 'access_ttl', 'refresh_ttl', 'ip_whitelist'];
  fields.forEach(f => { if (input[f] !== undefined) app[f] = input[f]; });
  if (input.status !== undefined) app.status = input.status;
  app.updated_at = new Date().toISOString();
  A.audit(operator ? operator.id : 0, 'app.update', 'app', id, null, input, ip);
  store.save();
  return { ok: true, app };
}
function rotateAppSecret(id, operator, ip) {
  const d = store.getDb();
  const app = d.sys_app.find(a => a.id === id);
  if (!app) return { error: '应用不存在' };
  const newSecret = C.randomToken(24);
  app.client_secret_hash_prev = [app.client_secret_hash].concat(app.client_secret_hash_prev || []).slice(0, 1);
  app.client_secret_hash = C.sha256Hex(newSecret);
  app.updated_at = new Date().toISOString();
  A.audit(operator ? operator.id : 0, 'app.rotate_secret', 'app', id, null, null, ip);
  store.save();
  return { secret: newSecret };
}
function listApps() {
  return (store.getDb().sys_app || []).map(a => ({
    id: a.id, appCode: a.app_code, appName: a.app_name, clientId: a.client_id,
    redirectUris: a.redirect_uris, postLogoutUris: a.post_logout_uris,
    backchannelLogoutUri: a.backchannel_logout_uri, scopes: a.scopes,
    status: a.status, requireMfa: a.require_mfa,
    accessTtl: a.access_ttl, refreshTtl: a.refresh_ttl, publicClient: a.public_client,
    createdAt: a.created_at
  }));
}

/* ------------------ 会话管理 ------------------ */
function listOnlineSessions(filter) {
  const d = store.getDb();
  const f = filter || {};
  let list = T.listSessions();
  if (f.userId) list = list.filter(s => s.user_id === parseInt(f.userId, 10));
  if (f.appCode) list = list.filter(s => s.app_code === f.appCode);
  return list.map(s => {
    const u = d.sys_user.find(x => x.id === s.user_id);
    return {
      sessionId: s.session_id, userId: s.user_id, username: u ? u.username : '', displayName: u ? u.display_name : '',
      appCode: s.app_code, ip: s.ip, userAgent: s.user_agent,
      createdAt: new Date(s.created_at).toISOString(), lastActiveAt: new Date(s.last_active_at).toISOString(),
      expiresAt: new Date(s.expires_at).toISOString()
    };
  });
}
function kickSession(sessionId) { T.revokeSession(sessionId); return { ok: true }; }

/* ------------------ 登录日志/审计 ------------------ */
function listLoginLogs(filter, page, size) {
  const d = store.getDb();
  let list = (d.sys_login_log || []).slice().reverse();
  const f = filter || {};
  if (f.username) list = list.filter(x => (x.username || '').includes(f.username));
  if (f.result) list = list.filter(x => x.result === f.result);
  if (f.appCode) list = list.filter(x => x.app_code === f.appCode);
  const total = list.length;
  const p = Math.max(1, parseInt(page, 10) || 1), sz = Math.min(200, Math.max(1, parseInt(size, 10) || 20));
  return { total, page: p, size: sz, list: list.slice((p - 1) * sz, p * sz) };
}
function listAuditLogs(filter, page, size) {
  const d = store.getDb();
  let list = (d.sys_audit_log || []).slice().reverse();
  const f = filter || {};
  if (f.action) list = list.filter(x => (x.action || '').includes(f.action));
  const total = list.length;
  const p = Math.max(1, parseInt(page, 10) || 1), sz = Math.min(200, Math.max(1, parseInt(size, 10) || 20));
  return { total, page: p, size: sz, list: list.slice((p - 1) * sz, p * sz) };
}

/* ------------------ 无依赖 token 生成（用 crypto） ------------------ */
const crypto = require('crypto');

/* 管理员登录（管理后台） */
function adminLogin(identifier, password, ip, meta) {
  const r = A.login(identifier, password, Object.assign({}, meta, { ip }));
  if (!r.ok) return r;
  // 首次登录/密码过期 → 需要改密。此时先创建一个会话（供改密页使用），并告诉前端去改密页
  if (r.user.must_change_pwd) {
    const session = T.createSession(r.user.id, 'uaa-admin', ip, meta && meta.ua);
    return { ok: false, mustChangePwd: true, sessionId: session.session_id,
      error: { code: '40304', message: '首次登录须修改密码，正在前往改密…' }, user: r.user };
  }
  const roles = T.getUserRoles(r.user.id, null);
  if (!roles.some(rc => ['super_admin', 'sys_admin', 'auditor'].includes(rc))) {
    return { ok: false, error: { code: '40301', message: '该账号不是管理员，无法登录管理后台' }, user: r.user };
  }
  const session = T.createSession(r.user.id, 'uaa-admin', ip, meta && meta.ua);
  const tk = issueAdminToken(r.user, session.session_id);
  return { ok: true, token: tk.token, payload: tk.payload, user: r.user };
}

module.exports = {
  issueAdminToken, verifyAdminToken, hasRole, userPublic,
  createUser, listUsers, getUserDetail, changeStatus, deleteUser, resetPassword,
  createApp, updateApp, rotateAppSecret, listApps,
  listOnlineSessions, kickSession, listLoginLogs, listAuditLogs,
  adminLogin, TRANSITIONS, assignRoles
};

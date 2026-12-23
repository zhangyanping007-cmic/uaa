'use strict';

/* =========================================================
   UAA · 认证核心（登录 + 账号状态机 + 密码策略 + 登录日志）
   对齐 PRD 4.1（登录认证）/ 4.1.4（安全策略）/ 4.2.1（状态机）
   ========================================================= */
const store = require('./store');
const C = require('./crypto');
const T = require('./tokens');
const { maskMobile, genRequestId } = require('./util');

const NOW = () => Date.now();

/* 账号状态 */
const USER_STATUS = { PENDING: 0, NORMAL: 1, LOCKED: 2, DISABLED: 3, DELETED: 4 };
const STATUS_TEXT = { 0: '待激活', 1: '正常', 2: '锁定', 3: '停用', 4: '注销' };

/* 默认密码策略（PRD 4.1.4） */
function defaultPolicy() {
  return {
    minLength: 10,
    requireClasses: 3,          // 大写/小写/数字/符号 至少 3 类
    maxAgeDays: 90,             // 0 = 不限
    historyCount: 5,            // 历史 5 次不可复用
    maxFailCount: 5,            // 连续失败锁定
    lockMinutes: 30,            // 锁定时长
    captchaAfterFail: 3         // 连续失败 3 次出验证码
  };
}

function getPolicy() {
  const d = store.getDb();
  return Object.assign(defaultPolicy(), d.sys_config && d.sys_config.policy || {});
}

/* 弱口令字典（简化，含常见弱口令） */
const WEAK_PASSWORDS = new Set([
  '1234567890', 'password', 'password1', 'abc123456', 'admin12345', 'qwerty123',
  '12345678a', 'a12345678', '111111111', '888888888', 'admin@123', 'Admin@123',
  'Admin@1234', 'Admin@12345', '123456789', '12345678', '666666666', 'qwertyuiop',
  'iloveyou1', 'welcome1', 'letmein1', '123456aA', 'Aa123456', '1qaz2wsx', 'zxcvbnm123'
]);

/* 密码复杂度校验：返回 { ok, message } */
function validatePassword(pwd, opts) {
  const o = opts || {};
  const policy = getPolicy();
  const pw = String(pwd || '');
  if (pw.length < policy.minLength) return { ok: false, message: `密码长度至少 ${policy.minLength} 位` };
  if (pw.length > 64) return { ok: false, message: '密码长度不能超过 64 位' };
  let classes = 0;
  if (/[A-Z]/.test(pw)) classes++;
  if (/[a-z]/.test(pw)) classes++;
  if (/[0-9]/.test(pw)) classes++;
  if (/[^A-Za-z0-9]/.test(pw)) classes++;
  if (classes < policy.requireClasses) return { ok: false, message: `密码需包含大写字母、小写字母、数字、符号中的至少 ${policy.requireClasses} 类` };
  if (WEAK_PASSWORDS.has(pw.toLowerCase()) || WEAK_PASSWORDS.has(pw)) return { ok: false, message: '密码过于简单' };
  // 不能与登录名/手机号/工号相同或高度相似
  if (o.username && pw.toLowerCase().includes(String(o.username).toLowerCase())) return { ok: false, message: '密码不能包含登录名' };
  if (o.mobile && pw.includes(String(o.mobile))) return { ok: false, message: '密码不能包含手机号' };
  if (o.employeeNo && pw.toLowerCase().includes(String(o.employeeNo).toLowerCase())) return { ok: false, message: '密码不能包含工号' };
  return { ok: true };
}

/* ---------------- 登录日志 ---------------- */
function logLogin(obj) {
  const d = store.getDb();
  const id = store.nextId('login_log');
  const rec = {
    id, user_id: obj.user_id || null, username: obj.username || '', sub: obj.sub || '',
    app_id: obj.app_id || null, app_code: obj.app_code || '', ip: obj.ip || '',
    user_agent: obj.user_agent || '', result: obj.result || 'fail',
    fail_reason: obj.fail_reason || '', login_at: obj.login_at || new Date().toISOString()
  };
  d.sys_login_log.push(rec);
  // 控制总量，保留 5000 条（PRD 要求 180 天，这里按条数简化）
  if (d.sys_login_log.length > 5000) d.sys_login_log.shift();
  store.save();
  return rec;
}

/* ---------------- 账号查找 ---------------- */
function findUserByIdentifier(identifier) {
  const d = store.getDb();
  const id = String(identifier || '').trim();
  if (!id) return null;
  const users = d.sys_user.filter(u => !u.deleted_at);
  // 优先级：登录名 → 手机号 → 工号
  let u = users.find(x => x.username && x.username.toLowerCase() === id.toLowerCase());
  if (u) return u;
  u = users.find(x => x.mobile_hash && x.mobile_hash === C.sha256Hex(id));
  if (u) return u;
  u = users.find(x => x.employee_no && x.employee_no === id);
  return u || null;
}

function findUserById(id) {
  return store.getDb().sys_user.find(u => u.id === id) || null;
}

function getUserCredential(userId) {
  return store.getDb().sys_user_credential.find(c => c.user_id === userId) || null;
}

/* ---------------- 核心：登录校验（顺序按 PRD 4.1.1） ---------------- */
/**
 * @returns { ok:boolean, user?, error?:{code,message}, mustChangePwd? }
 */
function login(identifier, password, meta) {
  const m = meta || {};
  const d = store.getDb();
  const user = findUserByIdentifier(identifier);
  if (!user) return { ok: false, error: { code: '40103', message: '账号不存在' } };
  const cred = getUserCredential(user.id);
  if (!cred) return { ok: false, error: { code: '40103', message: '账号凭据异常' } };
  const now = NOW();

  // 1) 账号状态（在密码校验之前，避免对停用账号做无谓运算）
  // 2) 锁定
  if (user.status === USER_STATUS.LOCKED) {
    if (cred.locked_until && now > cred.locked_until) {
      // 到期自动解锁
      user.status = USER_STATUS.NORMAL;
      cred.fail_count = 0; cred.locked_until = null; store.save();
    } else {
      return { ok: false, error: { code: '40303', message: '账号已锁定，请稍后再试或联系管理员' }, user };
    }
  }
  // 3) 停用/注销
  if (user.status === USER_STATUS.DISABLED) return { ok: false, error: { code: '40302', message: '账号已停用' }, user };
  if (user.status === USER_STATUS.DELETED || user.deleted_at) return { ok: false, error: { code: '40302', message: '账号已注销' }, user };

  // 4) 密码校验
  const pwOk = C.verifyPassword(password, cred.password_hash);
  if (!pwOk) {
    cred.fail_count = (cred.fail_count || 0) + 1;
    const policy = getPolicy();
    if (cred.fail_count >= policy.maxFailCount) {
      user.status = USER_STATUS.LOCKED;
      cred.locked_until = now + policy.lockMinutes * 60 * 1000;
      store.save();
      return { ok: false, error: { code: '40303', message: `密码错误次数过多，账号已锁定 ${policy.lockMinutes} 分钟` }, user };
    }
    store.save();
    return { ok: false, error: { code: '40103', message: '账号或密码错误' }, user, failCount: cred.fail_count };
  }

  // 5) 密码过期
  const policy = getPolicy();
  if (policy.maxAgeDays > 0 && user.pwd_updated_at) {
    const age = now - Date.parse(user.pwd_updated_at);
    if (age > policy.maxAgeDays * 24 * 3600 * 1000) user.must_change_pwd = true;
  }

  // 6) 登录成功：重置失败计数、更新最后登录、待激活 → 正常
  cred.fail_count = 0;
  if (user.status === USER_STATUS.PENDING) user.status = USER_STATUS.NORMAL;
  user.last_login_at = new Date().toISOString();
  user.updated_at = new Date().toISOString();
  store.save();
  return { ok: true, user, cred, mustChangePwd: !!user.must_change_pwd };
}

/* 检查登录限流（内存） */
class LoginRateLimiter {
  constructor() { this.ip = new Map(); this.acct = new Map(); }
  _hit(map, key, limit, windowMs) {
    const now = NOW();
    let b = map.get(key);
    if (!b || now - b.start > windowMs) { b = { start: now, count: 0 }; map.set(key, b); }
    b.count++;
    if (b.count > limit) return { allowed: false, retryAfter: Math.ceil((windowMs - (now - b.start)) / 1000) };
    return { allowed: true };
  }
  hit(ip, account) {
    const r1 = this._hit(this.ip, ip || 'unknown', 30, 60 * 1000);
    if (!r1.allowed) return r1;
    const r2 = this._hit(this.acct, String(account || '').toLowerCase(), 10, 60 * 1000);
    return r2;
  }
  reset(account) { this.acct.delete(String(account || '').toLowerCase()); }
}
const loginLimiter = new LoginRateLimiter();

/* 登录失败计数（用于是否显示验证码）：按账号统计 */
const failCounter = new Map();
function getFailCount(account) { return failCounter.get(String(account || '').toLowerCase()) || 0; }
function bumpFailCount(account) { const k = String(account || '').toLowerCase(); failCounter.set(k, getFailCount(k) + 1); }
function resetFailCount(account) { failCounter.delete(String(account || '').toLowerCase()); }

/* 审计日志 */
function audit(operatorId, action, targetType, targetId, before, after, ip) {
  const d = store.getDb();
  const id = store.nextId('audit_log');
  d.sys_audit_log.push({
    id, operator_id: operatorId || null, action, target_type: targetType || '', target_id: targetId || null,
    before_json: before == null ? null : JSON.stringify(before),
    after_json: after == null ? null : JSON.stringify(after),
    ip: ip || '', created_at: new Date().toISOString()
  });
  if (d.sys_audit_log.length > 10000) d.sys_audit_log.shift();
  store.save();
  return id;
}

module.exports = {
  USER_STATUS, STATUS_TEXT, defaultPolicy, getPolicy, validatePassword,
  logLogin, findUserByIdentifier, findUserById, getUserCredential,
  login, loginLimiter, getFailCount, bumpFailCount, resetFailCount, audit,
  maskMobile, genRequestId
};

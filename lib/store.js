'use strict';

/* =========================================================
   UAA · 数据存储（文件持久化 JSON，零依赖）
   数据结构对齐 PRD 6.2 核心表：
     sys_user / sys_user_credential / sys_password_history / sys_app
     sys_role / sys_user_role / sys_session / sys_login_log / sys_audit_log
     sys_import_task / sys_import_task_row / sys_org
   说明：PRD 选型为 MySQL+Redis，本实现按「选型只影响实现，规范不变」原则
   用单文件 JSON + 内存会话实现；字段名与 PRD 一致，便于日后平滑迁移。
   ========================================================= */
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const DATA_DIR = path.join(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_FILE = path.join(DATA_DIR, 'signing-key.json');

let db = null;
let dirty = false;
let saveTimer = null;

function emptyDb() {
  return {
    meta: { version: 1, created_at: new Date().toISOString() },
    sys_user: [],              // 用户
    sys_user_credential: [],   // 凭据（与用户 1:1）
    sys_password_history: [],  // 密码历史
    sys_app: [],               // 接入应用
    sys_role: [],              // 角色
    sys_user_role: [],         // 用户-角色
    sys_session: [],           // 会话（内存为主，异步落盘供审计）
    sys_login_log: [],         // 登录日志
    sys_audit_log: [],         // 操作审计
    sys_import_task: [],       // 批量导入任务
    sys_import_task_row: [],   // 导入任务明细
    sys_config: {},            // 系统参数（密码策略等）
    sys_org: [],               // 组织（可选）
    seq: { user: 0, app: 0, role: 0, session: 0, login_log: 0, audit_log: 0, import_task: 0, org: 0 }
  };
}

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function load() {
  ensureDir();
  if (!fs.existsSync(DB_FILE)) {
    db = emptyDb();
    saveNow();
    return db;
  }
  try {
    db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    // 兼容补齐缺失字段
    const base = emptyDb();
    for (const k of Object.keys(base)) {
      if (db[k] === undefined) db[k] = base[k];
    }
    if (!db.meta) db.meta = base.meta;
    if (!db.seq) db.seq = base.seq;
  } catch (e) {
    console.error('[store] 读取 db.json 失败，将备份并使用空库：', e.message);
    try { fs.copyFileSync(DB_FILE, DB_FILE + '.broken.' + Date.now()); } catch (e2) {}
    db = emptyDb();
    saveNow();
  }
  return db;
}

function getDb() { if (!db) load(); return db; }

/* 立即落盘（原子写：临时文件 + rename） */
function saveNow() {
  if (!db) return;
  ensureDir();
  try {
    const tmp = DB_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
    fs.renameSync(tmp, DB_FILE);
  } catch (e) {
    console.error('[store] 保存 db.json 失败：', e.message);
  }
  dirty = false;
}

/* 延迟落盘（100ms 合并写） */
function save() {
  dirty = true;
  if (saveTimer) return;
  saveTimer = setTimeout(() => { saveTimer = null; if (dirty) saveNow(); }, 100);
}

/* 自增 id */
function nextId(table) {
  const d = getDb();
  d.seq[table] = (d.seq[table] || 0) + 1;
  save();
  return d.seq[table];
}

/* ---------------- 签名密钥（RS256）持久化 ---------------- */
let keyCache = null;
function loadSigningKey() {
  if (keyCache) return keyCache;
  ensureDir();
  if (fs.existsSync(KEY_FILE)) {
    try {
      const k = JSON.parse(fs.readFileSync(KEY_FILE, 'utf8'));
      if (k.privateKey && k.publicKey && k.kid) {
        keyCache = k;
        return keyCache;
      }
    } catch (e) {}
  }
  // 生成
  const { genRsaKeyPair, publicKeyToJwk } = require('./crypto');
  const kp = genRsaKeyPair();
  const out = {
    kid: kp.kid,
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    jwk: publicKeyToJwk(kp.publicKey, kp.kid),
    created_at: new Date().toISOString()
  };
  fs.writeFileSync(KEY_FILE, JSON.stringify(out, null, 2), 'utf8');
  keyCache = out;
  return keyCache;
}

/* 支持双密钥并行（轮换）：当前密钥 + 旧密钥 */
function loadAllSigningKeys() {
  ensureDir();
  const keys = [];
  const files = fs.existsSync(DATA_DIR) ? fs.readdirSync(DATA_DIR).filter(f => /^signing-key.*\.json$/.test(f)) : [];
  for (const f of files) {
    try {
      const k = JSON.parse(fs.readFileSync(path.join(DATA_DIR, f), 'utf8'));
      if (k.kid && k.privateKey && k.publicKey) keys.push(k);
    } catch (e) {}
  }
  if (!keys.length) keys.push(loadSigningKey());
  return keys;
}

/* ---------------- 初始种子数据 ---------------- */
function seedIfNeeded(adminDefaultPwd) {
  const d = getDb();
  // 初始角色
  if (!d.sys_role.length) {
    d.sys_role.push(
      { id: nextId('role'), role_code: 'super_admin', role_name: '超级管理员', role_type: 1, app_id: null, remark: '平台超级管理员' },
      { id: nextId('role'), role_code: 'sys_admin', role_name: '系统管理员', role_type: 1, app_id: null, remark: '业务线管理员' },
      { id: nextId('role'), role_code: 'auditor', role_name: '审计员', role_type: 1, app_id: null, remark: '只读审计' },
      { id: nextId('role'), role_code: 'user', role_name: '普通用户', role_type: 1, app_id: null, remark: '普通员工' }
    );
    saveNow();
  }
  // 初始超级管理员
  const adminExists = d.sys_user.some(u => u.username === 'admin');
  if (!adminExists) {
    require('./crypto');
    const { hashPassword } = require('./crypto');
    const pwd = adminDefaultPwd || 'Admin@12345';
    const sub = 'U0000000000' + String(nextId('user')).padStart(3, '0');
    const uid = nextId('user');
    const role = d.sys_role.find(r => r.role_code === 'super_admin');
    d.sys_user.push({
      id: uid, sub, tenant_id: 'T001', username: 'admin', display_name: '超级管理员',
      mobile_enc: '', mobile_hash: '', email: '', employee_no: '', org_id: null,
      status: 1, must_change_pwd: true, pwd_updated_at: new Date().toISOString(),
      last_login_at: null, source: 'system', created_by: 0,
      created_at: new Date().toISOString(), updated_at: new Date().toISOString()
    });
    d.sys_user_credential.push({
      id: uid, user_id: uid, password_hash: hashPassword(pwd), algo: 'scrypt',
      fail_count: 0, locked_until: null, pwd_expire_at: null, version: 1
    });
    d.sys_user_role.push({ id: uid, user_id: uid, role_id: role.id, app_code: null, granted_by: 0, granted_at: new Date().toISOString() });
    saveNow();
    console.log('[store] 已创建初始超级管理员 admin / ' + pwd + '（首次登录必须改密）');
  }
}

/* 系统参数默认值 */
function getConfig(key, def) {
  const d = getDb();
  if (!d.sys_config) d.sys_config = {};
  if (!(key in d.sys_config)) return def;
  return d.sys_config[key];
}

module.exports = {
  DATA_DIR, DB_FILE, KEY_FILE,
  load, getDb, save, saveNow, nextId,
  loadSigningKey, loadAllSigningKeys, seedIfNeeded, getConfig
};

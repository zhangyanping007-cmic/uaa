#!/usr/bin/env node
/**
 * 统一用户管理模块（UAA）· 独立服务
 * 零依赖 Node.js（Node 18+）：OIDC/OAuth2.1 + 账号管理 + 审计
 *
 * 启动：
 *   node server.js                          （默认 HTTP 4000）
 *   SSL_CERT=certs/cert.pem SSL_KEY=certs/key.pem UAA_PORT=4443 node server.js   （HTTPS）
 *
 * 环境变量：
 *   UAA_PORT        监听端口（默认 4000）
 *   UAA_HOST        监听地址（默认 0.0.0.0）
 *   UAA_ISSUER      issuer（默认 http://localhost:UAA_PORT；HTTPS 时设 https://域名）
 *   SSL_CERT/SSL_KEY  PEM 证书/私钥路径（可选）
 *   UAA_ADMIN_PWD   初始超级管理员 admin 的默认密码（默认 Admin@12345）
 */
'use strict';

const http = require('http');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { URL } = require('url');

const store = require('./lib/store');
const C = require('./lib/crypto');
const T = require('./lib/tokens');
const A = require('./lib/auth');
const O = require('./lib/oidc');
const ADMIN = require('./lib/admin');
const U = require('./lib/util');

/* ---------------- 加载 .env ---------------- */
(function loadDotEnv(file) {
  try {
    if (!fs.existsSync(file)) return;
    const content = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
    content.split(/\r?\n/).forEach((line) => {
      const s = line.trim();
      if (!s || s.startsWith('#')) return;
      const eq = s.indexOf('=');
      if (eq <= 0) return;
      const key = s.slice(0, eq).trim();
      let val = s.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
      if (!(key in process.env)) process.env[key] = val;
    });
  } catch (e) { console.warn('[env] 读取 .env 失败：', e.message); }
})(path.join(__dirname, '.env'));

/* ---------------- 配置 ---------------- */
const PORT = parseInt(process.env.UAA_PORT || process.env.PORT || '4000', 10);
const HOST = process.env.UAA_HOST || '0.0.0.0';
const SSL_CERT = process.env.SSL_CERT || '';
const SSL_KEY = process.env.SSL_KEY || '';
const _resolve = (p) => (path.isAbsolute(p) ? p : path.join(__dirname, p));
const PUBLIC_DIR = path.join(__dirname, 'public');

/* 安全的站内跳转：仅允许以 / 开头的站内相对路径（防开放重定向） */
/* 已注册应用的来源 origin 白名单：把所有 app 的 redirect_uris / post_logout_uris 的 origin 收集起来。
   用于「返回来源应用」：只允许跳回已注册应用，防止开放重定向。 */
function registeredAppOrigins() {
  const set = new Set();
  try {
    const d = store.getDb();
    (d.sys_app || []).forEach(a => {
      (a.redirect_uris || []).concat(a.post_logout_uris || []).forEach(u => {
        try { set.add(new URL(u).origin); } catch (e) {}
      });
    });
  } catch (e) {}
  // 额外允许的公网 origin（UAA_EXTRA_REDIRECT_ORIGINS）也加入白名单
  try { O.extraRedirectOrigins().forEach(o => set.add(o)); } catch (e) {}
  return set;
}

/* 安全的「来源应用」解析：
   - 站内相对路径（以 / 开头且不是 //）→ 直接允许
   - 完整 http(s) URL → 仅当 origin 属于「已注册应用」白名单时允许；否则回退 fallback
   - 支持多个 fallback 场景（默认 '/profile'） */
function resolveSafeNext(n, fallback) {
  const fb = fallback || '/profile';
  const s = String(n == null ? '' : n).trim();
  if (!s) return fb;
  if (s.startsWith('/') && !s.startsWith('//') && !s.startsWith('/\\')) return s;
  try {
    const u = new URL(s);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return fb;
    if (registeredAppOrigins().has(u.origin)) return u.toString();
  } catch (e) {}
  return fb;
}

/* 初始化数据 + 种子 */
store.load();
store.seedIfNeeded(process.env.UAA_ADMIN_PWD || 'Admin@12345');
store.loadSigningKey();

/* ---------------- CAPTCHA 存储 ---------------- */
const captchas = new Map(); // captchaId -> { code, exp }

/* ---------------- 静态化工具 ---------------- */
function sendHtml(res, status, html, cookies) {
  const headers = { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': Buffer.byteLength(html) };
  if (cookies) headers['Set-Cookie'] = cookies;
  res.writeHead(status, headers);
  res.end(html);
}
function sendCss(res, content) {
  res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Content-Length': Buffer.byteLength(content) });
  res.end(content);
}
function sendJs(res, content) {
  res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Content-Length': Buffer.byteLength(content) });
  res.end(content);
}

/* ---------------- 登录/改密/验证码 页面 ---------------- */
function pageLogin(next, error, captchaRequired) {
  const n = U.escapeHtml(next || '/oauth2/authorize');
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>统一登录 · UAA</title><link rel="stylesheet" href="/login.css"></head><body>
<div class="card">
  <div class="logo">统一用户管理（UAA）</div>
  <div class="sub">统一身份认证 · 一次登录，多系统通用</div>
  ${error ? `<div class="err">${U.escapeHtml(error)}</div>` : ''}
  <form method="post" action="/login">
    <input type="hidden" name="next" value="${n}" />
    <label>账号（登录名 / 手机号 / 工号）</label>
    <input type="text" name="username" id="username" placeholder="请输入账号" autocomplete="username" required />
    <label>密码</label>
    <input type="password" name="password" placeholder="请输入密码" autocomplete="current-password" required />
    <div class="cap" id="capWrap" style="display:${captchaRequired ? 'flex' : 'none'}">
      <input type="text" name="captcha" id="captchaInput" placeholder="验证码" autocomplete="off" />
      <img id="capImg" src="/captcha" alt="验证码" width="120" height="40" onclick="this.src='/captcha?t='+Date.now()" title="点击刷新" />
    </div>
    <button type="submit">登 录</button>
  </form>
  <div class="tip">账号由管理员统一分配 · 忘记密码请联系管理员</div>
</div>
<script>
  // 账号输入时预判是否需要验证码（简化：提交后若需验证码，服务端会带 captchaRequired 重绘）
</script>
</body></html>`;
}

function pageChangePassword(next, error) {
  const n = U.escapeHtml(next || '/');
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>修改密码 · UAA</title><link rel="stylesheet" href="/login.css"></head><body>
<script>
  // 从管理后台来的（next=/admin）：改密成功回 /admin 时提示“请用新密码重新登录”
  try { if (String(location.search).indexOf('next=%2Fadmin') >= 0 || String(location.search).indexOf('next=%2fadmin') >= 0) sessionStorage.setItem('uaa_pwd_changed', '1'); } catch(e) {}
</script>
<div class="card">
  <div class="logo">修改密码</div>
  <div class="sub">首次登录或密码过期须先修改密码</div>
  ${error ? `<div class="err">${U.escapeHtml(error)}</div>` : ''}
  <form method="post" action="/change-password">
    <input type="hidden" name="next" value="${n}" />
    <label>原密码</label>
    <input type="password" name="oldPassword" placeholder="请输入原密码" required />
    <label>新密码（至少 10 位，含大小写/数字/符号至少 3 类）</label>
    <input type="password" name="newPassword" placeholder="请输入新密码" required />
    <label>确认新密码</label>
    <input type="password" name="confirmPassword" placeholder="请再次输入新密码" required />
    <button type="submit">确认修改</button>
  </form>
</div>
</body></html>`;
}

/* 个人信息页（个人资料 + 修改密码入口） */
function pageProfile(user, msg, error) {
  const u = user;
  const roles = T.getUserRoles(u.id, null).join('、') || '普通用户';
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>个人中心 · UAA</title>
<link rel="stylesheet" href="/login.css">
<style>
  .profile-wrap{max-width:640px;margin:40px auto;padding:0 16px;}
  .profile-card{background:#fff;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.12);padding:26px 28px;margin-bottom:16px;}
  .profile-head{display:flex;align-items:center;gap:14px;margin-bottom:18px;}
  .profile-avatar{width:56px;height:56px;border-radius:50%;background:linear-gradient(135deg,#0e6fa8,#0a4f7a);color:#fff;
    display:flex;align-items:center;justify-content:center;font-size:24px;font-weight:700;flex:0 0 auto;}
  .profile-head h2{margin:0 0 2px;font-size:19px;color:#0f172a;}
  .profile-head .sub{margin:0;text-align:left;font-size:12px;color:#64748b;}
  .kv{display:grid;grid-template-columns:96px 1fr;gap:6px 12px;font-size:13px;margin:4px 0 16px;color:#334155;}
  .kv .k{color:#64748b;}
  .field{margin-bottom:12px;}
  .field label{display:block;font-size:12px;color:#334155;font-weight:600;margin-bottom:4px;}
  .field input{width:100%;padding:9px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;outline:none;font-family:inherit;}
  .field input:focus{border-color:#0e6fa8;box-shadow:0 0 0 3px rgba(14,111,168,.15);}
  .field input[readonly]{background:#f1f5f9;color:#64748b;}
  /* 三个按钮一行：保存资料占剩余宽度（1fr），另两个自适应（auto） */
  .btns{display:grid;grid-template-columns:minmax(140px,1fr) auto auto;gap:10px;margin-top:14px;align-items:stretch;}
  .btns > *{box-sizing:border-box;height:40px;display:inline-flex;align-items:center;justify-content:center;
    font-size:14px;font-family:inherit;line-height:1;border-radius:8px;white-space:nowrap;padding:0 16px;}
  .btn-primary{background:#0e6fa8;color:#fff;border:1px solid #0e6fa8;font-weight:700;cursor:pointer;}
  .btn-primary:hover{background:#0c5f92;border-color:#0c5f92;}
  .btn-ghost{background:#fff;border:1px solid #cbd5e1;color:#334155;cursor:pointer;text-decoration:none;}
  .btn-ghost:hover{border-color:#0e6fa8;color:#0e6fa8;}
  /* 没有「返回应用」按钮时两列即可 */
  .btns.btns-2{grid-template-columns:minmax(140px,1fr) auto;}
  @media (max-width: 560px){ .btns{grid-template-columns:1fr 1fr;} .btns .btn-primary{grid-column:1/-1;} }
  .msg{background:#dcfce7;color:#166534;font-size:12px;border-radius:8px;padding:8px 10px;margin-bottom:12px;}
</style></head><body style="margin:0;min-height:100vh;font-family:'Microsoft YaHei','PingFang SC',system-ui,sans-serif;background:linear-gradient(135deg,#0e6fa8,#0a4f7a);">
<div class="profile-wrap">
  <div class="profile-card">
    <div class="profile-head">
      <div class="profile-avatar">${U.escapeHtml((u.display_name || u.username || '?').slice(0,1))}</div>
      <div><h2>${U.escapeHtml(u.display_name || u.username)}</h2>
      <div class="sub">${U.escapeHtml(u.username)} · ${U.escapeHtml(roles)}</div></div>
    </div>
    ${msg ? `<div class="msg">${U.escapeHtml(msg)}</div>` : ''}
    ${error ? `<div class="err">${U.escapeHtml(error)}</div>` : ''}
    <div class="kv">
      <span class="k">用户标识 sub</span><span>${U.escapeHtml(u.sub)}</span>
      <span class="k">登录名</span><span>${U.escapeHtml(u.username)}</span>
      <span class="k">工号</span><span>${U.escapeHtml(u.employee_no || '—')}</span>
      <span class="k">手机号</span><span>${U.escapeHtml(U.maskMobile(u.mobile_enc) || '—')}</span>
      <span class="k">角色</span><span>${U.escapeHtml(roles)}</span>
      <span class="k">状态</span><span>${U.escapeHtml(A.STATUS_TEXT[u.status] || '')}</span>
      <span class="k">上次登录</span><span>${U.escapeHtml(u.last_login_at || '—')}</span>
    </div>
    <form method="post" action="/profile?next=${encodeURIComponent(u.__next || '')}" style="margin-top:4px;" id="profileForm">
      <div class="field"><label>姓名（显示名）</label>
        <input type="text" name="displayName" value="${U.escapeHtml(u.display_name || '')}" maxlength="32" required /></div>
      <div class="field"><label>邮箱</label>
        <input type="email" name="email" value="${U.escapeHtml(u.email || '')}" placeholder="example@company.com" /></div>
      <div class="field"><label>手机号</label>
        <input type="text" name="mobile" value="" placeholder="留空表示不修改（当前：${U.escapeHtml(U.maskMobile(u.mobile_enc) || '未绑定')})" /></div>
      <div class="btns${(u.__next && u.__next !== '/profile') ? '' : ' btns-2'}">
        <button type="submit" class="btn-primary">保存资料</button>
        <a class="btn-ghost" href="/change-password?next=${encodeURIComponent(u.__next || '/profile')}">修改密码</a>
        ${(u.__next && u.__next !== '/profile') ? `<a class="btn-ghost back" href="${U.escapeHtml(u.__next)}">← 返回应用</a>` : ''}
      </div>
    </form>
  </div>
</div>
</body></html>`;
}

/* 当前登录用户（从 uaa_sid cookie） *//* 当前登录用户（从 uaa_sid cookie） */
function currentUser(req) {
  const cookies = U.parseCookies(req.headers.cookie);
  const sid = cookies['uaa_sid'];
  if (!sid) return { session: null, user: null };
  const sess = T.getSession(sid);
  if (!sess) return { session: null, user: null };
  const user = A.findUserById(sess.user_id);
  if (!user || user.status !== A.USER_STATUS.NORMAL) return { session: sess, user: null };
  return { session: sess, user };
}

/* ---------------- 路由分发 ---------------- */
const server = (function makeServer() {
  const handler = async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const p = url.pathname;
    const query = Object.fromEntries(url.searchParams.entries());
    const ctxBase = {
      ip: U.clientIp(req),
      ua: String(req.headers['user-agent'] || ''),
      secure: !!(req.socket.encrypted)
    };

    try {
      /* ===== 静态：登录页样式 ===== */
      if (p === '/login.css') return sendCss(res, getLoginCss());
      if (p === '/admin' || p === '/admin/') return sendHtml(res, 200, getAdminHtml());
      if (p === '/admin.js') return sendJs(res, getAdminJs());

      /* ===== 协议发现/公钥 ===== */
      if (p === '/.well-known/openid-configuration') return O.discovery(res);
      if (p === '/oauth2/jwks') return O.jwks(res);

      /* ===== 图形验证码 ===== */
      if (p === '/captcha') {
        const c = C.genCaptcha();
        const cid = C.randomToken(12);
        captchas.set(cid, { code: c.code, exp: Date.now() + 5 * 60 * 1000 });
        res.writeHead(200, { 'Content-Type': 'image/svg+xml', 'Cache-Control': 'no-store', 'Set-Cookie': U.cookie('uaa_cap', cid, { path: '/', httpOnly: true, secure: ctxBase.secure }) });
        return res.end(c.svg);
      }

      /* ===== 授权端点 ===== */
      if (p === '/oauth2/authorize') {
        const cu = currentUser(req);
        return O.handleAuthorize(req, res, query, { user: cu.user, secure: ctxBase.secure });
      }

      /* ===== 登录页 GET/POST ===== */
      if (p === '/login' && req.method === 'GET') {
        const next = resolveSafeNext(query.next, '/');
        const captchaRequired = query.captcha === '1';
        return sendHtml(res, 200, pageLogin(next, '', captchaRequired));
      }
      if (p === '/login' && req.method === 'POST') {
        const body = await U.parseBody(req);
        const next = resolveSafeNext(body.next, '/');
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        // 限流
        const rl = A.loginLimiter.hit(ctxBase.ip, username);
        if (!rl.allowed) return sendHtml(res, 429, pageLogin(next, `请求过于频繁，请 ${rl.retryAfter} 秒后重试`, false));
        // 是否需要验证码（连续失败 3 次）
        const policy = A.getPolicy();
        let captchaRequired = A.getFailCount(username) >= policy.captchaAfterFail;
        if (captchaRequired) {
          const cid = (U.parseCookies(req.headers.cookie)['uaa_cap']) || '';
          const capRec = captchas.get(cid);
          const capOk = capRec && capRec.code.toLowerCase() === String(body.captcha || '').trim().toLowerCase() && Date.now() < capRec.exp;
          captchas.delete(cid);
          if (!capOk) {
            return sendHtml(res, 200, pageLogin(next, '验证码错误或已过期', true));
          }
        }
        const r = A.login(username, password, ctxBase);
        if (!r.ok) {
          A.logLogin({ username, status: 'fail', fail_reason: r.error.message, ip: ctxBase.ip, user_agent: ctxBase.ua, user_id: r.user ? r.user.id : null });
          A.bumpFailCount(username);
          const needCap = A.getFailCount(username) >= policy.captchaAfterFail;
          return sendHtml(res, 200, pageLogin(next, r.error.message, needCap));
        }
        A.resetFailCount(username);
        A.resetFailCount(username);
        A.loginLimiter.reset(username);
        // 创建会话 + 会话 Cookie
        const session = T.createSession(r.user.id, null, ctxBase.ip, ctxBase.ua);
        const cookies = [U.cookie('uaa_sid', session.session_id, { path: '/', httpOnly: true, secure: ctxBase.secure, maxAge: T.cfg().sessionAbsSec })];
        A.logLogin({ username, user_id: r.user.id, sub: r.user.sub, status: 'success', ip: ctxBase.ip, user_agent: ctxBase.ua });

        // 强制改密 → 跳改密页
        if (r.mustChangePwd) {
          res.writeHead(302, { 'Location': '/change-password?next=' + encodeURIComponent(next), 'Set-Cookie': cookies });
          return res.end();
        }
        res.writeHead(302, { 'Location': next, 'Set-Cookie': cookies });
        return res.end();
      }

      /* ===== 改密页 ===== */
      /* ===== 个人中心（个人信息 / 修改资料 / 修改密码入口） ===== */
      if (p === '/profile' && req.method === 'GET') {
        const cu = currentUser(req);
        if (!cu.user) { res.writeHead(302, { 'Location': '/login?next=' + encodeURIComponent('/profile') }); return res.end(); }
        cu.user.__next = resolveSafeNext(query.next, '/profile');
        const msg = query.saved ? '资料已保存' : '';
        return sendHtml(res, 200, pageProfile(cu.user, msg, ''));
      }
      if (p === '/profile' && req.method === 'POST') {
        const body = await U.parseBody(req);
        const cu = currentUser(req);
        if (!cu.user) { res.writeHead(302, { 'Location': '/login?next=' + encodeURIComponent('/profile') }); return res.end(); }
        const u = cu.user;
        const nextP = resolveSafeNext(query.next || body.next, '/profile');
        const displayName = String(body.displayName || '').trim();
        const email = String(body.email || '').trim();
        const mobile = String(body.mobile || '').trim();
        const d = store.getDb();
        if (displayName && (displayName.length < 2 || displayName.length > 32)) { u.__next = nextP; return sendHtml(res, 200, pageProfile(u, '', '姓名需为 2-32 个字符')); }
        if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) { u.__next = nextP; return sendHtml(res, 200, pageProfile(u, '', '邮箱格式不正确')); }
        if (email && d.sys_user.some(x => x.email && x.email.toLowerCase() === email.toLowerCase() && x.id !== u.id && !x.deleted_at)) { u.__next = nextP; return sendHtml(res, 200, pageProfile(u, '', '该邮箱已被使用')); }
        if (mobile && !/^1\d{10}$/.test(mobile)) { u.__next = nextP; return sendHtml(res, 200, pageProfile(u, '', '手机号格式不正确')); }
        if (mobile && d.sys_user.some(x => x.mobile_hash === C.sha256Hex(mobile) && x.id !== u.id && !x.deleted_at)) { u.__next = nextP; return sendHtml(res, 200, pageProfile(u, '', '该手机号已被使用')); }
        if (displayName) u.display_name = displayName;
        if (body.email !== undefined) u.email = email;
        if (mobile) { u.mobile_enc = mobile; u.mobile_hash = C.sha256Hex(mobile); }
        u.updated_at = new Date().toISOString();
        A.audit(u.id, 'user.profile_update', 'user', u.id, null, { displayName, email }, ctxBase.ip);
        store.save();
        res.writeHead(302, { 'Location': '/profile?saved=1' + (nextP !== '/profile' ? '&next=' + encodeURIComponent(nextP) : '') });
        return res.end();
      }

      if (p === '/change-password' && req.method === 'GET') {
        const cu = currentUser(req);
        if (!cu.user) { res.writeHead(302, { 'Location': '/login' }); return res.end(); }
        return sendHtml(res, 200, pageChangePassword(resolveSafeNext(query.next, '/oauth2/authorize')));
      }
      if (p === '/change-password' && req.method === 'POST') {
        const body = await U.parseBody(req);
        const next = resolveSafeNext(body.next, '/');
        const cu = currentUser(req);
        if (!cu.user) { res.writeHead(302, { 'Location': '/login' }); return res.end(); }
        const cred = A.getUserCredential(cu.user.id);
        if (!cred || !C.verifyPassword(body.oldPassword, cred.password_hash)) {
          return sendHtml(res, 200, pageChangePassword(next, '原密码不正确'));
        }
        if (body.newPassword !== body.confirmPassword) return sendHtml(res, 200, pageChangePassword(next, '两次输入的新密码不一致'));
        const v = A.validatePassword(body.newPassword, { username: cu.user.username, mobile: cu.user.mobile_enc, employeeNo: cu.user.employee_no });
        if (!v.ok) return sendHtml(res, 200, pageChangePassword(next, v.message));
        // 历史密码不可复用
        const d = store.getDb();
        const hist = (d.sys_password_history || []).filter(h => h.user_id === cu.user.id).slice(-getPolicyHistory());
        if (hist.some(h => C.verifyPassword(body.newPassword, h.password_hash))) return sendHtml(res, 200, pageChangePassword(next, '新密码不能与近期使用过的密码相同'));
        cred.password_hash = C.hashPassword(body.newPassword);
        cred.pwd_expire_at = null;
        cu.user.must_change_pwd = false;
        cu.user.pwd_updated_at = new Date().toISOString();
        cu.user.updated_at = cu.user.pwd_updated_at;
        d.sys_password_history.push({ id: store.nextId('user'), user_id: cu.user.id, password_hash: cred.password_hash, created_at: cu.user.pwd_updated_at });
        A.resetFailCount(cu.user.username);
        A.audit(cu.user.id, 'user.change_password', 'user', cu.user.id, null, null, ctxBase.ip);
        store.save();
        res.writeHead(302, { 'Location': next });
        return res.end();
      }

      /* ===== 登出 ===== */
      if (p === '/oauth2/logout') {
        const body = req.method === 'POST' ? await U.parseBody(req) : {};
        const cu = currentUser(req);
        return O.handleLogout(req, res, query, body, { session: cu.session, ip: ctxBase.ip, secure: ctxBase.secure });
      }

      /* ===== 令牌端点 ===== */
      if (p === '/oauth2/token' && req.method === 'POST') {
        const body = await U.parseBody(req);
        return O.handleToken(req, res, body, ctxBase);
      }
      if (p === '/oauth2/userinfo') return O.handleUserinfo(req, res, ctxBase);
      if (p === '/oauth2/introspect' && req.method === 'POST') {
        const body = await U.parseBody(req);
        return O.handleIntrospect(req, res, body);
      }
      if (p === '/oauth2/revoke' && req.method === 'POST') {
        const body = await U.parseBody(req);
        return O.handleRevoke(req, res, body);
      }

      /* ===== 管理端 API ===== */
      if (p === '/api/v1/admin/login' && req.method === 'POST') {
        const body = await U.parseBody(req);
        const r = ADMIN.adminLogin(body.username, body.password, ctxBase.ip, { ua: ctxBase.ua });
        if (!r.ok) {
          A.logLogin({ username: body.username, status: 'fail', fail_reason: r.error.message, ip: ctxBase.ip, user_agent: ctxBase.ua });
          if (r.mustChangePwd) {
            // 首次登录/密码过期：设置会话 Cookie（供改密页使用），并返回 40304 让前端跳转改密页
            res.writeHead(403, {
              'Content-Type': 'application/json; charset=utf-8',
              'Cache-Control': 'no-store',
              'Set-Cookie': U.cookie('uaa_sid', r.sessionId, { path: '/', httpOnly: true, secure: ctxBase.secure, maxAge: T.cfg().sessionAbsSec })
            });
            return res.end(JSON.stringify({ code: '40304', message: r.error.message, mustChangePwd: true, redirect: '/change-password?next=' + encodeURIComponent('/admin'), request_id: U.genRequestId() }));
          }
          return U.sendError(res, 401, r.error.code, r.error.message);
        }
        A.logLogin({ username: body.username, user_id: r.user.id, sub: r.user.sub, status: 'success', ip: ctxBase.ip, user_agent: ctxBase.ua });
        return U.sendOk(res, { token: r.token, user: ADMIN.userPublic(r.user, { raw: true }), roles: r.payload.roles });
      }
      if (p.startsWith('/api/v1/')) return handleAdminApi(req, res, p, query, ctxBase);

      /* ===== 健康检查 ===== */
      if (p === '/health' || p === '/api/health') {
        return U.sendJson(res, 200, { status: 'ok', service: 'uaa', issuer: T.issuer(), time: new Date().toISOString() });
      }

      /* ===== 找不到 ===== */
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 Not Found');
    } catch (e) {
      console.error('[error]', p, e && e.stack || e);
      if (!res.headersSent) return U.sendError(res, 500, '50001', 'server_error');
      try { res.end(); } catch (e2) {}
    }
  };

  /* 创建 server（HTTP 或 HTTPS） */
  if (SSL_CERT && SSL_KEY) {
    try {
      return https.createServer({ cert: fs.readFileSync(_resolve(SSL_CERT)), key: fs.readFileSync(_resolve(SSL_KEY)) }, handler);
    } catch (e) {
      console.error('[HTTPS 证书加载失败] ' + e.message + '，回退 HTTP');
    }
  }
  return http.createServer(handler);
})();

function getPolicyHistory() { return A.getPolicy().historyCount; }

/* ---------------- 管理端 API 路由 ---------------- */
async function handleAdminApi(req, res, p, query, ctx) {
  const sub = p.slice('/api/v1/'.length);
  // 鉴权
  const payload = ADMIN.verifyAdminToken(req);

  // 登录后可访问：me
  if (sub === 'me' && req.method === 'GET') {
    if (!payload) return U.sendError(res, 401, '40103', 'invalid_token');
    const d = store.getDb();
    const u = d.sys_user.find(x => x.sub === payload.sub);
    return U.sendOk(res, { user: u ? ADMIN.userPublic(u, { raw: true }) : null, roles: payload.roles });
  }

  // 其余需要管理端 token
  if (!payload) return U.sendError(res, 401, '40103', 'invalid_token');

  const role = (allowed) => ADMIN.hasRole(payload, allowed);
  const ip = ctx.ip;

  /* ---- 用户管理 ---- */
  if (sub.startsWith('users')) {
    // POST /users
    if (sub === 'users' && req.method === 'POST') {
      if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
      const body = await U.parseBody(req);
      const r = ADMIN.createUser(body, { id: currentIdFromPayload(payload) }, ip);
      if (r.error) return U.sendError(res, 400, '40001', r.error);
      return U.sendOk(res, { id: r.user.id, sub: r.sub, username: r.user.username, status: r.user.status, mustChangePwd: r.user.must_change_pwd, initialPassword: body.initialPassword ? undefined : r.initialPassword });
    }
    // GET /users
    if (sub === 'users' && req.method === 'GET') {
      if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
      return U.sendOk(res, ADMIN.listUsers(query, query.page, query.size));
    }
    // POST /users/import (简化：预检+直接创建)
    if (sub === 'users/import' && req.method === 'POST') {
      if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
      const body = await U.parseBody(req);
      const rows = Array.isArray(body.rows) ? body.rows : [];
      if (rows.length > 20000) return U.sendError(res, 400, '40001', '单次导入上限 20000 行');
      const result = { total: rows.length, success: 0, failed: 0, errors: [] };
      rows.forEach((row, idx) => {
        const r = ADMIN.createUser(row, { id: currentIdFromPayload(payload) }, ip);
        if (r.error) { result.failed++; if (result.errors.length < 50) result.errors.push({ row: idx + 1, message: r.error }); }
        else result.success++;
      });
      return U.sendOk(res, { precheck: true, totalRows: result.total, passedRows: result.success, failedRows: result.failed, errors: result.errors, taskStatus: 'done' });
    }
    // /users/:id/...
    const m = sub.match(/^users\/(\d+)(?:\/(reset-password|status))?$/);
    if (m) {
      const id = parseInt(m[1], 10);
      if (!m[2]) {
        if (req.method === 'GET') {
          if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
          const d = ADMIN.getUserDetail(id);
          if (!d) return U.sendError(res, 404, '40001', '用户不存在');
          return U.sendOk(res, d);
        }
        if (req.method === 'PUT') {
          if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
          const body = await U.parseBody(req);
          const u = A.findUserById(id);
          if (!u || u.deleted_at) return U.sendError(res, 404, '40001', '用户不存在');
          ['display_name', 'email', 'employee_no', 'remark'].forEach(f => { if (body[f] !== undefined) u[f] = body[f]; });
          if (body.displayName !== undefined) u.display_name = body.displayName;
          if (body.employeeNo !== undefined) u.employee_no = body.employeeNo;
          if (body.email !== undefined) u.email = body.email;
          if (body.orgId !== undefined) u.org_id = body.orgId;
          u.updated_at = new Date().toISOString();
          A.audit(currentIdFromPayload(payload), 'user.update', 'user', id, null, body, ip);
          store.save();
          return U.sendOk(res, ADMIN.getUserDetail(id));
        }
        if (req.method === 'DELETE') {
          if (!role(['super_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
          const r = ADMIN.deleteUser(id, { id: currentIdFromPayload(payload) }, ip);
          if (r.error) return U.sendError(res, 400, '40001', r.error);
          return U.sendOk(res, { ok: true });
        }
      }
      if (m[2] === 'status' && req.method === 'PATCH') {
        if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
        const body = await U.parseBody(req);
        const r = ADMIN.changeStatus(id, body.action, { id: currentIdFromPayload(payload) }, ip);
        if (r.error) return U.sendError(res, 400, '40001', r.error);
        return U.sendOk(res, r.userPublic);
      }
      if (m[2] === 'reset-password' && req.method === 'POST') {
        if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
        const body = await U.parseBody(req);
        const r = ADMIN.resetPassword(id, body.mode, { id: currentIdFromPayload(payload) }, ip);
        if (r.error) return U.sendError(res, 400, '40001', r.error);
        return U.sendOk(res, { tempPassword: r.tempPassword, mustChangePwd: true });
      }
    }
    return U.sendError(res, 404, '40001', 'unknown endpoint');
  }

  /* ---- 应用管理 ---- */
  if (sub === 'apps' && req.method === 'POST') {
    if (!role(['super_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
    const body = await U.parseBody(req);
    const r = ADMIN.createApp(body, { id: currentIdFromPayload(payload) }, ip);
    if (r.error) return U.sendError(res, 400, '40001', r.error);
    return U.sendOk(res, { id: r.app.id, appCode: r.app.app_code, appName: r.app.app_name, clientId: r.app.client_id, clientSecret: r.secret, redirectUris: r.app.redirect_uris, postLogoutUris: r.app.post_logout_uris, backchannelLogoutUri: r.app.backchannel_logout_uri });
  }
  if (sub === 'apps' && req.method === 'GET') {
    if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
    return U.sendOk(res, { list: ADMIN.listApps() });
  }
  {
    const m = sub.match(/^apps\/(\d+)(?:\/(secret\/rotate))?$/);
    if (m) {
      const id = parseInt(m[1], 10);
      if (!m[2] && req.method === 'PUT') {
        if (!role(['super_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
        const body = await U.parseBody(req);
        const r = ADMIN.updateApp(id, body, { id: currentIdFromPayload(payload) }, ip);
        if (r.error) return U.sendError(res, 400, '40001', r.error);
        return U.sendOk(res, { ok: true });
      }
      if (m[2] === 'secret/rotate' && req.method === 'POST') {
        if (!role(['super_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
        const r = ADMIN.rotateAppSecret(id, { id: currentIdFromPayload(payload) }, ip);
        if (r.error) return U.sendError(res, 400, '40001', r.error);
        return U.sendOk(res, { clientSecret: r.secret });
      }
    }
  }

  /* ---- 会话管理 ---- */
  if (sub === 'sessions' && req.method === 'GET') {
    if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
    return U.sendOk(res, { list: ADMIN.listOnlineSessions(query) });
  }
  {
    const m = sub.match(/^sessions\/(.+)$/);
    if (m && req.method === 'DELETE') {
      if (!role(['super_admin', 'sys_admin'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
      const sess = T.getSession(m[1]);
      if (sess) {
        T.revokeUserSessions(sess.user_id, sess.app_code);
      } else {
        T.revokeSession(m[1]);
      }
      A.audit(currentIdFromPayload(payload), 'session.kick', 'session', m[1], null, null, ip);
      return U.sendOk(res, { ok: true });
    }
  }

  /* ---- 日志 ---- */
  if (sub === 'logs/login' && req.method === 'GET') {
    if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
    return U.sendOk(res, ADMIN.listLoginLogs(query, query.page, query.size));
  }
  if (sub === 'logs/audit' && req.method === 'GET') {
    if (!role(['super_admin', 'sys_admin', 'auditor'])) return U.sendError(res, 403, '40301', 'insufficient_scope');
    return U.sendOk(res, ADMIN.listAuditLogs(query, query.page, query.size));
  }

  return U.sendError(res, 404, '40001', 'unknown endpoint');
}

function currentIdFromPayload(p) {
  const d = store.getDb();
  const u = d.sys_user.find(x => x.sub === p.sub);
  return u ? u.id : 0;
}

/* ---------------- 页面/脚本内容（内联，便于单文件部署） ---------------- */
function getLoginCss() {
  return `*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:"Microsoft YaHei","PingFang SC","Segoe UI",system-ui,sans-serif;background:linear-gradient(135deg,#0e6fa8,#0a4f7a);}
.card{width:370px;background:#fff;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.3);padding:30px 28px;}
.logo{text-align:center;font-size:20px;font-weight:800;color:#0e6fa8;margin-bottom:4px;}
.sub{text-align:center;font-size:12px;color:#64748b;margin-bottom:20px;}
label{display:block;font-size:12px;color:#334155;margin:12px 0 4px;font-weight:600;}
input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;outline:none;}
input:focus{border-color:#0e6fa8;box-shadow:0 0 0 3px rgba(14,111,168,.15);}
button{width:100%;margin-top:18px;padding:11px;background:#0e6fa8;color:#fff;border:0;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer;}
button:hover{background:#0c5f92;}
.err{background:#fee2e2;color:#b91c1c;font-size:12px;border-radius:8px;padding:8px 10px;margin-bottom:10px;}
.cap{display:none;align-items:center;gap:8px;margin-top:10px;}
.cap img{border-radius:6px;border:1px solid #cbd5e1;cursor:pointer;}
.cap input{flex:1;width:auto;}
.tip{font-size:11px;color:#94a3b8;margin-top:14px;text-align:center;}`;
}

/* 管理后台单页（内联 HTML/JS） */
function getAdminHtml() {
  return `<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>UAA 管理后台</title>
<style>
*{box-sizing:border-box} body{margin:0;font-family:"Microsoft YaHei","PingFang SC","Segoe UI",system-ui,sans-serif;background:#f4f7fb;color:#1d2b3a;font-size:13px;}
header{background:#0e6fa8;color:#fff;padding:12px 20px;display:flex;align-items:center;gap:12px;}
header h1{font-size:16px;margin:0;} header .sp{flex:1} header button{background:rgba(255,255,255,.15);color:#fff;border:0;border-radius:8px;padding:6px 12px;cursor:pointer;}
.wrap{max-width:1100px;margin:20px auto;padding:0 16px;}
.tabs{display:flex;gap:8px;margin-bottom:14px;flex-wrap:wrap;}
.tabs button{padding:7px 14px;border:1px solid #e2e8f0;background:#fff;border-radius:8px;cursor:pointer;font-size:13px;}
.tabs button.on{background:#0e6fa8;color:#fff;border-color:#0e6fa8;font-weight:700;}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:16px;margin-bottom:14px;}
table{width:100%;border-collapse:collapse;font-size:12.5px;}
th,td{border-bottom:1px solid #eef2f7;padding:7px 6px;text-align:left;vertical-align:top;}
th{color:#64748b;font-weight:600;background:#f8fafc;}
.btn{padding:4px 9px;border-radius:7px;border:1px solid #cbd5e1;background:#fff;cursor:pointer;font-size:12px;}
.btn.pri{background:#0e6fa8;color:#fff;border-color:#0e6fa8;}
.btn.dan{background:#fee2e2;color:#b91c1c;border-color:#fecaca;}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;}
input,select{padding:7px 9px;border:1px solid #cbd5e1;border-radius:8px;font-size:13px;outline:none;font-family:inherit;}
input:focus,select:focus{border-color:#0e6fa8;}
.tag{display:inline-block;padding:1px 7px;border-radius:8px;font-size:11px;}
.tag.s1{background:#dcfce7;color:#166534;} .tag.s0{background:#e0f2fe;color:#075985;} .tag.s2{background:#fef3c7;color:#92400e;} .tag.s3{background:#fee2e2;color:#991b1b;} .tag.s4{background:#e2e8f0;color:#475569;}
.toast{position:fixed;left:50%;top:16px;transform:translateX(-50%);background:#1d2b3a;color:#fff;padding:8px 16px;border-radius:10px;font-size:13px;z-index:99;opacity:0;transition:opacity .2s;pointer-events:none;}
.toast.show{opacity:1;}
.loginbox{max-width:360px;margin:80px auto;background:#fff;border-radius:14px;padding:26px;border:1px solid #e2e8f0;box-shadow:0 10px 40px rgba(0,0,0,.08);}
.loginbox h2{margin:0 0 14px;font-size:17px;text-align:center;color:#0e6fa8;}
</style></head><body>
<header><h1>UAA 统一用户管理 · 管理后台</h1><span class="sp"></span><span id="who"></span><button id="btnLogout" style="display:none">退出</button></header>
<div class="wrap" id="app"></div>
<div class="toast" id="toast"></div>
<script src="/admin.js"></script>
</body></html>`;
}

function getAdminJs() {
  // 管理后台逻辑（单文件内联 JS）
  return require('fs').readFileSync(path.join(__dirname, 'lib', 'admin-ui.js'), 'utf8');
}

/* ---------------- 启动 ---------------- */
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') console.error('[启动失败] 端口 ' + PORT + ' 已被占用');
  else console.error('[启动失败] ' + err.message);
  process.exit(1);
});
server.listen(PORT, HOST, () => {
  const proto = server instanceof https.Server ? 'https' : 'http';
  console.log('====================================================');
  console.log(' 统一用户管理模块（UAA）· 服务已启动');
  console.log(' 运行平台: ' + process.platform + ' / Node ' + process.version);
  console.log(' 协议    : ' + proto.toUpperCase());
  console.log(' 监听地址: ' + proto + '://' + HOST + ':' + PORT);
  console.log(' 本机访问: ' + proto + '://localhost:' + PORT);
  console.log(' 管理后台: ' + proto + '://localhost:' + PORT + '/admin');
  const _extra = O.extraRedirectOrigins();
  if (_extra.length) console.log(' 额外回调来源: ' + _extra.join(', '));
  console.log(' 初始管理员: admin / ' + (process.env.UAA_ADMIN_PWD || 'Admin@12345') + '（首次登录须改密）');
  console.log('====================================================');
});

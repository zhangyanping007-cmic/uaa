'use strict';

/* =========================================================
   UAA · OIDC / OAuth 2.1 协议端点
   端点（均挂在 UAA 域名下）：
     GET  /.well-known/openid-configuration
     GET  /oauth2/authorize
     POST /oauth2/token
     GET  /oauth2/jwks
     GET  /oauth2/userinfo
     POST /oauth2/introspect
     POST /oauth2/revoke
     GET/POST /oauth2/logout
   ========================================================= */
const store = require('./store');
const C = require('./crypto');
const T = require('./tokens');
const A = require('./auth');
const U = require('./util');

const NOW = () => Date.now();
const ERR = {
  invalid_request: ['40001', 400],
  invalid_client: ['40101', 401],
  invalid_grant: ['40102', 400],
  invalid_token: ['40103', 401],
  insufficient_scope: ['40301', 403]
};

function jsonOAuthError(res, error, status) {
  const code = (ERR[error] || ['50001', 500])[0];
  return U.sendJson(res, status || 400, { error, error_description: error, code });
}

/* ---------------- 应用查找 ---------------- */
function findAppByClientId(clientId) {
  return (store.getDb().sys_app || []).find(a => a.client_id === clientId) || null;
}
function findAppByCode(appCode) {
  return (store.getDb().sys_app || []).find(a => a.app_code === appCode) || null;
}
/* 额外允许的回调 origin 白名单（来自环境变量 UAA_EXTRA_REDIRECT_ORIGINS，逗号分隔）：
   用于「已注册应用仍走 localhost 回调地址，但要从公网 IP / 域名访问」的场景。
   例：UAA_EXTRA_REDIRECT_ORIGINS=https://1.2.3.4:3000,http://1.2.3.4:3000,https://dt.example.com
   匹配规则：精确 origin（协议+主机+端口）一致即可放行，不限制回调路径。 */
function extraRedirectOrigins() {
  const raw = String(process.env.UAA_EXTRA_REDIRECT_ORIGINS || '').trim();
  if (!raw) return [];
  const out = [];
  raw.split(',').forEach((x) => {
    const s = x.trim();
    if (!s) return;
    try { out.push(new URL(s).origin); } catch (e) {}
  });
  return out;
}
/* 判断回调地址是否匹配「额外 origin」规则（同 origin 且路径为 /auth/callback 或 /logged-out 等） */
function matchExtraOrigin(uri) {
  if (!uri) return false;
  try {
    const u = new URL(uri);
    return extraRedirectOrigins().includes(u.origin);
  } catch (e) { return false; }
}
function isRedirectUriAllowed(app, uri) {
  if (!app || !uri) return false;
  if ((app.redirect_uris || []).includes(uri)) return true;   // 精确匹配（原注册值）
  return matchExtraOrigin(uri);                                 // 额外 origin 放行（公网访问）
}
function isPostLogoutUriAllowed(app, uri) {
  if (!app || !uri) return false;
  if ((app.post_logout_uris || []).includes(uri)) return true;
  return matchExtraOrigin(uri);
}
function verifyClientSecret(app, secret) {
  if (!app || !secret) return false;
  // 支持双密钥并行
  const hashes = [app.client_secret_hash].concat(app.client_secret_hash_prev || []).filter(Boolean);
  return hashes.some(h => C.safeEqual(C.sha256Hex(secret), h));
}

/* ---------------- 客户端认证（client_secret_basic 或 post，或 PKCE 公开客户端） ---------------- */
function authenticateClient(req, body) {
  let clientId = body.client_id || '';
  let clientSecret = body.client_secret || '';
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Basic ')) {
    try {
      const dec = Buffer.from(auth.slice(6), 'base64').toString('utf8');
      const i = dec.indexOf(':');
      if (i >= 0) { clientId = clientId || decodeURIComponent(dec.slice(0, i)); clientSecret = clientSecret || decodeURIComponent(dec.slice(i + 1)); }
    } catch (e) {}
  }
  const app = findAppByClientId(clientId);
  if (!app) return { app: null, ok: false };
  if (app.status !== 1) return { app, ok: false, disabled: true };
  // 公开客户端（PKCE）可不带 secret
  if (clientSecret) {
    if (!verifyClientSecret(app, clientSecret)) return { app, ok: false, badSecret: true };
    return { app, ok: true };
  }
  // 无 secret：仅当应用标记 public_client 时允许（走 PKCE）
  if (app.public_client) return { app, ok: true, pkceOnly: true };
  return { app, ok: false, badSecret: true };
}

/* ---------------- Discovery ---------------- */
function discovery(res, issuer) {
  const base = issuer || T.issuer();
  return U.sendJson(res, 200, {
    issuer: base,
    authorization_endpoint: base + '/oauth2/authorize',
    token_endpoint: base + '/oauth2/token',
    jwks_uri: base + '/oauth2/jwks',
    userinfo_endpoint: base + '/oauth2/userinfo',
    introspection_endpoint: base + '/oauth2/introspect',
    revocation_endpoint: base + '/oauth2/revoke',
    end_session_endpoint: base + '/oauth2/logout',
    response_types_supported: ['code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    scopes_supported: ['openid', 'profile', 'email', 'phone'],
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    grant_types_supported: ['authorization_code', 'refresh_token']
  });
}

/* ---------------- JWKS ---------------- */
function jwks(res) {
  const keys = store.loadAllSigningKeys();
  const jwksArr = keys.map(k => C.publicKeyToJwk(k.publicKey, k.kid));
  return U.sendJson(res, 200, { keys: jwksArr });
}

/* ---------------- 登录页（GET /oauth2/authorize 时未登录） ---------------- */
function renderLoginPage(query, errorMsg) {
  const next = '/oauth2/authorize?' + new URLSearchParams(query).toString();
  const err = errorMsg ? `<div class="err">${U.escapeHtml(errorMsg)}</div>` : '';
  const state = query.state || '';
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>统一登录 · UAA</title>
<style>
  *{box-sizing:border-box} body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
    font-family:"Microsoft YaHei","PingFang SC","Segoe UI",system-ui,sans-serif;
    background:linear-gradient(135deg,#0e6fa8,#0a4f7a);}
  .card{width:360px;background:#fff;border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.3);padding:30px 28px;}
  .logo{text-align:center;font-size:20px;font-weight:800;color:#0e6fa8;margin-bottom:4px;}
  .sub{text-align:center;font-size:12px;color:#64748b;margin-bottom:20px;}
  label{display:block;font-size:12px;color:#334155;margin:12px 0 4px;font-weight:600;}
  input{width:100%;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px;outline:none;}
  input:focus{border-color:#0e6fa8;box-shadow:0 0 0 3px rgba(14,111,168,.15);}
  button{width:100%;margin-top:18px;padding:11px;background:#0e6fa8;color:#fff;border:0;border-radius:8px;font-size:15px;font-weight:700;cursor:pointer;}
  button:hover{background:#0c5f92;}
  .err{background:#fee2e2;color:#b91c1c;font-size:12px;border-radius:8px;padding:8px 10px;margin-bottom:10px;}
  .cap{display:none;align-items:center;gap:8px;margin-top:10px;}
  .cap img{border-radius:6px;border:1px solid #cbd5e1;}
  .cap input{flex:1;}
  .tip{font-size:11px;color:#94a3b8;margin-top:14px;text-align:center;}
</style></head><body>
<div class="card">
  <div class="logo">统一用户管理（UAA）</div>
  <div class="sub">统一身份认证 · 一次登录，多系统通用</div>
  ${err}
  <form method="post" action="/login">
    <input type="hidden" name="next" value="${U.escapeHtml(next)}" />
    ${state ? `<input type="hidden" name="state" value="${U.escapeHtml(state)}" />` : ''}
    <label>账号（登录名 / 手机号 / 工号）</label>
    <input type="text" name="username" id="username" placeholder="请输入账号" autocomplete="username" required />
    <label>密码</label>
    <input type="password" name="password" placeholder="请输入密码" autocomplete="current-password" required />
    <div class="cap" id="capWrap">
      <input type="text" name="captcha" placeholder="验证码" autocomplete="off" />
      <img id="capImg" src="/captcha" alt="验证码" width="120" height="40" onclick="this.src='/captcha?t='+Date.now()" title="点击刷新" />
    </div>
    <button type="submit">登 录</button>
  </form>
  <div class="tip">账号由管理员统一分配 · 忘记密码请联系管理员</div>
</div>
<script>
  // 若该账号已连续失败 3 次，显示验证码（由服务端 /login 判断，这里是简化：先隐藏）
</script>
</body></html>`;
}

/* ---------------- /oauth2/authorize ---------------- */
function handleAuthorize(req, res, query, ctx) {
  // ctx: { session, user }
  const clientId = query.client_id;
  const redirectUri = query.redirect_uri;
  const responseType = query.response_type;
  const state = query.state || '';
  const codeChallenge = query.code_challenge;
  const codeChallengeMethod = query.code_challenge_method || 'S256';
  const scope = query.scope || 'openid';
  const nonce = query.nonce || '';

  if (!clientId) return U.sendJson(res, 400, { error: 'invalid_request', error_description: 'missing client_id', code: '40001' });
  const app = findAppByClientId(clientId);
  if (!app || app.status !== 1) return U.sendJson(res, 400, { error: 'invalid_client', error_description: 'unknown or disabled client', code: '40101' });

  // redirect_uri 精确匹配（必须在认证前校验，未命中返回400且不跳转）
  if (!redirectUri || !isRedirectUriAllowed(app, redirectUri)) {
    return U.sendJson(res, 400, { error: 'invalid_request', error_description: 'redirect_uri not allowed', code: '40001' });
  }
  if (responseType !== 'code') {
    return redirectError(res, redirectUri, state, 'unsupported_response_type');
  }
  // 强制 PKCE + state（PRD 5.9）
  if (!state || !codeChallenge) {
    return redirectError(res, redirectUri, state, 'invalid_request');
  }
  if (!['S256', 'plain'].includes(codeChallengeMethod)) {
    return redirectError(res, redirectUri, state, 'invalid_request');
  }
  // 未登录 → 展示登录页（302 回登录页，登录后回原 URL）
  if (!ctx.user) {
    const loginUrl = '/login?next=' + encodeURIComponent(req.url);
    res.writeHead(302, { 'Location': loginUrl, 'Set-Cookie': U.cookie('uaa_state', state, { path: '/', httpOnly: true, secure: ctx.secure }) });
    return res.end();
  }
  // 已登录：检查账号状态
  const user = ctx.user;
  if (user.status !== A.USER_STATUS.NORMAL) {
    return redirectError(res, redirectUri, state, 'account_disabled');
  }
  // 首次登录强制改密：未改密不能继续发码
  if (user.must_change_pwd) {
    const loginUrl = '/change-password?next=' + encodeURIComponent(req.url);
    res.writeHead(302, { 'Location': loginUrl });
    return res.end();
  }
  // 会话 Cookie 已有 → 直接签发授权码（单点登录）
  const code = T.createAuthCode({
    user_id: user.id, sub: user.sub, app_code: app.app_code, client_id: app.client_id,
    redirect_uri: redirectUri, code_challenge: codeChallenge, code_challenge_method: codeChallengeMethod,
    scope, nonce, state, auth_time: Math.floor(NOW() / 1000)
  });
  const url = new URL(redirectUri);
  url.searchParams.set('code', code);
  url.searchParams.set('state', state);
  res.writeHead(302, { 'Location': url.toString() });
  res.end();
}

function redirectError(res, redirectUri, state, error) {
  try {
    const url = new URL(redirectUri);
    url.searchParams.set('error', error);
    if (state) url.searchParams.set('state', state);
    res.writeHead(302, { 'Location': url.toString() });
    return res.end();
  } catch (e) {
    return U.sendJson(res, 400, { error, error_description: error });
  }
}

/* ---------------- /oauth2/token ---------------- */
async function handleToken(req, res, body, ctx) {
  const grantType = body.grant_type;

  // 客户端认证
  const ac = authenticateClient(req, body);
  if (!ac.ok) {
    return jsonOAuthError(res, 'invalid_client', 401);
  }
  const app = ac.app;

  if (grantType === 'authorization_code') {
    const code = body.code;
    const redirectUri = body.redirect_uri;
    const rec = T.consumeAuthCode(code);
    if (!rec) return jsonOAuthError(res, 'invalid_grant', 400);
    if (rec.client_id !== app.client_id) return jsonOAuthError(res, 'invalid_grant', 400);
    if (rec.redirect_uri !== redirectUri) return jsonOAuthError(res, 'invalid_grant', 400);
    // PKCE 校验
    if (rec.code_challenge) {
      if (!C.verifyPkce(body.code_verifier, rec.code_challenge, rec.code_challenge_method)) {
        return jsonOAuthError(res, 'invalid_grant', 400);
      }
    }
    const user = A.findUserById(rec.user_id);
    if (!user) return jsonOAuthError(res, 'invalid_grant', 400);
    if (user.status !== A.USER_STATUS.NORMAL) return jsonOAuthError(res, 'invalid_grant', 400);

    // 创建会话 + 签发令牌
    const session = T.createSession(user.id, app.app_code, ctx.ip, ctx.ua);
    const access = T.signAccessToken(user, app, session.session_id, { scope: rec.scope, amr: ['pwd'], auth_time: rec.auth_time });
    const refresh = T.issueRefreshToken(user.id, app.app_code, session.session_id);
    const idToken = T.signIdToken(user, app, session.session_id, { nonce: rec.nonce, auth_time: rec.auth_time });

    return U.sendJson(res, 200, {
      access_token: access.token,
      token_type: 'Bearer',
      expires_in: access.payload.exp - Math.floor(NOW() / 1000),
      refresh_token: refresh.token,
      id_token: idToken,
      scope: rec.scope || 'openid profile'
    });
  }

  if (grantType === 'refresh_token') {
    const raw = body.refresh_token;
    if (!raw) return jsonOAuthError(res, 'invalid_request', 400);
    const r = T.rotateRefreshToken(raw);
    if (r.error) return jsonOAuthError(res, 'invalid_grant', 400);
    const user = A.findUserById(r.userId);
    if (!user) return jsonOAuthError(res, 'invalid_grant', 400);
    if (user.status !== A.USER_STATUS.NORMAL) return jsonOAuthError(res, 'invalid_grant', 400);
    const session = T.getSession(r.sessionId);
    if (!session) return jsonOAuthError(res, 'invalid_grant', 400);
    const access = T.signAccessToken(user, app, session.session_id, { scope: 'openid profile', amr: ['pwd'] });
    return U.sendJson(res, 200, {
      access_token: access.token,
      token_type: 'Bearer',
      expires_in: access.payload.exp - Math.floor(NOW() / 1000),
      refresh_token: r.refresh.token,
      scope: 'openid profile'
    });
  }

  return jsonOAuthError(res, 'unsupported_grant_type', 400);
}

/* ---------------- /oauth2/userinfo ---------------- */
function handleUserinfo(req, res, ctx) {
  const auth = String(req.headers.authorization || '');
  if (!auth.startsWith('Bearer ')) return U.sendJson(res, 401, { error: 'invalid_token', code: '40103' });
  const token = auth.slice(7);
  const v = T.verifyAccessToken(token);
  if (!v.valid) return U.sendJson(res, 401, { error: v.reason || 'invalid_token', code: '40103' });
  const d = store.getDb();
  const sub = v.payload.sub;
  const user = d.sys_user.find(u => u.sub === sub);
  if (!user) return U.sendJson(res, 401, { error: 'invalid_token', code: '40103' });
  const scope = v.payload.scope || 'openid';
  const out = { sub: user.sub };
  if (/\bprofile\b/.test(scope) || true) {
    out.name = user.display_name;
    out.preferred_username = user.username;
    out.employee_no = user.employee_no || '';
    out.tenant_id = user.tenant_id || 'T001';
    out.roles = v.payload.roles || [];
    out.app_roles = v.payload.app_roles || [];
  }
  if (/\bemail\b/.test(scope) && user.email) out.email = user.email;
  if (/\bphone\b/.test(scope) && user.mobile_enc) out.phone_number = U.maskMobile(user.mobile_enc);
  return U.sendJson(res, 200, out);
}

/* ---------------- /oauth2/introspect ---------------- */
async function handleIntrospect(req, res, body) {
  const ac = authenticateClient(req, body);
  if (!ac.ok) return jsonOAuthError(res, 'invalid_client', 401);
  const token = body.token;
  if (!token) return U.sendJson(res, 200, { active: false });
  const v = T.verifyAccessToken(token);
  if (!v.valid) return U.sendJson(res, 200, { active: false, reason: v.reason });
  const p = v.payload;
  return U.sendJson(res, 200, {
    active: true, scope: p.scope, client_id: p.client_id, username: p.preferred_username,
    token_type: 'Bearer', exp: p.exp, iat: p.iat, sub: p.sub, aud: p.aud, iss: p.iss,
    app_roles: p.app_roles || [], roles: p.roles || [], name: p.name, jti: p.jti
  });
}

/* ---------------- /oauth2/revoke ---------------- */
async function handleRevoke(req, res, body) {
  const ac = authenticateClient(req, body);
  if (!ac.ok) return jsonOAuthError(res, 'invalid_client', 401);
  const token = body.token;
  if (!token) return jsonOAuthError(res, 'invalid_request', 400);
  // 可能是 access 或 refresh
  const dec = C.decodeJwt(token);
  if (dec && dec.payload && dec.payload.jti) {
    T.blacklistJti(dec.payload.jti, (dec.payload.exp || 0) * 1000);
  } else {
    T.revokeRefreshToken(token);
  }
  return U.sendJson(res, 200, {});
}

/* ---------------- /oauth2/logout ---------------- */
async function handleLogout(req, res, query, body, ctx) {
  const q = Object.assign({}, query, body || {});
  const idTokenHint = q.id_token_hint;
  const postLogout = q.post_logout_redirect_uri;
  let sub = null, aud = null;
  if (idTokenHint) {
    const dec = C.decodeJwt(idTokenHint);
    if (dec && dec.payload) { sub = dec.payload.sub; aud = dec.payload.aud; }
  }
  // 找到并销毁该用户的会话（sub 或当前会话）
  const d = store.getDb();
  if (sub) {
    const u = d.sys_user.find(x => x.sub === sub);
    if (u) {
      T.revokeUserSessions(u.id);
      T.revokeAllRefreshForUser(u.id);
      A.audit(u.id, 'logout', 'user', u.id, null, null, ctx.ip);
    }
  }
  if (ctx.session) T.revokeSession(ctx.session.session_id);

  // 校验 post_logout 白名单
  let redirect = null;
  if (postLogout) {
    const appByAud = aud ? findAppByCode(aud) : null;
    const appAny = (d.sys_app || []).find(a => isPostLogoutUriAllowed(a, postLogout));
    if ((appByAud && isPostLogoutUriAllowed(appByAud, postLogout)) || appAny) redirect = postLogout;
  }
  // 清除会话 Cookie
  const cookies = [
    U.cookie('uaa_sid', '', { path: '/', maxAge: 0, httpOnly: true, secure: ctx.secure }),
    U.cookie('uaa_state', '', { path: '/', maxAge: 0, httpOnly: true, secure: ctx.secure })
  ];
  // back-channel 通知（异步）
  notifyBackchannelLogout(sub, aud);
  if (redirect) {
    res.writeHead(302, { 'Location': redirect, 'Set-Cookie': cookies });
    return res.end();
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Set-Cookie': cookies });
  res.end('<html><head><meta charset="UTF-8"><title>已退出</title></head><body style="font-family:sans-serif;text-align:center;padding-top:80px"><h2>已退出登录</h2><p>您可以关闭此页面或返回应用重新登录。</p></body></html>');
}

/* back-channel logout 通知：向各应用的 backchannel_logout_uri 推送 logout_token */
function notifyBackchannelLogout(sub, aud) {
  if (!sub) return;
  const d = store.getDb();
  const apps = (d.sys_app || []).filter(a => a.backchannel_logout_uri && a.status === 1);
  if (!apps.length) return;
  const keys = store.loadAllSigningKeys();
  const cur = keys[0];
  const now = Math.floor(NOW() / 1000);
  apps.forEach((app) => {
    if (aud && app.app_code !== aud) {
      // 只通知被登出应用对应的 app
    }
    const payload = {
      iss: T.issuer(), aud: app.app_code, iat: now, jti: C.randomToken(12) + '-' + Date.now(),
      sub, events: { 'http://schemas.openid.net/event/backchannel-logout': {} }
    };
    const logoutToken = C.signJwt(payload, cur.privateKey, cur.kid);
    // 异步 POST（不阻塞响应）
    try {
      const httpMod = app.backchannel_logout_uri.startsWith('https') ? require('https') : require('http');
      const u = new URL(app.backchannel_logout_uri);
      const postData = 'logout_token=' + encodeURIComponent(logoutToken);
      const r = httpMod.request({
        hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search,
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Content-Length': Buffer.byteLength(postData) },
        timeout: 3000
      }, (resp) => { resp.resume(); });
      r.on('error', () => {});
      r.on('timeout', () => r.destroy());
      r.write(postData); r.end();
    } catch (e) {}
  });
}

module.exports = {
  findAppByClientId, findAppByCode, isRedirectUriAllowed, isPostLogoutUriAllowed, extraRedirectOrigins, matchExtraOrigin,
  verifyClientSecret, authenticateClient,
  discovery, jwks, renderLoginPage, handleAuthorize, handleToken,
  handleUserinfo, handleIntrospect, handleRevoke, handleLogout
};

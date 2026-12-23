'use strict';

/* =========================================================
   UAA · 工具层
   ========================================================= */

/** 生成 request_id */
function genRequestId() {
  return 'req-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

/** 生成 sub（全局唯一用户标识，一经生成永不变更） */
function genSub() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, '0');
  const day = String(d.getDate()).padStart(2, '0');
  const seq = String(Math.floor(Math.random() * 1e6)).padStart(6, '0');
  return 'U' + y + m + day + seq;
}

/** HTML 转义 */
function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** 手机号脱敏：13800138000 → 138****8000 */
function maskMobile(m) {
  const s = String(m || '');
  if (s.length < 7) return s;
  return s.slice(0, 3) + '****' + s.slice(-4);
}

function maskEmail(e) {
  const s = String(e || '');
  const at = s.indexOf('@');
  if (at <= 1) return s;
  return s[0] + '***' + s.slice(at);
}

/** 读取请求体（带大小限制） */
function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('REQUEST_TOO_LARGE')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

/** 解析 application/x-www-form-urlencoded 或 JSON 请求体 */
async function parseBody(req, limit) {
  const ct = String(req.headers['content-type'] || '');
  const raw = await readBody(req, limit || 1024 * 1024);
  if (!raw) return {};
  if (ct.includes('application/json')) {
    try { return JSON.parse(raw); } catch (e) { return {}; }
  }
  const out = {};
  raw.split('&').forEach((kv) => {
    if (!kv) return;
    const i = kv.indexOf('=');
    const k = decodeURIComponent((i < 0 ? kv : kv.slice(0, i)).replace(/\+/g, ' '));
    const v = i < 0 ? '' : decodeURIComponent(kv.slice(i + 1).replace(/\+/g, ' '));
    if (!(k in out)) out[k] = v;
    else if (Array.isArray(out[k])) out[k].push(v);
    else out[k] = [out[k], v];
  });
  return out;
}

/** 发送 JSON 响应（管理端统一结构） */
function sendJson(res, status, obj, requestId) {
  const body = JSON.stringify(obj);
  const rid = requestId || genRequestId();
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Request-Id': rid,
    'Content-Length': Buffer.byteLength(body)
  });
  res.end(body);
}

/** 统一错误响应：{ code, message, request_id } */
function sendError(res, status, code, message, requestId) {
  sendJson(res, status, { code, message: message || '', request_id: requestId || genRequestId() }, requestId);
}

/** 统一成功响应：{ code:0, message:'ok', data, request_id } */
function sendOk(res, data, requestId) {
  sendJson(res, 200, { code: 0, message: 'ok', data: data === undefined ? null : data, request_id: requestId || genRequestId() }, requestId);
}

/** 解析 cookie 头 */
function parseCookies(header) {
  const out = {};
  String(header || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i < 0) return;
    const k = p.slice(0, i).trim();
    const v = p.slice(i + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  });
  return out;
}

/** 构造 Set-Cookie */
function cookie(name, value, opts) {
  const o = opts || {};
  let s = name + '=' + encodeURIComponent(value || '');
  s += '; Path=' + (o.path || '/');
  if (o.maxAge !== undefined) s += '; Max-Age=' + o.maxAge;
  if (o.httpOnly !== false) s += '; HttpOnly';
  if (o.secure) s += '; Secure';
  s += '; SameSite=' + (o.sameSite || 'Lax');
  return s;
}

/** 获取客户端 IP */
function clientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (xff) return String(xff).split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || '';
}

/** 简单 LRU/时间窗口限流器（内存） */
class RateLimiter {
  constructor() { this.buckets = new Map(); }
  /** 返回 { allowed, retryAfter } */
  hit(key, limit, windowMs) {
    const now = Date.now();
    let b = this.buckets.get(key);
    if (!b || now - b.start > windowMs) {
      b = { start: now, count: 0 };
      this.buckets.set(key, b);
    }
    b.count++;
    if (b.count > limit) {
      return { allowed: false, retryAfter: Math.ceil((windowMs - (now - b.start)) / 1000) };
    }
    return { allowed: true };
  }
  reset(key) { this.buckets.delete(key); }
}

module.exports = {
  genRequestId, genSub, escapeHtml, maskMobile, maskEmail,
  readBody, parseBody, sendJson, sendError, sendOk,
  parseCookies, cookie, clientIp, RateLimiter
};

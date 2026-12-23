'use strict';

/* =========================================================
   UAA · 密码哈希 / JWT(RS256) / PKCE / 随机数
   零依赖，仅用 Node 内置 crypto
   ========================================================= */
const crypto = require('crypto');

/* ---------------- 密码哈希（scrypt，参数化） ---------------- */
// 存储格式：scrypt$N$r$p$salt$hash（salt/hash 为 hex）
const SCRYPT = { N: 16384, r: 8, p: 1, keylen: 64 };

function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(String(password), salt, SCRYPT.keylen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p });
  return 'scrypt$' + SCRYPT.N + '$' + SCRYPT.r + '$' + SCRYPT.p + '$' + salt.toString('hex') + '$' + hash.toString('hex');
}

function verifyPassword(password, stored) {
  try {
    const parts = String(stored || '').split('$');
    if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
    const N = parseInt(parts[1], 10), r = parseInt(parts[2], 10), p = parseInt(parts[3], 10);
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    const got = crypto.scryptSync(String(password), salt, expected.length, { N, r, p });
    return crypto.timingSafeEqual(got, expected);
  } catch (e) { return false; }
}

/* ---------------- 通用哈希（client_secret 等） ---------------- */
function sha256Hex(s) { return crypto.createHash('sha256').update(String(s)).digest('hex'); }
function safeEqual(a, b) {
  const A = Buffer.from(String(a)), B = Buffer.from(String(b));
  if (A.length !== B.length) return false;
  return crypto.timingSafeEqual(A, B);
}

/* ---------------- 随机串 ---------------- */
function randomToken(bytes) { return crypto.randomBytes(bytes || 32).toString('hex'); }
function randomPassword(len) {
  // 12 位临时密码：至少含大小写、数字、符号
  const upper = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const lower = 'abcdefghijkmnpqrstuvwxyz';
  const digit = '23456789';
  const sym = '!@#$%^&*';
  const all = upper + lower + digit + sym;
  const n = Math.max(12, len || 12);
  const pick = (set) => set[crypto.randomInt(0, set.length)];
  let out = [pick(upper), pick(lower), pick(digit), pick(sym)];
  while (out.length < n) out.push(pick(all));
  // 打乱
  for (let i = out.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out.join('');
}

/* ---------------- 图形验证码（SVG） ---------------- */
function genCaptcha() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 4; i++) code += chars[crypto.randomInt(0, chars.length)];
  const w = 120, h = 40;
  let svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">`;
  svg += `<rect width="${w}" height="${h}" fill="#f1f5f9"/>`;
  for (let i = 0; i < 6; i++) {
    svg += `<line x1="${crypto.randomInt(0, w)}" y1="${crypto.randomInt(0, h)}" x2="${crypto.randomInt(0, w)}" y2="${crypto.randomInt(0, h)}" stroke="#cbd5e1" stroke-width="1"/>`;
  }
  for (let i = 0; i < 4; i++) {
    const rot = crypto.randomInt(-20, 20);
    const x = 14 + i * 26, y = 28 + crypto.randomInt(-4, 4);
    svg += `<text x="${x}" y="${y}" font-size="24" font-family="Arial" fill="#0f172a" transform="rotate(${rot} ${x} ${y})">${code[i]}</text>`;
  }
  svg += '</svg>';
  return { code, svg };
}

/* ---------------- PKCE ---------------- */
function verifyPkce(codeVerifier, codeChallenge, method) {
  if (!codeVerifier || !codeChallenge) return false;
  if ((method || 'S256').toUpperCase() === 'S256') {
    const calc = crypto.createHash('sha256').update(codeVerifier).digest('base64url');
    return calc === codeChallenge;
  }
  // plain
  return codeVerifier === codeChallenge;
}

/* ---------------- JWT (RS256) ---------------- */
function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlJson(obj) { return b64url(Buffer.from(JSON.stringify(obj), 'utf8')); }
function b64urlDecode(s) {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/') + pad, 'base64');
}

/* 生成 RSA 2048 密钥对（PEM），返回 { privateKey, publicKey, kid } */
function genRsaKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
  // kid：公钥指纹（JWK thumbprint 简化版）
  const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
  const kid = crypto.createHash('sha256').update(JSON.stringify(jwk)).digest('base64url').slice(0, 16);
  return { privateKey, publicKey, kid, jwk };
}

/* 公钥 PEM → 可发布的 JWK */
function publicKeyToJwk(publicKey, kid) {
  const jwk = crypto.createPublicKey(publicKey).export({ format: 'jwk' });
  return { kty: 'RSA', use: 'sig', alg: 'RS256', kid: kid, n: jwk.n, e: jwk.e };
}

/* 签发 JWT（RS256） */
function signJwt(payload, privateKey, kid) {
  const header = { alg: 'RS256', typ: 'JWT', kid: kid };
  const h = b64urlJson(header);
  const p = b64urlJson(payload);
  const data = h + '.' + p;
  const sig = crypto.sign('RSA-SHA256', Buffer.from(data), privateKey);
  return data + '.' + b64url(sig);
}

/* 解码 JWT（不验签） */
function decodeJwt(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length !== 3) return null;
    const header = JSON.parse(b64urlDecode(parts[0]).toString('utf8'));
    const payload = JSON.parse(b64urlDecode(parts[1]).toString('utf8'));
    return { header, payload, signature: parts[2], signingInput: parts[0] + '.' + parts[1] };
  } catch (e) { return null; }
}

/* 验签 JWT（RS256） */
function verifyJwtSignature(token, publicKey) {
  const dec = decodeJwt(token);
  if (!dec) return false;
  try {
    const sig = Buffer.from(dec.signature.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
    return crypto.verify('RSA-SHA256', Buffer.from(dec.signingInput), publicKey, sig);
  } catch (e) { return false; }
}

module.exports = {
  hashPassword, verifyPassword, sha256Hex, safeEqual,
  randomToken, randomPassword, genCaptcha,
  verifyPkce, b64url, b64urlDecode,
  genRsaKeyPair, publicKeyToJwk, signJwt, decodeJwt, verifyJwtSignature
};

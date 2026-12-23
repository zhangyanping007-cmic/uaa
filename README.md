# 统一用户管理模块（UAA）· 独立服务

> 既能为「高血压数字人智能体」服务，也能作为其他业务系统的**通用统一认证中心**。
> 零依赖 Node.js（Node 18+），单进程即可运行，Windows / Linux 通用。

## 一、快速开始

```bash
# 1) 复制配置
cp .env.example .env        # 可按需修改 UAA_PORT / UAA_ISSUER / UAA_ADMIN_PWD

# 2) 启动（默认 4000 端口，HTTPS）
#    首次使用需先生成本地自签名证书（若 certs/ 不存在）：
#    mkdir -p certs && openssl req -x509 -newkey rsa:2048 -nodes -keyout certs/key.pem -out certs/cert.pem -days 365 \
#      -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
node server.js              # 或 bash start.sh / 双击 start.bat

# 3) 访问（浏览器首次会提示自签名证书不安全，点「继续访问」）
#    统一登录页：  https://localhost:4000/login
#    管理后台：    https://localhost:4000/admin
#    初始管理员：  admin / Admin@12345（首次登录强制改密）
# 4) 首次登录管理后台：输入 admin/Admin@12345 → 自动跳改密页 → 改密后回到 /admin → 用新密码登录
```

首次启动会自动：生成 RSA 签名密钥（`data/signing-key.json`）、创建初始超级管理员、创建平台角色（super_admin / sys_admin / auditor / user）。

## 二、目录结构

```
uaa/
├── server.js              # 入口：路由 + 登录页/管理后台渲染 + 启动
├── lib/
│   ├── util.js            # 工具：响应格式、cookie、限流
│   ├── crypto.js          # scrypt 密码哈希、RS256 JWT、PKCE、验证码
│   ├── store.js           # 文件持久化（data/db.json），字段对齐 PRD 6.2
│   ├── tokens.js          # 令牌签发/校验、refresh 轮换、会话、jti 黑名单
│   ├── auth.js            # 登录校验（状态机/密码策略/登录日志）
│   ├── oidc.js            # OIDC/OAuth2.1 端点
│   ├── admin.js           # 管理端 API 逻辑 + RBAC
│   └── admin-ui.js        # 管理后台单页前端
├── data/                  # 运行时数据（db.json、signing-key.json）— 勿提交
├── .env.example
├── start.sh / start.bat
└── README.md
```

## 三、已实现的协议端点（OIDC 1.0 + OAuth 2.1 授权码 + PKCE）

| 端点 | 方法 | 说明 |
|---|---|---|
| `/.well-known/openid-configuration` | GET | 协议发现 |
| `/oauth2/authorize` | GET | 授权端点（强制 state + PKCE） |
| `/oauth2/token` | POST | 授权码换令牌 / refresh 轮换 |
| `/oauth2/jwks` | GET | 公钥集合（本地验签用） |
| `/oauth2/userinfo` | GET | 用户信息（Bearer access_token） |
| `/oauth2/introspect` | POST | 令牌自省 |
| `/oauth2/revoke` | POST | 撤销令牌 |
| `/oauth2/logout` | GET/POST | 单点登出（销毁会话 + back-channel 通知） |
| `/login` `/change-password` `/captcha` | GET/POST | 统一登录页、强制改密页、图形验证码 |

**access_token 载荷**：`iss/sub/aud/exp/iat/nbf/jti/client_id/tenant_id/name/preferred_username/employee_no/roles/app_roles/scope/amr/auth_time`（与 PRD 5.4 一致）。

## 四、管理端 API（`/api/v1/*`）

鉴权：`Authorization: Bearer <管理端 access_token>`（由 `POST /api/v1/admin/login` 获取，`aud=uaa-admin`）。

| 方法 | 路径 | 用途 |
|---|---|---|
| POST | `/api/v1/admin/login` | 管理员登录，获取管理端 token |
| GET | `/api/v1/me` | 当前登录管理员信息 |
| POST | `/api/v1/users` | 新增账号 |
| GET | `/api/v1/users` | 分页查询（支持 keyword/status/orgId） |
| GET/PUT/DELETE | `/api/v1/users/{id}` | 详情 / 修改 / 逻辑删除 |
| PATCH | `/api/v1/users/{id}/status` | 启用(enable)/停用(disable)/锁定(lock)/解锁(unlock) |
| POST | `/api/v1/users/{id}/reset-password` | 重置密码（返回 12 位临时密码，一次性展示） |
| POST | `/api/v1/users/import` | 批量导入（JSON rows） |
| POST/GET | `/api/v1/apps` | 注册应用（返回一次性 client_secret）/ 列表 |
| PUT | `/api/v1/apps/{id}` | 修改应用配置 |
| POST | `/api/v1/apps/{id}/secret/rotate` | 轮换密钥（新旧并行） |
| GET/DELETE | `/api/v1/sessions` / `/api/v1/sessions/{id}` | 在线会话 / 强制下线 |
| GET | `/api/v1/logs/login` `/api/v1/logs/audit` | 登录日志 / 操作审计 |

统一响应体：`{ code: 0|非0, message, data, request_id }`。

## 五、安全能力（对齐 PRD）

- 密码：scrypt 哈希存储；最小 10 位、4 类字符至少 3 类、弱口令字典、不得含登录名/手机号/工号
- 登录：按「账号存在→锁定→状态→密码→密码过期」顺序校验；连续失败 3 次出图形验证码；失败 5 次锁定 30 分钟
- 限流：单 IP 30 次/分、单账号 10 次/分（429）
- 首次登录/重置密码 → `must_change_pwd` 强制改密；历史 5 次密码不可复用
- 账号状态机：待激活(0)/正常(1)/锁定(2)/停用(3)/注销(4)，仅允许合法流转；逻辑删除、不可删自己/最后一个超管
- 令牌：RS256 JWT（15 分钟）、refresh 一次性轮换（重复使用触发该用户该应用全部令牌撤销）
- 会话：空闲 30 分钟 / 绝对 8 小时；支持按用户/应用查看并强制下线
- 登出：`/oauth2/logout` 销毁会话 + 向应用的 `backchannel_logout_uri` 推送 `logout_token`
- 审计：登录日志 + 操作审计（只写不改）
- 授权码：5 分钟、一次性；redirect_uri 精确白名单；PKCE 强制 S256
- client_secret 只存哈希；日志脱敏（手机号中间打码、令牌不落日志）

## 六、让其他系统接入（四种模式，PRD 5.2）

1. 在管理后台「应用接入」注册应用 → 拿到 `client_id` / 一次性 `client_secret`，填回调地址（精确匹配，多个用逗号分隔）
2. 按 PRD 5.10 改造六步：删除本地登录页 → 未登录 302 到 `/oauth2/authorize`（`client_id`、`redirect_uri`、`scope`、`state`、`code_challenge`）→ 回调接口用 code 换 token → 用 JWKS 本地验签校验 `iss/aud` → 退出跳 `/oauth2/logout` + 实现 back-channel 回调 → 按 5.12 验收清单自测

本仓库的 `hypertension-digitaltwin/lib/uaa-client.js` 就是**模式 A 标准 OIDC 客户端的完整参考实现**（PKCE、state 校验、JWKS 缓存 1 小时、本地验签、refresh、单点登出、back-channel），可直接照搬到其他 Node.js 系统。

## 七、与 PRD 选型的说明

PRD 参考实现为 JDK 17 + Spring Boot + MySQL + Redis；**本实现按「选型只影响实现，规范不变」原则**，用 Node.js 零依赖 + 文件持久化（`data/db.json`，字段名与 PRD 6.2 一致）+ 内存会话，但**协议端点、令牌结构、管理接口、错误码、安全策略与 PRD 完全对齐**，后续可平滑替换为 MySQL/Redis 实现。

## 八、环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `UAA_PORT` | `4000` | 监听端口 |
| `UAA_HOST` | `0.0.0.0` | 监听地址 |
| `UAA_ISSUER` | `http://localhost:UAA_PORT` | OIDC issuer（必须与访问地址一致，无结尾斜杠） |
| `UAA_ADMIN_PWD` | `Admin@12345` | 初始 admin 密码（首次登录强制改密） |
| `SSL_CERT` / `SSL_KEY` | 空 | PEM 证书/私钥路径，配置后启用 HTTPS |
| `UAA_EXTRA_REDIRECT_ORIGINS` | 空 | **公网访问放行**：额外允许的回调来源（origin），逗号分隔，如 `https://1.2.3.4:3000,http://1.2.3.4:3000`。留空则只允许应用注册的 `redirect_uris` |

### 公网 IP / 域名访问

应用注册时回调地址一般是 `https://localhost:3000/auth/callback`，换成公网地址访问时 `redirect_uri` 的 origin 变了，UAA 默认会返回 `redirect_uri not allowed`。两种放行方式：

1. **推荐**：在 UAA 的 `.env` 里配置 `UAA_EXTRA_REDIRECT_ORIGINS`，把公网 origin 加进来（精确到 `协议://主机:端口`，逗号分隔），重启 UAA 即可。启动日志会打印「额外回调来源」确认生效。
2. 或者：在管理后台「应用接入」里把公网回调地址也登记到该应用的 `redirect_uris` 中。

> 同时：UAA 的 `UAA_ISSUER` 和数字人的 `UAA_ISSUER` 必须都改成用户浏览器实际访问的地址（如 `https://1.2.3.4:4000`），否则令牌校验 `iss` 不匹配会登录失败。

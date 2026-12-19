# 飞书远程 MCP OAuth 代理服务（Feishu Remote MCP OAuth Proxy）

![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178C6?logo=typescript&logoColor=white)
![Cloudflare Workers](https://img.shields.io/badge/Cloudflare-Workers-F38020?logo=cloudflare&logoColor=white)
![MCP OAuth 2.1](https://img.shields.io/badge/MCP-OAuth%202.1%20%2B%20PKCE-10B981)
![Zero Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-111827)

一个轻量级、零运行时外部依赖的 **TypeScript + Cloudflare Workers + Workers KV** 代理服务，用于让仅支持标准 **MCP OAuth 2.0 / 2.1（PKCE `S256`）**、不支持自定义静态请求头的 AI 客户端（如 **Gemini 自定义连接器**、Claude、MCP Inspector 等），安全、无感地接入飞书官方远程 MCP 服务 `https://mcp.feishu.cn/mcp`。

本项目受 [cloudflare/ai/demos/remote-mcp-github-oauth](https://github.com/cloudflare/ai/tree/main/demos/remote-mcp-github-oauth) 与 [ztxtxwd/open-feishu-mcp-server](https://github.com/ztxtxwd/open-feishu-mcp-server) 启发，结合 [飞书官方远程 MCP 调用文档](https://open.feishu.cn/document/mcp_open_tools/developers-call-remote-mcp-server) 实现为超精简透明 OAuth 代理（打包后 gzip 仅约 **14 KiB**）。

---

## 📋 目录

- [为什么需要本代理](#-为什么需要本代理)
- [特性](#-特性)
- [快速开始](#-快速开始)
- [部署方式](#-部署方式)
  - [生产环境部署](#生产环境部署)
  - [本地开发环境](#本地开发环境)
- [客户端集成](#-客户端集成)
  - [使用 Gemini 自定义连接器](#使用-gemini-自定义连接器)
  - [使用 MCP Inspector 测试](#使用-mcp-inspector-测试)
  - [使用 Cursor / 其他 Streamable HTTP 客户端](#使用-cursor--其他-streamable-http-客户端)
- [配置与环境变量参考](#-配置与环境变量参考)
- [TAT 应用身份调试模式](#-tat-应用身份调试模式)
- [技术原理](#-技术原理)
- [安全机制](#-安全机制)
- [常见问题排查](#-常见问题排查)
- [开发指南](#-开发指南)

---

## 🆚 为什么需要本代理

飞书官方远程 MCP 服务（`https://mcp.feishu.cn/mcp`）要求在每个 HTTP 请求头中手动注入 `X-Lark-MCP-UAT`（或 `X-Lark-MCP-TAT`）与 `X-Lark-MCP-Allowed-Tools`，且飞书 `user_access_token` 每 2 小时过期，**不直接提供标准 MCP OAuth 2.1 发现与自动续期协议**。

| 对比维度 | 直连飞书官方远程 MCP | 本代理服务（Cloudflare Workers） |
| --- | --- | --- |
| **Gemini 自定义连接器兼容性** | 不支持（无法注入自定义 `X-Lark-MCP-UAT` 头） | **原生兼容**标准 MCP OAuth 2.0/2.1 + PKCE `S256` |
| **Token 生命周期管理** | UAT 约 2 小时失效，需手动重新获取与替换 | 自动通过 `offline_access` + `refresh_token` 临期无感续期 |
| **权限与数据边界** | 手动维护 Token，容易误用应用身份越权 | 默认以登录用户个人身份（UAT）执行，严格遵循飞书文档权限 |
| **工具维护成本** | 直接使用飞书官方全部远程工具 | **零工具维护成本**：透明流式代理直连官方 `mcp.feishu.cn/mcp` |
| **部署与运行成本** | — | Cloudflare Workers 全球边缘部署，零运行时依赖，打包约 14 KiB |

---

## ✨ 特性

- 🔐 **完整标准 MCP OAuth 2.0 / 2.1 协议**：内置 RFC 9728（`/.well-known/oauth-protected-resource`）、RFC 8414（`/.well-known/oauth-authorization-server`）、RFC 7636（强制 PKCE `S256`）、RFC 8707（`resource` 校验）及可选 RFC 7591 动态客户端注册（`/register`）。
- 🎯 **面向 Gemini 自定义连接器优化**：默认关闭未鉴权的动态注册，优先使用预配置的固定 `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET`（同时兼容 Basic Auth 与 Form Post 鉴权，并支持含 `+` 等字符的随机密钥）。
- 🔄 **无感自动续期与并发防重入**：剩余有效期小于 5 分钟自动调用飞书 `authen/v2/oauth/token` 刷新并持久化轮转后的新 `refresh_token`；内置同 Isolate 单飞合并（Singleflight）与瞬时故障容错，不会因飞书短暂 5xx 误删用户会话。
- 🌊 **零缓冲 Streamable HTTP / SSE 透传**：直接透传上游 `ReadableStream`，保留 `Mcp-Session-Id`、`Content-Type`、`MCP-Protocol-Version` 等关键协议头，不把 SSE 响应缓冲成普通文本。
- 🧪 **双身份模式支持**：主模式注入 `X-Lark-MCP-UAT`（个人身份）；预留 `FEISHU_AUTH_MODE="tat"` 开关用于应用身份（`X-Lark-MCP-TAT`）快速调试，且默认 Fail-Closed 仅接受专用 `DEBUG_BEARER_TOKEN`。
- 🛡️ **纵深安全设计**：Web Crypto `AES-256-GCM` KV 静态加密、恒定时间密钥比对、防伪造上游 Header、结构化日志自动脱敏（严禁泄露 `app_secret`、`client_secret`、`UAT`、`TAT`、`refresh_token`、JWT）。

---

## 🚀 快速开始

### 前置要求

- Node.js 20+ 和 npm
- [Cloudflare](https://dash.cloudflare.com/) 账户（免费计划即可运行 Workers + Workers KV）
- [飞书开放平台](https://open.feishu.cn/app) 企业自建应用

### 安装与本地测试

```bash
# 克隆仓库
git clone https://github.com/liujiaqi222/feishu-mcp-oauth-proxy.git
cd feishu-mcp-oauth-proxy

# 安装开发依赖（TypeScript / Vitest / Wrangler）
npm install

# 运行类型检查与全部自动化测试
npm run check
```

---

## ☁️ 部署方式

### 生产环境部署

#### 步骤 1：创建并配置飞书应用

1. 访问 [飞书开放平台开发者后台](https://open.feishu.cn/app)，创建或选择一个**企业自建应用**。
2. 在 **凭证与基础信息** 中记录 **App ID**（`cli_...`）和 **App Secret**。
3. 在 **权限管理** 中为应用开通「用户身份权限」（按需增减，需与 `wrangler.toml` 中的 `FEISHU_SCOPES` 保持一致）：
   - `offline_access`（**必需**，否则飞书不会签发 `refresh_token`，无法自动续期）
   - `docx:document`（查看、创建、编辑新版飞书云文档）
   - `wiki:wiki`（访问飞书知识库）
   - `drive:drive`（访问飞书云空间文件）
4. 在 **版本管理与发布** 中创建版本并发布，使上述权限正式生效。

#### 步骤 2：创建 Cloudflare Workers KV 命名空间

```bash
npx wrangler login
npx wrangler kv namespace create OAUTH_KV
```

命令输出类似：

```toml
[[kv_namespaces]]
binding = "OAUTH_KV"
id = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

将返回的 `id` 填入 [wrangler.toml](wrangler.toml) 的 `[[kv_namespaces]]` 段中。

#### 步骤 3：按需调整 `wrangler.toml`

检查 [wrangler.toml](wrangler.toml) 的 `[vars]` 区域：

```toml
[vars]
FEISHU_AUTH_MODE = "uat"
FEISHU_SCOPES = "offline_access docx:document wiki:wiki drive:drive"
FEISHU_ALLOWED_TOOLS = "search-doc,fetch-doc,create-doc,update-doc"
ENABLE_DYNAMIC_REGISTRATION = "false"
OAUTH_ALLOWED_REDIRECT_URIS = ""
```

> ⚠️ **重要提示**：根据飞书官方远程 MCP 文档，若不传或留空 `X-Lark-MCP-Allowed-Tools`，上游 `https://mcp.feishu.cn/mcp` 将暴露 **0 个工具**。本项目已在 `wrangler.toml` 中预置常用文档工具 `search-doc,fetch-doc,create-doc,update-doc`，你可按飞书官方文档增减工具名。

#### 步骤 4：通过 `wrangler secret put` 写入密钥

> 🔒 **安全红线**：所有密钥均通过 Cloudflare Secrets 注入，**切勿**明文写入 `wrangler.toml` 或提交到 Git。

```bash
# 1. 飞书应用凭证
npx wrangler secret put FEISHU_APP_ID
npx wrangler secret put FEISHU_APP_SECRET

# 2. 提供给 Gemini 等客户端的固定 OAuth 2.0 凭证（自行生成高强度随机值）
npx wrangler secret put OAUTH_CLIENT_ID
npx wrangler secret put OAUTH_CLIENT_SECRET

# 3. 强烈推荐：启用 KV 中飞书 Token 的 AES-256-GCM 静态加密
# 可先用 `openssl rand -base64 32` 生成随机密钥再粘贴
npx wrangler secret put TOKEN_ENCRYPTION_KEY
```

#### 步骤 5：部署 Worker 并配置飞书重定向 URL

```bash
npm run deploy
```

部署成功后，记下 Wrangler 输出的 Worker 域名（例如 `https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev`），回到飞书开放平台应用后台：

1. 进入 **安全设置 -> 重定向 URL**。
2. 添加回调地址：
   ```text
   https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev/callback
   ```

#### 步骤 6：验证服务可用性

```bash
# 1. 健康检查
curl https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev/health

# 2. 检查 RFC 9728 受保护资源元数据
curl https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev/.well-known/oauth-protected-resource

# 3. 检查 RFC 8414 授权服务器元数据
curl https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev/.well-known/oauth-authorization-server

# 4. 检查未授权请求是否正确返回 401 + WWW-Authenticate
curl -i -X POST https://feishu-mcp-oauth-proxy.<your-subdomain>.workers.dev/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
```

---

### 本地开发环境

1. **在飞书应用「安全设置 -> 重定向 URL」中补充本地回调地址**：
   ```text
   http://localhost:8787/callback
   ```
2. **复制并填写 `.dev.vars`**（已加入 `.gitignore`，不会误提交）：
   ```bash
   cp .dev.vars.example .dev.vars
   ```
   编辑 `.dev.vars` 填入 `FEISHU_APP_ID`、`FEISHU_APP_SECRET`、`OAUTH_CLIENT_ID`、`OAUTH_CLIENT_SECRET` 及可选的 `TOKEN_ENCRYPTION_KEY`。
3. **启动本地 Worker**：
   ```bash
   npm run dev
   ```
   默认监听 `http://localhost:8787`。

---

## 🔌 客户端集成

### 使用 Gemini 自定义连接器

在 Gemini / Gemini Enterprise 新增自定义 MCP 连接器时填入：

| 配置项 | 填写值 |
| --- | --- |
| **MCP Server URL** | `https://<your-worker-domain>/mcp` |
| **Authentication Type** | `OAuth 2.0` |
| **Client ID** | 通过 `wrangler secret put OAUTH_CLIENT_ID` 设置的值 |
| **Client Secret** | 通过 `wrangler secret put OAUTH_CLIENT_SECRET` 设置的值 |
| **Authorization URL**（如需手填） | `https://<your-worker-domain>/authorize` |
| **Token URL**（如需手填） | `https://<your-worker-domain>/token` |

**生产安全建议**：
- 保持 `ENABLE_DYNAMIC_REGISTRATION = "false"`（默认即关闭）。
- 首次看到 Gemini 的实际回调地址后，将其填入 `wrangler.toml` 的 `OAUTH_ALLOWED_REDIRECT_URIS`（支持同源路径前缀通配，例如 `https://gemini.google.com/*`）并重新部署，彻底杜绝未授权 `redirect_uri`。

### 使用 MCP Inspector 测试

```bash
npx @modelcontextprotocol/inspector@latest
```

- **Transport Type**：`Streamable HTTP`
- **URL**：`https://<your-worker-domain>/mcp`（本地开发用 `http://localhost:8787/mcp`）
- **认证方式**：
  - 方式 A：在 Inspector 中直接填写预配置的 `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET`；
  - 方式 B：如需让 Inspector 自动动态注册客户端，在 `wrangler.toml` 中将 `ENABLE_DYNAMIC_REGISTRATION` 临时改为 `"true"`，同时建议配置 `OAUTH_ALLOWED_REDIRECT_URIS = "http://localhost:6274/*"`。

### 使用 Cursor / 其他 Streamable HTTP 客户端

若你的 MCP 客户端支持标准 Streamable HTTP + OAuth 2.1（需要动态客户端注册时将 `ENABLE_DYNAMIC_REGISTRATION` 设为 `"true"`）：

```json
{
  "mcpServers": {
    "feishu-official": {
      "url": "https://<your-worker-domain>/mcp"
    }
  }
}
```

首次连接时客户端会自动发现 `/.well-known/oauth-protected-resource` 并唤起浏览器跳转至飞书登录授权。

---

## 🔧 配置与环境变量参考

### 公开环境变量（`wrangler.toml` `[vars]`）

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `FEISHU_MCP_UPSTREAM_URL` | `https://mcp.feishu.cn/mcp` | 飞书远程 MCP 上游地址 |
| `FEISHU_AUTHORIZE_URL` | `https://accounts.feishu.cn/open-apis/authen/v1/authorize` | 飞书 OAuth 授权页（海外 Lark 改为 `https://accounts.larksuite.com/open-apis/authen/v1/authorize`） |
| `FEISHU_TOKEN_URL` | `https://open.feishu.cn/open-apis/authen/v2/oauth/token` | 飞书 OAuth v2 令牌换取/刷新端点（海外 Lark 改为 `open.larksuite.com`） |
| `FEISHU_TAT_URL` | `https://open.feishu.cn/open-apis/auth/v3/tenant_access_token/internal` | 飞书自建应用 TAT 获取端点 |
| `FEISHU_AUTH_MODE` | `uat` | 认证模式：`uat`（个人身份，主模式）或 `tat`（应用身份调试模式） |
| `FEISHU_SCOPES` | `offline_access docx:document wiki:wiki drive:drive` | 申请的飞书权限列表（程序会自动确保包含 `offline_access`） |
| `FEISHU_ALLOWED_TOOLS` | `search-doc,fetch-doc,create-doc,update-doc` | 注入到 `X-Lark-MCP-Allowed-Tools` 的工具白名单（逗号分隔） |
| `PUBLIC_BASE_URL` | 空 | 显式对外根 URL（如绑定自定义域名 `https://mcp.example.com` 时填写）；留空则自动取请求 Origin |
| `OAUTH_ALLOWED_REDIRECT_URIS` | 空 | 允许的 `redirect_uri` 白名单（逗号分隔，支持同源路径前缀 `*`） |
| `ENABLE_DYNAMIC_REGISTRATION` | `false` | 是否开启 RFC 7591 `POST /register` 动态客户端注册 |
| `REQUIRE_PKCE` | `true` | 是否强制要求 PKCE `S256` |
| `PROXY_ACCESS_TOKEN_TTL_SECONDS` | `3600` | 代理侧 `access_token` 有效期（秒） |
| `PROXY_REFRESH_TOKEN_TTL_SECONDS` | `2592000` | 代理侧 `refresh_token` 有效期（秒，默认 30 天） |
| `DYNAMIC_CLIENT_TTL_SECONDS` | `2592000` | 动态注册客户端在 KV 中的过期时间（秒，默认 30 天） |
| `FEISHU_REFRESH_BUFFER_SECONDS` | `300` | 飞书 UAT 提前自动刷新阈值（秒，默认剩余 < 5 分钟自动刷新） |

### 机密变量（`wrangler secret put`）

| Secret 名称 | 必填 | 说明 |
| --- | --- | --- |
| `FEISHU_APP_ID` | 是 | 飞书应用 App ID（`cli_...`） |
| `FEISHU_APP_SECRET` | 是 | 飞书应用 App Secret |
| `OAUTH_CLIENT_ID` | 推荐 | 预配置的固定 OAuth Client ID |
| `OAUTH_CLIENT_SECRET` | 推荐 | 预配置的固定 OAuth Client Secret |
| `TOKEN_ENCRYPTION_KEY` | 强烈推荐 | 开启 KV 静态加密（AES-256-GCM），建议 `openssl rand -base64 32` |
| `DEBUG_BEARER_TOKEN` | 仅 `tat` 模式必填 | 启用 `FEISHU_AUTH_MODE="tat"` 时唯一被接受的调试 Bearer Token |

---

## 🧪 TAT 应用身份调试模式

当你想跳过 OAuth 登录流程、直接验证上游 `https://mcp.feishu.cn/mcp` 连通性与工具清单时，可临时切换至 TAT 模式：

1. 在 `wrangler.toml` 中将 `FEISHU_AUTH_MODE` 改为 `"tat"`。
2. 设置专用调试令牌（**未配置 `DEBUG_BEARER_TOKEN` 时服务会 Fail-Closed 返回 `503`，且不会接受普通用户 OAuth Token，防止越权**）：
   ```bash
   npx wrangler secret put DEBUG_BEARER_TOKEN
   npm run deploy
   ```
3. 使用 `curl -N` 验证流式转发与工具列表：
   ```bash
   curl -N -X POST https://<your-worker-domain>/mcp \
     -H "Authorization: Bearer <你的 DEBUG_BEARER_TOKEN>" \
     -H "Content-Type: application/json" \
     -H "Accept: application/json, text/event-stream" \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```
4. 调试完成后将 `FEISHU_AUTH_MODE` 改回 `"uat"` 并重新部署。

---

## 🛠️ 技术原理

### 端到端协议流程

```text
MCP Client (Gemini)                 Cloudflare Worker (本服务)                  Feishu Open Platform
       |                                        |                                         |
       |-- 1. POST /mcp (无 Token) ------------>|                                         |
       |<-- 401 + WWW-Authenticate -------------| (指引 resource_metadata 端点)            |
       |-- 2. GET /.well-known/oauth-* -------->|                                         |
       |-- 3. GET /authorize (PKCE S256) ------>|-- 302 重定向至飞书授权页 (独立随机 state) ->|
       |                                        |<-- 4. GET /callback?code=&state= -------|
       |                                        |-- POST authen/v2/oauth/token ---------->|
       |<-- 302 redirect_uri?code=&state= ------|   (换取 UAT/refresh_token 并加密存入 KV)  |
       |-- 5. POST /token (PKCE + Secret) ----->|                                         |
       |<-- 签发代理侧 access_token/refresh ----|                                         |
       |-- 6. POST /mcp (Bearer proxy_token) -->|-- 注入 X-Lark-MCP-UAT ----------------->|
       |                                        |   (剩余 <5 分钟单飞自动刷新并更新 KV)      |
       |<====== 零缓冲透传 Streamable HTTP / SSE 响应流 ==================================|
```

### 双重 OAuth 角色与 KV 会话模型

本项目在一个轻量化 Worker 中同时承担两个角色：
- **对 MCP 客户端**：充当标准 OAuth 2.1 Authorization Server + Protected Resource Server。
- **对飞书开放平台**：充当 OAuth 2.0 Client + Streamable HTTP 透明反向代理。

KV 内部采用「令牌哈希索引 -> 持久会话」两层映射结构：
- `at:<sha256(proxy_access_token)>` → `{ sessionId, clientId, expiresAt }`
- `rt:<sha256(proxy_refresh_token)>` → `{ sessionId, clientId, expiresAt }`
- `session:<sessionId>` → 加密保存的飞书 `{ accessToken, refreshToken, expiresAt, refreshExpiresAt }`

这种设计确保：
1. `/mcp` 后台自动刷新飞书 UAT 时仅更新 `session:<sessionId>`，代理侧 Token 映射不会失效；
2. 客户端调用 `/token` 轮转代理侧 Token 时仅替换 `at:*` / `rt:*` 索引，底层飞书会话保持连续。

> **关于跨边缘节点并发刷新**：同 Isolate 内已通过 Singleflight 合并并发刷新，并在失败时二次回读 KV 避免误判；如未来有极高并发跨 PoP 严格原子锁需求，可将 `session:*` 读写平滑迁移至 Cloudflare Durable Objects。

---

## 🔐 安全机制

- **严格默认配置**：默认关闭未鉴权动态客户端注册（`ENABLE_DYNAMIC_REGISTRATION = "false"`），强制开启 PKCE `S256`（`REQUIRE_PKCE = "true"`）。
- **防开放重定向与 CSRF**：校验 `redirect_uri` 禁止 `#` 片段与 `user:pass@` userinfo；通配符白名单严格校验 `origin` 一致；飞书回调独立随机 `state` 与代理 `code` 均单次消费即删。
- **恒定时间校验**：所有 `client_secret`、PKCE `code_verifier`、`DEBUG_BEARER_TOKEN` 均采用基于 SHA-256 的恒定时间比较。
- **KV 静态加密与密钥轮换容错**：配置 `TOKEN_ENCRYPTION_KEY` 后，飞书 UAT / `refresh_token` / TAT 在写入 KV 前均经 Web Crypto **AES-256-GCM**（随机 12 字节 IV）加密；密钥轮换后旧记录解密失败会优雅返回 `401` 引导重新授权，不会抛出 `500`。
- **请求头防伪造与流式安全**：主动剥离客户端传入的 `Authorization`、`X-Lark-MCP-*` 及上游返回的 `Set-Cookie` / `Content-Encoding` / `WWW-Authenticate`（上游返回 401 时重写为本代理的 `resource_metadata` 挑战头），SSE 请求主动携带 `Accept-Encoding: identity` 防止中间压缩缓冲。
- **日志强制脱敏**：[src/logger.ts](src/logger.ts) 对敏感字段名与 Token 模式（`Bearer`、`Basic`、JWT `eyJ...`、`u-`、`ur-`、`t-`、`fmp_*`）执行递归脱敏。

---

## ❓ 常见问题排查

1. **连接成功，但 AI 客户端看不到任何飞书工具？**
   - 检查 `wrangler.toml` 中的 `FEISHU_ALLOWED_TOOLS` 是否非空。飞书官方远程 MCP 要求通过 `X-Lark-MCP-Allowed-Tools` 显式声明工具列表，留空会返回 0 个工具。
   - 检查飞书应用中是否已开通并**发布**了对应工具所需的 API 权限。
2. **授权成功 2 小时后失效，无法自动续期？**
   - 检查飞书开放平台应用是否已开通 `offline_access` 权限并发布；未开通时飞书不会返回 `refresh_token`。
3. **点击登录后飞书提示 `redirect_uri` 不合法？**
   - 确认飞书开放平台「安全设置 -> 重定向 URL」中配置的回调地址与 `https://<你的实际 Worker 域名>/callback` **逐字符一致**（注意 `http` / `https` 与自定义域名）。
4. **轮换 `TOKEN_ENCRYPTION_KEY` 后请求返回 `401`？**
   - 属于预期安全行为：旧密钥加密的会话无法解密时会自动返回 `401` 并携带 `WWW-Authenticate`，客户端重新走一次 OAuth 登录即可恢复。

---

## 👨‍💻 开发指南

### 目录结构

```text
feishu-worker/
├── src/
│   ├── index.ts      # Worker 路由入口、CORS、/health 与错误兜底
│   ├── config.ts     # 环境变量解析与安全默认值
│   ├── types.ts      # Env、OAuth、Session 与 KV 类型定义
│   ├── crypto.ts     # Web Crypto（PKCE S256、恒定时间比较、AES-256-GCM）
│   ├── logger.ts     # 结构化日志与自动敏感信息脱敏
│   ├── storage.ts    # Workers KV 存储封装与解密容错
│   ├── feishu.ts     # 飞书 OAuth v2 换取/刷新 UAT（含单飞合并）与 TAT 缓存
│   ├── oauth.ts      # RFC 9728 / 8414 / 7591 / 6749 / 8707 端点实现
│   └── proxy.ts      # /mcp 零缓冲流式代理与鉴权/自动续期
├── test/
│   ├── helpers.ts    # 模拟 Workers KV（含 >=60s TTL 校验）与测试辅助
│   ├── oauth.test.ts # OAuth 2.0/2.1 全流程、PKCE、DCR 与容错测试
│   └── proxy.test.ts # 流式代理、单飞刷新、TAT 隔离与日志脱敏测试
├── wrangler.toml     # Cloudflare Workers 与 KV 配置
├── .dev.vars.example # 本地开发密钥模板
└── package.json
```

### 常用命令

```bash
npm run typecheck  # TypeScript 严格模式类型检查
npm test           # 运行 Vitest 单元测试
npm run check      # 类型检查 + 单元测试
npm run dev        # 启动本地 Wrangler 开发服务
npm run deploy     # 部署至 Cloudflare Workers
```

## 📄 License

[MIT](LICENSE)

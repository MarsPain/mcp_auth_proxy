# MCP Auth Proxy（中文说明）

[English README](./README.md)

一个用于 MCP 服务的 OAuth Token Broker + 反向代理。

该服务位于上游 MCP 之前，负责完成 OAuth 登录（Authorization Code + PKCE）、将 `refresh_token` 存入 macOS Keychain、自动刷新 `access_token`，并在转发 MCP 请求时注入 `Authorization: Bearer <token>`。

这个代理把流程变成“一次登录 + 自动续期”，让 CLI 持续可用，避免反复手动 auth。

## 功能概览

- 优先通过 MCP 元数据自动发现 OAuth 端点。
- 支持通过环境变量手动覆盖 OAuth 端点。
- 支持 OAuth 客户端动态注册（或使用固定 `CLIENT_ID`）。
- 将刷新令牌与注册客户端信息存入 macOS Keychain。
- 提供健康检查、登录、状态、登出等运维与排障接口。
- 将 `/mcp/*`（以及兼容路径 `/`）代理到上游 MCP，并自动注入鉴权头。

## 架构流程

```text
MCP 客户端
   |
   v
mcp-auth-proxy (:5177)
   |-- /oauth/login -> 上游 OAuth authorize
   |-- /oauth/callback -> 换取 token (PKCE)
   |-- refresh_token 存入 Keychain
   |-- 自动刷新 access_token
   v
上游 MCP (/links/<id>/mcp 等)
```

## 运行要求

- Node.js 18+（ESM）
- macOS（使用 `security` 命令访问 Keychain）
- 可访问的上游 MCP URL

## 快速开始

```bash
npm install

export UPSTREAM_MCP_URL="https://mcp.craft.do/links/<id>/mcp"

npm run start
```

然后访问：

- 登录：`http://127.0.0.1:5177/oauth/login`
- 状态：`http://127.0.0.1:5177/oauth/status`
- 提供给 cli（例如kimi-cli） 的地址：`http://127.0.0.1:5177`

将该服务暴露的 MCP URL 接入 kimi mcp：

```bash
kimi mcp add --transport http craft http://127.0.0.1:5177
kimi mcp test craft
```

## 接口列表

- `GET /health`：基础健康检查。
- `GET /`：服务信息与常用链接。
- `GET /oauth/status`：鉴权/发现/token/调试状态。
- `GET /oauth/login`：发起 OAuth 登录。
- `GET {REDIRECT_PATH}`：OAuth 回调（默认 `/oauth/callback`）。
- `ALL /oauth/logout`：清理本地 token 与客户端缓存。
- `GET /mcp/health`：MCP 入口健康检查。
- `ALL /mcp/*`：带鉴权的 MCP 代理。
- `ALL /*`：兼容旧客户端的根路径代理。

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `UPSTREAM_MCP_URL` | 是 | - | 上游 MCP 基础地址。 |
| `PORT` | 否 | `5177` | 本地监听端口。 |
| `BIND` | 否 | `127.0.0.1` | 本地绑定地址。 |
| `PUBLIC_BASE_URL` | 否 | - | 对外可访问地址，用于生成重定向 URI。 |
| `REDIRECT_PATH` | 否 | `/oauth/callback` | OAuth 回调路径。 |
| `KEYCHAIN_SERVICE` | 否 | `mcp-auth-proxy-refresh-token` | Keychain 服务命名空间。 |
| `SCOPES` | 否 | 自动/兜底 | 需要时默认 `mcp:tools mcp:resources offline_access`。 |
| `PROBE_PATH` | 否 | 空 | 可选，上游 OAuth 发现探测路径。 |
| `AUTHORIZATION_ENDPOINT` | 否 | - | 与 `TOKEN_ENDPOINT` 同时设置可覆盖自动发现。 |
| `TOKEN_ENDPOINT` | 否 | - | 与 `AUTHORIZATION_ENDPOINT` 同时设置可覆盖自动发现。 |
| `ISSUER` | 否 | - | 覆盖端点时可选的 issuer 信息。 |
| `CLIENT_ID` | 否 | `mcp-auth-proxy` | 默认值下可自动注册客户端。 |
| `CLIENT_SECRET` | 否 | - | 使用固定机密客户端时提供。 |
| `AUTO_REGISTER_CLIENT` | 否 | `true` | 设为 `false` 可关闭动态注册。 |

## 后台运行

```bash
npm run start:bg
npm run status:bg
npm run logs:bg
npm run stop:bg
```

运行时文件位于 `.run/`（PID 与日志）。

## 注意事项与限制

- 当前仓库尚未接入自动化测试（`npm test` 为占位脚本）。
- `access_token` 仅保存在进程内存，`refresh_token` 保存在 Keychain。
- 若刷新失败（令牌撤销/过期），需要重新登录。
- 非 macOS 环境需替换 Keychain 存储实现。

## 常见问题

- `OAuth discovery failed`：确认 `UPSTREAM_MCP_URL` 指向真实 MCP 地址（Craft 通常为 `/links/<id>/mcp`），或显式设置 `AUTHORIZATION_ENDPOINT` 与 `TOKEN_ENDPOINT`。
- 登录后没有 refresh token：确保 scope 包含 `offline_access`，然后重新登录。
- 代理返回 `401 not_authenticated`：先完成 `/oauth/login`，并在 `/oauth/status` 检查状态。

## 安全建议

- 不要提交 token、密钥或私有 MCP 地址。
- 保持 `.run/`、`node_modules/` 为未跟踪状态。
- 除非明确需要远程访问，默认使用 localhost 绑定。

# 📖 OneAuth 完整架构与使用指南

> **定位**: 基于 QQ 群验证码的轻量级、单二进制 OpenID Connect (OIDC) 统一身份认证中心  
> **核心栈**: Go 1.22+（现代标准库 ServeMux）+ 纯 Go SQLite WAL 驱动 (`modernc.org/sqlite`) + RS256 JWT (`golang-jwt/jwt/v5`) + WebSocket (`gorilla/websocket`)  
> **发布形态**: 跨平台单二进制文件（Windows / Linux x86_64 / Linux ARM64）与 Docker 容器  

---

## 目录
1. [系统架构与原理](#1-系统架构与原理)
2. [协议兼容与接口定义](#2-协议兼容与接口定义)
3. [快速部署指引](#3-快速部署指引)
   - [二进制直接运行 (Windows / Linux)](#31-二进制直接运行-windows--linux)
   - [Systemd 服务守护 (生产推荐)](#32-systemd-服务守护-生产推荐)
   - [Docker / Docker Compose 部署](#33-docker--docker-compose-部署)
   - [反向代理配置 (Nginx / Caddy)](#34-反向代理配置-nginx--caddy)
4. [OneBot 机器人对接 (NapCatQQ)](#4-onebot-机器人对接-napcatqq)
   - [官方 QQ 机器人](#41-官方-qq-机器人)
   - [Telegram 机器人](#42-telegram-机器人)
5. [第三方应用接入实战](#5-第三方应用接入实战)
   - [Gitea / Forgejo](#51-gitea--forgejo)
   - [Nextcloud](#52-nextcloud)
   - [Grafana](#53-grafana)
6. [管理后台操作指南](#6-管理后台操作指南)
7. [常见故障排查 Runbook](#7-常见故障排查-runbook)
8. [安全加固与后量子密码](#8-安全加固与后量子密码)

---

## 1. 系统架构与原理

OneAuth 将传统繁琐的 OAuth 授权流程转换为安全直观的“群内一次性验证码”核验机制。

```
+-----------------------------------------------------------------------------------------+
|                                    OneAuth 进程空间                                     |
|                                                                                         |
|  [ OIDC 协议端点 (多 Issuer：每应用独立 {slug} 前缀与签名密钥) ]                          |
|  - GET  /{slug}/.well-known/openid-configuration                                        |
|  - GET  /{slug}/.well-known/jwks.json                                                   |
|  - GET  /{slug}/authorize ──> (校验 client_id/redirect_uri) ──> 创建会话 ──> 重定向 /login |
|  - GET  /api/session/stream ──> 建立 SSE 长连接实时监听核销状态                         |
|  - POST /{slug}/token ──> 校验 AuthCode/PKCE ──> 用该应用密钥签发 RS256 JWT ID Token     |
|  - GET  /{slug}/userinfo ──> 按 kid+iss 校验 Bearer JWT ──> 响应用户资料                 |
|                                                                                         |
|  [ OneBot 微内核 ]                                                                      |
|  - WS   /ws/onebot ──> 接收 NapCatQQ 反向 WS 消息 ──> 过滤群号 ──> 提取 6 位验证码      |
|                                                     │                                   |
|                                                     ▼                                   |
|  [ 瞬态内存状态机 (In-Memory Engine) ]                                                  |
|  - sync.RWMutex 高并发安全读写                                                          |
|  - 验证码与会话原子绑定与核销（防重放攻击）                                             |
|  - 状态广播：原子变更触发 SSE 通道即时推送 ──> 前端 1 秒内无感跳转                      |
|  - 20 秒轮询惰性 GC 自动回收过期失效会话                                                |
|                                                                                         |
|  [ 持久化层 (SQLite WAL) ]                                                               |
|  - 存储 OIDC 客户端、系统配置、管理员账号凭证                                            |
+-----------------------------------------------------------------------------------------+
```

### 认证全流程时序图

```mermaid
sequenceDiagram
    autonumber
    actor User as 用户 (浏览器)
    participant Client as 第三方系统 (如 Gitea)
    participant OneAuth as OneAuth 认证中心
    participant Bot as NapCatQQ / QQ 机器人
    actor Group as 目标 QQ 群

    User->>Client: 1. 点击“QQ 登录”
    Client->>OneAuth: 2. 重定向至 /authorize (带 client_id, state)
    OneAuth->>OneAuth: 3. 创建临时 Session，生成 6 位验证码
    OneAuth->>User: 4. 展示验证码界面 (/login) 并建立 SSE 监听
    User->>Group: 5. 在群内发送 6 位验证码 (如: 8K2X9P)
    Bot->>OneAuth: 6. 捕获群消息，通过 WS /ws/onebot 上报
    OneAuth->>OneAuth: 7. 匹配群号与验证码，原子核销并绑定发送者 QQ
    OneAuth-->>User: 8. SSE 推送 verified 状态与临时授权码
    User->>Client: 9. 携带授权码 code 回跳 Client 的 redirect_uri
    Client->>OneAuth: 10. POST /token 换取 ID Token / Access Token
    OneAuth-->>Client: 11. 返回标准 RS256 JWT 令牌 (包含 QQ号及头像)
    Client-->>User: 12. 认证完成，成功进入业务系统！
```

---

## 2. 协议兼容与接口定义

### 2.1 核心 OIDC 端点

> **统一根 Issuer 与多租户双模架构**：
> - **统一根 Issuer (`https://<host>`)**：所有客户端默认共享的标准化统一身份提供商，支持开箱即用自动发现与公钥拉取。
> - **租户隔离 Issuer (`https://<host>/{slug}`)**：为需要独立核验群或专属签名密钥的应用提供完全独立的 Issuer 端点。

| 请求方法 | 路径 | 功能说明 | 认证要求 |
|---|---|---|---|
| `GET` | `/.well-known/openid-configuration` | **统一根 Issuer** OpenID Connect 自动发现文档 | 公开 |
| `GET` | `/.well-known/jwks.json` | **统一根 Issuer** RS256 签名公钥 JWKS 集合 | 公开 |
| `GET` | `/authorize` | OAuth2 / OIDC 授权端点（支持 PKCE S256、nonce 与错误重定向） | 公开 |
| `POST` | `/token` | 令牌兑换端点（支持 `authorization_code` 与 `refresh_token`） | HTTP Basic 或 POST Form |
| `GET/POST`| `/userinfo` | 获取用户资料端点（按 Bearer JWT 校验） | `Authorization: Bearer <access_token>` |
| `POST` | `/revoke` | RFC 7009 令牌撤销端点（撤销 Refresh Token） | 客户端凭证 |
| `POST` | `/introspect` | RFC 7662 令牌内省端点（查询令牌激活状态与元数据） | 客户端凭证 |
| `GET/POST`| `/logout` | OIDC RP-Initiated Logout 1.0 登出端点 | 公开 / `id_token_hint` |
| `GET` | `/{slug}/.well-known/openid-configuration` | 租户应用专属发现文档（追加式） | 公开 |
| `GET` | `/.well-known/openid-configuration/{slug}` | 租户应用专属发现文档（RFC 8414 插入式） | 公开 |
| `GET` | `/{slug}/.well-known/jwks.json` | 租户应用专属 RS256 公钥集合 | 公开 |
| `GET` | `/{slug}/authorize` | 租户应用专属授权端点 | 公开 |
| `POST` | `/{slug}/token` | 租户应用专属令牌换取端点 | 客户端凭证 |
| `GET/POST`| `/{slug}/userinfo` | 租户应用专属资料获取端点（按租户密钥强校验） | `Authorization: Bearer <access_token>` |
| `POST` | `/{slug}/revoke` | 租户应用专属令牌撤销端点 | 客户端凭证 |
| `POST` | `/{slug}/introspect` | 租户应用专属令牌内省端点 | 客户端凭证 |
| `GET/POST`| `/{slug}/logout` | 租户应用专属登出端点 | 公开 |
| `GET` | `/login` | 用户前台验证码核销页面 | 携带 `session_id` |
| `GET` | `/api/session/stream` | Server-Sent Events (SSE) 状态推送流 | 携带 `session_id` |
| `WS` | `/ws/onebot` | OneBot v11/v12 反向 WebSocket 接收端点 | 可选 URL Query `?access_token=` 鉴权 |

### 2.2 JWT Claims 规范 (ID Token)
```json
{
  "iss": "https://auth.example.com",
  "sub": "123456789",
  "aud": "client_abc123",
  "exp": 1758999999,
  "iat": 1758996399,
  "auth_time": 1758996395,
  "nonce": "n-0S6_WzA2Mj",
  "at_hash": "77QmUPtjPfzWtEcpaLTBxQ",
  "name": "QQ用户_123456789",
  "preferred_username": "123456789",
  "email": "123456789@qq.com",
  "email_verified": true,
  "picture": "https://q1.qlogo.cn/g?b=qq&nk=123456789&s=640",
  "identity_provider": "qq"
}
```

---

## 3. 快速部署指引

### 3.1 二进制直接运行 (Windows / Linux)

OneAuth 采用零依赖设计，静态打包，无需安装任何系统运行库。

#### 环境变量列表
| 变量名 | 默认值 | 说明 |
|---|---|---|
| `PORT` | `9000` | 监听端口 |
| `DB_PATH` | `oneauth.db` | SQLite 数据库文件落盘路径 |
| `KEY_PATH` | `oneauth_rsa.pem` | ⚠️ 已弃用：多 Issuer 模式下签名密钥按应用（issuer_slug）独立存于 SQLite，此变量保留仅为向后兼容，不再使用 |
| `ONEAUTH_KEK` | 空 | 32 字节密钥的 base64。设置后，数据库里的机器人密钥和签名私钥用 X-Wing 混合封装，只拿到数据库解不开 |
| `ONEAUTH_KEK_PATH` | 数据库同目录的 `oneauth_kek` | 未设置 `ONEAUTH_KEK` 时使用的密钥文件。生产环境不要把它和数据库备份放在同一处 |
| `PUBLIC_BASE_URL` | 空 | 对外 Issuer 根地址，例如 `https://auth.example.com`。设置后发现文档和令牌的 `iss` 不再信任请求里的 Host |
| `QQ_BOT_ENABLED` / `QQ_BOT_APP_ID` / `QQ_BOT_SECRET` / `QQ_BOT_GROUP_OPENID` / `QQ_BOT_MODE` | 空 | 官方 QQ 机器人。仅当对应设置为空时，启动时用环境变量补上。`QQ_BOT_MODE` 为 `webhook`、`websocket` 或 `both` |
| `TELEGRAM_ENABLED` / `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` / `TELEGRAM_MODE` / `TELEGRAM_WEBHOOK_SECRET` / `TELEGRAM_BOT_USERNAME` | 空 | Telegram 机器人。`TELEGRAM_MODE` 为 `polling` 或 `webhook`。同样只在设置为空时写入 |

#### Windows 启动
双击 `oneauth.exe` 或在终端执行：
```powershell
.\oneauth.exe
```

#### Linux 启动 (x86_64 或 ARM64)
```bash
# 赋予可执行权限
chmod +x oneauth-linux-amd64

# 启动服务
PORT=9000 DB_PATH=/opt/oneauth/data/oneauth.db KEY_PATH=/opt/oneauth/data/oneauth_rsa.pem ./oneauth-linux-amd64
```

---

### 3.2 Systemd 服务守护 (生产推荐)

在 Linux 服务器上创建服务文件 `/etc/systemd/system/oneauth.service`：

```ini
[Unit]
Description=OneAuth OIDC Identity Provider
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/oneauth
ExecStart=/opt/oneauth/oneauth-linux-amd64
Restart=always
RestartSec=5
Environment=PORT=9000
Environment=DB_PATH=/opt/oneauth/oneauth.db
Environment=KEY_PATH=/opt/oneauth/oneauth_rsa.pem

# 资源保护与安全加固
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

启动并设置开机自启：
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now oneauth
sudo systemctl status oneauth
```

---

### 3.3 Docker / Docker Compose 一键部署

Docker Compose 能够**一行命令同时启动两个容器**：
1. **`oneauth` 容器**：OIDC 认证中心核心服务（对外暴露 `9000` 端口）。
2. **`napcat` 容器**：NapCatQQ 机器人容器（官方无头 Linux QQ，对外暴露 `6099` WebUI 端口用于扫码登录 QQ）。

两个容器通过内置虚拟网络 `oneauth-net` 互联通信，NapCat 直接通过内部网络地址 `ws://oneauth:9000/ws/onebot` 上报消息，无需暴露额外内网端口。

---

#### 步骤 1：拉取仓库并一键启动（复制即用）
以下命令从一台全新服务器开始，整段复制粘贴执行即可：

```bash
# （可选）全新服务器先安装 Docker 与 Git（已装过可跳过）
curl -fsSL https://get.docker.com | bash && apt-get install -y git

# 1. 拉取仓库
git clone https://github.com/amnssb/OneAuth.git

# 2. 进入项目目录
cd OneAuth

# 3. 构建镜像并启动 oneauth + napcat 两个容器
docker compose up -d --build
```

也可以一行搞定：

```bash
git clone https://github.com/amnssb/OneAuth.git && cd OneAuth && docker compose up -d --build
```

> 启动后，浏览器访问 `http://<服务器IP>:6099/webui` 即可直接扫码登录任意 QQ 号，无需预填任何账号喵！

> **国内服务器拉取卡住？**（长时间停在 `go mod download` 或镜像拉取无进度）
> - Go 模块拉取慢：改用国内代理构建 —— `GOPROXY=https://goproxy.cn,direct docker compose up -d --build`
> - Docker 镜像拉取慢：编辑 `/etc/docker/daemon.json` 配置 `registry-mirrors` 镜像加速后 `systemctl restart docker`；或先手动 `docker pull mlikiowa/napcat-docker:latest`、`docker pull golang:1.22-alpine`、`docker pull alpine:3.20`，三个镜像就位后再执行 `docker compose up -d --build`（已拉取的镜像不会重复下载）

---

#### 完整的 `docker-compose.yml` 结构预览：
```yaml
version: '3.8'

services:
  oneauth:
    image: oneauth:latest
    build:
      context: .
      dockerfile: Dockerfile
      args:
        # 构建期拉取 Go 模块的代理，国内可用环境变量覆盖：
        #   GOPROXY=https://goproxy.cn,direct docker compose up -d --build
        GOPROXY: ${GOPROXY:-https://proxy.golang.org,direct}
    container_name: oneauth
    restart: unless-stopped
    ports:
      - "9000:9000"           # 访问管理后台和 OIDC 的宿主机端口
    volumes:
      - oneauth-data:/data     # 持久化存储 SQLite 数据库与 RSA 私钥
    environment:
      - TZ=Asia/Shanghai
      - PORT=9000
      - DB_PATH=/data/oneauth.db
      - KEY_PATH=/data/oneauth_rsa.pem
    networks:
      - oneauth-net

  napcat:
    image: mlikiowa/napcat-docker:latest
    container_name: napcat
    restart: always
    environment:
      - NAPCAT_GID=0
      - NAPCAT_UID=0
    volumes:
      - napcat-data:/app/.config/QQ
      - napcat-config:/app/napcat/config
    ports:
      - "6099:6099"           # 浏览器访问此端口扫码登录 QQ
    networks:
      - oneauth-net

volumes:
  oneauth-data:
  napcat-data:
  napcat-config:

networks:
  oneauth-net:
    driver: bridge
```

---

#### 步骤 2：更新已有部署
在项目目录下执行（改动代码后重新发布）：
```bash
cd OneAuth && git pull && docker compose up -d --build
```
> **说明**：首次运行会自动根据 `Dockerfile` 打包仅约 30MB 的 OneAuth 极小镜像；Go 依赖与基础镜像均有构建缓存，只会重新编译有改动的部分，不会每次都重新拉取。

---

#### 步骤 3：扫码登录机器人 QQ
1. 打开浏览器访问：`http://<服务器IP>:6099/webui`
2. 使用手机 QQ 扫描网页中的二维码，确认机器人 QQ 账号登录。

---

#### 步骤 4：在 NapCat 中配置反向 WebSocket 连接
机器人登录成功后，在 NapCat 的 WebUI 配置页面中：
1. 点击 **网络配置** → **添加反向 WebSocket**。
2. 填入参数：
   - **连接地址 (URL)**：`ws://oneauth:9000/ws/onebot`（⚠️ 注意：容器间通信直接写容器名 `oneauth` 即可，**不要**写 `localhost`）
   - **Access Token**：填写在 OneAuth 控制台中设置的 `onebot_token`（必填；未配置时启动会自动生成随机值并存入设置，Token 值不打印到日志，请在管理台查看，空 Token 会被拒绝握手）
   - **重连时间**：`3000` 毫秒
3. 保存并启用配置。

---

#### 步骤 5：进入 OneAuth 管理后台完成初始化
1. 打开浏览器访问：`http://<服务器IP>:9000/admin`
2. 首次打开会弹出初始化窗口，自行设置管理员账号与密码（密码至少 6 位；之后可在「安全中心」修改）。
3. 在「机器人接入」页面将**目标审核 QQ 群号**设置为你的目标群号。需要官方 QQ 或 Telegram 时，在同一页填对应凭证。
4. 部署完毕！现在在业务系统中（如 Gitea）点击 QQ 登录，群内发验证码即可完成跳转。

---

#### 常用维护命令
```bash
# 查看所有容器运行状态
docker compose ps

# 查看 OneAuth 实时运行日志
docker compose logs -f oneauth

# 查看 NapCat 机器人运行日志
docker compose logs -f napcat

# 停止并退出所有容器
docker compose down

# 重启服务
docker compose restart
```

---

### 3.4 反向代理配置 (Nginx / Caddy)

生产环境下必须配置 HTTPS，保证 OAuth Token 和 SSE 连接的安全。

#### Nginx 配置示例
> **注意**: SSE 端点与 WebSocket 必须禁用反向代理缓冲，开启长连接。

```nginx
server {
    listen 80;
    server_name auth.yourdomain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name auth.yourdomain.com;

    ssl_certificate     /etc/letsencrypt/live/auth.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/auth.yourdomain.com/privkey.pem;

    # 传递真实 Host 供 OIDC 动态构建 Issuer
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    # 若上一层部署了 Cloudflare，透传 CF 注入的客户端真实 IP
    proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;

    # 1. 基础接口代理
    location / {
        proxy_pass http://127.0.0.1:9000;
    }

    # 2. SSE 流式响应（必须关闭缓冲）
    location /api/session/stream {
        proxy_pass http://127.0.0.1:9000;
        proxy_buffering off;
        proxy_cache off;
        proxy_set_header Connection '';
        proxy_http_version 1.1;
        chunked_transfer_encoding off;
        proxy_read_timeout 600s;
    }

    # 3. OneBot 反向 WebSocket
    location /ws/onebot {
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400s;
        proxy_send_timeout 86400s;
    }

    # 4. 官方 QQ / Telegram Webhook。不要缓存，把原始 body 原样转过去，
    # 签名是对原始字节计算的。
    location /webhook/ {
        proxy_pass http://127.0.0.1:9000;
        proxy_request_buffering off;
        client_max_body_size 1m;
    }
}
```

#### Caddy 配置示例
```caddy
auth.yourdomain.com {
    reverse_proxy 127.0.0.1:9000 {
        header_up Host {host}
        header_up X-Real-IP {remote_host}
        header_up X-Forwarded-Proto https
    }
}
```

---

## 4. OneBot 机器人对接 (NapCatQQ)

1. 打开 NapCatQQ WebUI (`http://<ip>:6099`) 并登录机器人账号。
2. 进入 **网络配置** → **添加反向 WebSocket 服务**：
   - **URL**: `ws://oneauth:9000/ws/onebot`（同容器网络）或 `ws://127.0.0.1:9000/ws/onebot`
   - **Access Token**: 填写在 OneAuth 控制台设置的 `onebot_token`（必填，空或历史公开默认值会被拒绝握手）。
   - **重连间隔**: `3000` ms。
3. 保存后查看 OneAuth 管理后台系统概览，确认反向 WS 状态正常。
4. 将机器人拉入目标 QQ 群，并在管理后台设置该群号。

OneBot 仍然是默认的 QQ 群通道。下面两个适配器可以同时打开，也可以只开其中一个。三种通道核销的是同一个 6 位验证码。

### 4.1 官方 QQ 机器人

在 [QQ 机器人开放平台](https://q.qq.com/) 创建机器人，拿到 **AppID** 和 **App Secret**。Secret 同时用来换 access_token，以及校验回调的 Ed25519 签名。

管理后台「机器人接入」里填写：

| 项 | 说明 |
|---|---|
| 启用 | 打开后才会收消息 |
| 接入方式 | `webhook`：开放平台把事件 POST 到 `https://<你的域名>/webhook/qq`。`websocket`：OneAuth 主动连接官方网关。`both`：两种都收 |
| AppID / App Secret | 控制台里的机器人凭证。Secret 至少 16 字符，不明文写日志 |
| 群 openid | 只核销这个群。这是官方接口给出的 `group_openid`，不是 QQ 群号 |
| 沙箱 | 对接沙箱 API 时打开 |

Webhook 地址校验（op=13）和事件签名都按开放平台的 Ed25519 规则处理。事件时间戳超出 5 分钟、签名不对、或 AppID 对不上，直接拒绝。`plain_token` 只接受短的字母数字串，避免把校验接口变成任意内容的签名预言。

用户在群里 **@机器人** 并发送验证码。官方接口不返回 QQ 号，只返回 openid，所以：

- `identity_provider` 是 `qq_official`
- `sub` 是 `qqo:<openid>`
- 不会生成 `@qq.com` 邮箱，也不会去拉 QQ 头像

OneBot 路径不变：`sub` 仍是 QQ 号，`identity_provider` 仍是 `qq`。

### 4.2 Telegram 机器人

在 BotFather 创建机器人，拿到 **Bot Token**。管理后台填写：

| 项 | 说明 |
|---|---|
| 启用 | 打开后才会收消息 |
| 接入方式 | `polling`：进程内 `getUpdates`，适合没有公网 HTTPS 的环境。`webhook`：Telegram 把更新 POST 到 `https://<你的域名>/webhook/telegram` |
| Bot Token | BotFather 给出的令牌 |
| 机器人用户名 | 不带 `@`，只用于登录页提示 |
| 允许私聊 | 打开后，用户可以把验证码私聊发给机器人 |
| 群 chat id | 可选。超级群一般是负数，例如 `-1001234567890`。只核销这个会话 |
| Webhook Secret | Webhook 模式必填，至少 16 字符。请求头 `X-Telegram-Bot-Api-Secret-Token` 必须一致，否则拒绝 |

Telegram 用户不会被当成 QQ 用户：

- `identity_provider` 是 `telegram`
- `sub` 是 `telegram:<数字 id>`
- 不编造邮箱，不编造头像。有用户名时 `preferred_username` 用 Telegram 用户名，显示名用名字

登录页会按这次会话实际能用的通道列出说明。只在你本人发起登录时发送验证码。

---

## 5. 第三方应用接入实战

### 5.1 Gitea / Forgejo
1. 以管理员进入 Gitea：**管理面板** → **认证来源** → **添加认证来源**。
2. 填写参数：
   - **认证类型**: `OAuth2`
   - **认证名称**: `QQ一键认证`
   - **OAuth2 提供商**: `OpenID Connect 1.0`
   - **客户端 ID**: 填写在 OneAuth 中注册的 Client ID
   - **客户端密钥**: 填写注册时生成的 Client Secret
   - **OpenID Connect 自动发现 URL**: `https://auth.yourdomain.com/{issuer_slug}/.well-known/openid-configuration`（`{issuer_slug}` 为在 OneAuth 创建该应用时填写的 Issuer 标识）
   - **附加 Scopes**: `openid profile email`
3. 保存并测试登录。

---

### 5.2 Nextcloud
1. 在 Nextcloud 应用中心启用 **Social Login** 插件。
2. 进入 **管理设置** → **Social login** → **Custom OIDC** 添加：
   - **Title**: `QQ 统一认证`
   - **Authorize URL**: `https://auth.yourdomain.com/{issuer_slug}/authorize`
   - **Token URL**: `https://auth.yourdomain.com/{issuer_slug}/token`
   - **User Info URL**: `https://auth.yourdomain.com/{issuer_slug}/userinfo`
   - **Client ID & Secret**: 填写 OneAuth 客户端信息
   - **Scope**: `openid profile email`
   - `{issuer_slug}` 为在 OneAuth 创建该应用时填写的 Issuer 标识

---

### 5.3 Grafana
在 `grafana.ini` 中添加配置：
```ini
[auth.generic_oauth]
enabled = true
name = OneAuth
client_id = YOUR_CLIENT_ID
client_secret = YOUR_CLIENT_SECRET
scopes = openid profile email
; 将 {issuer_slug} 替换为在 OneAuth 创建该应用时填写的 Issuer 标识
auth_url = https://auth.yourdomain.com/{issuer_slug}/authorize
token_url = https://auth.yourdomain.com/{issuer_slug}/token
api_url = https://auth.yourdomain.com/{issuer_slug}/userinfo
auto_login = false
```

---

## 6. 管理后台操作指南

- **后台地址**: `/admin`
- **账号**: 无默认账号 —— 首次打开后台时在初始化窗口中创建（仅允许创建一次）。

### 核心功能区说明：
1. **系统概览**: 每 5 秒轮询 `/api/admin/stats`，展示真实服务运行时间、内存占用、已注册客户端数、内存登录会话分布与 OneBot 反向 WS 实时连接状态（在线/离线、最近事件）。
2. **系统设置**: 自定义站点名称、群验证提示文案、背景图片直链及前台 CSS 样式（背景 URL 限 http/https、TTL 限 10~3600 秒，非法值会被拒绝并提示字段名）。
3. **应用管理**: 注册/编辑/吊销 OIDC 应用凭证（Client Secret 仅创建时展示一次），回调地址逐条校验（完整 http(s) URL、无 # 片段）。另可按应用配置**登出跳转白名单** `post_logout_redirect_uris`（同样逐条校验 http(s)），留空则登出后只允许同源绝对地址或相对路径。支持**按应用覆盖登录页品牌**：登录页显示名、背景图、提示文案、自定义 CSS —— 多项目接入时各项目拥有自己的登录页，留空则继承全局设置。
4. **机器人接入**: OneBot 仍配置目标 QQ 群号、反向 WS Token、来源 IP 白名单和群成员二次核验，并在同一页看 NapCat 连接状态。Token 留空或为历史公开默认值时启动会自动生成随机值（空 Token 不再放行连接）。同一页可以启用官方 QQ 机器人（AppID、Secret、群 openid、Webhook 或 WebSocket）和 Telegram（Bot Token、私聊开关、chat id、轮询或 Webhook Secret）。验证码有效期和对外 Issuer 根地址也在这里。
5. **安全中心**: 修改管理员密码（成功后其它已登录会话全部吊销）；「退出登录」会在服务端立即吊销当前会话。

### 安全机制：
- 登录接口按**来源 IP 与账号双维度**限速：5 分钟内失败 5 次即锁定 15 分钟（返回 429 与 Retry-After）；名额在 bcrypt 之前原子预占，并发请求无法绕过。反代后面拿不到可区分的真实 IP 时跳过 IP 维度、只按账号限速，避免全体访客共享同一个限流桶被一起锁定。
- 管理会话滑动续期（24 小时无操作才过期），浏览器管理台凭据改由 HttpOnly Cookie 承载（SameSite=Lax + Cookie 会话同源校验），不再存入 localStorage；全部管理 API 响应带 `no-store` 与 `X-Frame-Options: DENY` 等安全头，请求体上限 1 MiB。
- Demo 回调页对输出转义，QQ 身份仍要求纯数字 QQ 号才展示头像；Telegram 和官方机器人身份按 `identity_provider` 展示，不会被画成 QQ 头像。页面下发 `script-src 'none'` 的严格 CSP。Demo 换取 Token 固定走回环自调用，不信任请求 Host 头。`DEMO_CLIENT_SECRET` 为历史公开默认值或过短时会被忽略并改用随机密钥，密钥值不写入日志。
- `/logout` 的 `post_logout_redirect_uri` 必须命中应用登记的白名单，未登记时仅放行同源绝对地址与相对路径，且 `id_token_hint` 必须验签通过才采信。
- 管理台与登录页下发基于渲染结果哈希的严格 CSP（`script-src 'self' 'unsafe-hashes'`），不使用全站 `'unsafe-inline'`；审计日志等自定义渲染字段统一 HTML 转义。
- 二进制无感更新强制校验 `checksum`（sha256），缺失或不匹配一律 400 并清理临时文件。

---

## 7. 常见故障排查 Runbook

### Q1: 页面显示“会话不存在或已过期”？
- **原因**: 用户打开了旧的 `/login` 链接，或者该验证码已超时未核验。
- **解决**: 让用户从业务系统重新点击“登录”发起全新的 `/authorize` 请求。

### Q2: 群内发送验证码后，前端页面没有跳转？
1. **检查群号**: 确认用户发送消息的 QQ 群号与管理后台设置的 `target_group_id` 完全一致。
2. **检查 Bot 日志**: 确认 NapCat 反向 WebSocket 是否已成功连接到 `/ws/onebot`，并有消息上报日志。
3. **检查 Token**: `onebot_token` 现在必填 —— 未配置或仍为历史公开默认值时服务启动会自动生成随机 Token（不写入日志，请在管理台查看），空 Token 或历史公开默认值直接拒绝握手（503）。让 NapCat 的 WS 握手 URL 或 Header 携带该 Token；若已配置 `onebot_ws_ip_allowlist`，确认来源 IP 落在白名单内。
4. **检查反代缓冲**: Nginx 反代环境下必须确认 `proxy_buffering off;`，否则 SSE 推送事件会被 Nginx 缓存而无法即时到达前端。

### Q3: 业务系统报错“Token 校验失败”？
- 确认业务系统服务器能够正常访问 OneAuth 的 `/.well-known/jwks.json` 端点以获取公钥，并确保系统时间与标准 NTP 时间保持同步。默认算法仍是 RS256。如果某个应用被改成了 ML-DSA-65，而业务系统不认识这个算法，把该应用的签名改回 RS256。

### Q4: `docker compose up` 拉取镜像报 `failed size validation: xxx != yyy: failed precondition`？
- **原因**: Docker Hub 镜像加速器（`/etc/docker/daemon.json` 里的 `registry-mirrors`）返回了错误的 manifest —— 多数是加速器已失效或缓存损坏，错误页被当成了 manifest。国内服务器极为常见。
- **海外服务器**: 不需要任何加速器，把 `registry-mirrors` 整个删掉（`daemon.json` 写 `{}`）直连 Docker Hub 即可；失效的国内加速器恰恰是报错来源。
- **解决**:
  1. 先单独重试确认非偶发：`docker pull mlikiowa/napcat-docker:latest`
  2. 检查 `cat /etc/docker/daemon.json`，把失效的加速器换成可用的（社区公共加速器时效性强，选当前可用的即可），然后：
     `systemctl daemon-reload && systemctl restart docker`
  3. 不想改全局配置时，可直接经任意可用加速站拉取并改标签，compose 即使用本地镜像不再拉取：
     ```bash
     docker pull <可用加速站>/mlikiowa/napcat-docker:latest
     docker tag  <可用加速站>/mlikiowa/napcat-docker:latest mlikiowa/napcat-docker:latest
     ```
  4. 构建阶段的基础镜像（`golang:1.22-alpine` / `alpine:3.20`）走同一个加速器配置，修复后一并生效；Go 模块代理同理 —— 国内用 `--build-arg GOPROXY=https://goproxy.cn,direct`，海外用默认 `proxy.golang.org` 即可。

## 8. 安全加固与后量子密码

这一节只说明改了什么、为什么。不包含攻击步骤。

### 8.1 认证与授权

- 授权码绑定签发它的 issuer 和 `redirect_uri`。换到另一个 issuer，或回调地址不一致，都不能换票，并且这种不匹配不会把合法授权码提前作废。
- 令牌端点始终校验客户端密钥。配了 PKCE 也不能省掉密钥。PKCE 仍只接受 S256，比较是常数时间的。
- 刷新令牌只在签发它的 issuer 上轮换，轮换放在一个事务里，并发重放只有一次能成功。库里存的是令牌的哈希，不是原文。
- 撤销端点必须带对该客户端的认证，并且只会撤销属于该客户端、该 issuer 的刷新令牌。
- 内省端点同样要求客户端认证。不是自己的令牌只返回 `active: false`，不带出别人的 `sub`。
- `/userinfo` 只接受带 `token_use=access_token` 的令牌。ID Token 不能拿来当访问令牌。
- 登出白名单一旦登记，就不再放行“任意同源地址”。`id_token_hint` 必须验签并且 `iss` 对得上，才会按它去吊销刷新令牌。
- 登录页、SSE、状态轮询和授权码跳转都要带上授权时种下的 HttpOnly Cookie。只拿到 URL 里的 `session_id` 不能看到验证码，也不能领走授权码。登录页另加 `Referrer-Policy: no-referrer`。
- `/authorize` 和 `/token` 按来源 IP 限速。待核销会话有总量上限。
- 配置了 `public_base_url`（或环境变量 `PUBLIC_BASE_URL`）后，Issuer 不再跟随请求里的 Host。
- 官方 QQ Webhook 校验 Ed25519 签名、时间窗和 AppID，并拒绝把校验请求当成通用签名预言。Telegram Webhook 必须带上配置的 Secret Token。两条通道都会丢掉短时间里重复出现的事件号。
- 管理会话在重启备份里按哈希保存，数据库泄露不能直接拿出可重放的管理员 Cookie。

### 8.2 后量子与混合密码

默认签发算法仍是 **RS256**。Gitea、Nextcloud、Grafana 和其它只认 RS256 的客户端不用改配置。JWKS 里 RS256 密钥排在前面。

另外为每个 issuer 生成一把 **ML-DSA-65**（FIPS 204，实现是 Cloudflare CIRCL）密钥，放进同一份 JWKS，`kty` 为 `AKP`，`alg` 为 `ML-DSA-65`。不认识这种密钥的客户端会跳过它。

某个应用如果明确支持，可以在管理后台把该应用的 ID Token 签名改成 `ML-DSA-65`。只有这个应用的令牌会改用该算法，其它应用继续 RS256。ML-DSA 令牌比 RS256 大，客户端要自己验这套 JWK。

静态机密使用 **X-Wing**（ML-KEM-768 + X25519，同样来自 CIRCL）做混合封装，再用 AES-256-GCM 加密。被保护的内容包括 OneBot Token、官方 QQ Secret、Telegram Token / Webhook Secret，以及各 issuer 的签名私钥。长期 X-Wing 私钥再用 `ONEAUTH_KEK` 做 AES-256-GCM 包起来，单独存放，不进 SQLite。因此：

- 只拷走 `oneauth.db` 解不开这些机密
- 将来 X25519 被量子计算机攻破时，ML-KEM 仍然保护已经录下来的封装
- 没配置 `ONEAUTH_KEK` 时，会在数据库旁边生成 `oneauth_kek`。这个文件和数据库一起备份就失去分离的意义，生产环境请把密钥放到环境变量或另一份备份里

出站的官方 QQ / Telegram API 走 Go 的 `crypto/tls`。用 Go 1.23 或更新的工具链编译时，标准库会在对端支持的情况下协商混合后量子密钥交换；本仓库的默认构建仍按 Go 1.22 编写，不依赖那部分标准库。


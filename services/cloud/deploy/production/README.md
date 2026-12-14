# Segue 云端上线手册

**定好域名、VPS 和密钥以后，上线就是填一个 `values.env`，再在每台机器上各跑一条命令。** 源站 VPS 跑 `./deploy.sh origin`，转发 VPS 跑 `./deploy.sh forwarder`，你自己的电脑跑 `./deploy.sh cloud-json`。仓库里没有任何密钥；密钥只在你电脑上离线生成。

三个入口：A 直连源站，B 走 Cloudflare（橙云）回源到源站，C 走第二台 VPS 转发到源站。数据库只有源站上那一份 SQLite。

## 你要准备和填的

| 要准备的 | 填到哪里 |
| --- | --- |
| 3 个域名（放在不同注册商，名字普通一点） | `values.env` 的 `DOMAIN_A` `DOMAIN_B` `DOMAIN_C`，顺序就是客户端尝试的顺序 |
| 源站 VPS、转发 VPS（Debian 12 / Ubuntu 22.04 以上，只开 22、80、443） | DNS 记录；转发 VPS 的公网 IP 填 `FORWARDER_IPS` |
| Cloudflare 免费账号，`DOMAIN_B` 所在的域名托管到它 | 按下面「入口 B」设置 |
| Resend 账号和已验证的发件域名 | `RESEND_FROM_EMAIL`；API key 存成密钥目录里的 `resend_api_key` 文件 |
| Let's Encrypt 用的邮箱 | `ACME_EMAIL` |
| 离线生成的签名密钥 | 见第 1 步 |

`values.env` 从 `values.env.example` 复制，已加入 `.gitignore`，不会被提交。

## 1. 在自己电脑上离线生成密钥

```sh
cd services/cloud
pnpm install --frozen-lockfile        # 联网时先装好依赖
# 断网，然后：
./deploy/production/keygen-offline.sh ~/segue-keys
```

脚本用的就是 `pnpm ops keygen`：目录、规则、票据三类各生成两把（1 号在用，2 号离线备用），私钥文件权限 600，并汇总出 `public-keys.json`。想手动生成也可以：`pnpm ops keygen --out catalog-1.pkcs8`，输出里的 `public_key` 就是公钥。

生成以后：

- 把整个 `~/segue-keys` 备份到两个离线位置（比如两个加密 U 盘）。丢了私钥，就只能发新版换公钥。
- 只有这三个文件要上源站：`public-keys.json`、`ticket-1.pkcs8`，以及你自己创建的 `resend_api_key`（里面只写 Resend 的 API key）。
- `catalog-*`、`policy-*`、`ticket-2` 的私钥永远不上服务器。

## 2. DNS

| 记录 | 指向 | Cloudflare |
| --- | --- | --- |
| `DOMAIN_A` | 源站 IP | 不经 Cloudflare，或在 Cloudflare 里设成灰云 |
| `DOMAIN_B` | 源站 IP | **先灰云**，第 3 步证书签好以后再改成橙云 |
| `DOMAIN_C` | 转发 VPS 的 IP | 不经 Cloudflare |

## 3. 源站 VPS

```sh
curl -fsSL https://get.docker.com | sh                 # 装 Docker 和 compose 插件
git clone https://github.com/raydocs/segue-app.git /opt/segue-app
cd /opt/segue-app/services/cloud/deploy/production
cp values.env.example values.env && nano values.env    # 填好上表的值
mkdir -m 700 /root/segue-keys                          # 从电脑 scp 那三个文件进来
./deploy.sh origin
```

它会做这些事：检查公钥齐全、`ticket-1.pkcs8` 和公钥对得上；在 `/etc/segue-cloud/secrets` 里生成 JWT、OTP、运维令牌和中继同步令牌（已经存在的就保留）；从 Cloudflare 官网取它的 IP 段，加上 `FORWARDER_IPS`，作为可信的转发方；然后用 Docker 启动三个容器：

- `cloud`：SQLite 源站，同一份 Node 代码跑在 Bun 上（内存约为 Node 的一半），数据在 `/var/lib/segue-cloud/data`，带健康检查（`/healthz`）。
- `caddy`：给 `DOMAIN_A` 和 `DOMAIN_B` 自动签 Let's Encrypt 证书。只有 Cloudflare 和转发 VPS 能告诉源站真实的用户 IP，其他人伪造的转发头一律丢掉。
- `backup`：每 6 小时用 `VACUUM INTO` 拍一份一致快照，gzip 后放在 `/var/lib/segue-cloud/backups`，保留 14 天。

`cloud` 还提供测试版下载：页面在 `https://三个域名/downloads/`（打开域名根目录也会跳过去），文件存在 `/var/lib/segue-cloud/downloads`。发版脚本用运维令牌上传，见 [RELEASE.md](RELEASE.md)。这个目录不在每 6 小时的备份里；丢了重新发一次版就行，GitHub 预发布里也有一份。

所有容器的日志自动轮转（每个 10 MB × 5 份）。同一条命令重复跑是安全的，也用来升级：`git pull && ./deploy.sh origin`。

## 4. 入口 B：Cloudflare 设置

证书签好（第 3 步成功）以后，在 Cloudflare 里：

| 位置 | 设置 | 原因 |
| --- | --- | --- |
| DNS | `DOMAIN_B` 改成**橙云** | 让 Cloudflare 代理 |
| SSL/TLS → Overview | **Full (strict)** | 回源也走 HTTPS，并校验源站证书 |
| SSL/TLS → Edge Certificates | Always Use HTTPS **关**；Minimum TLS **1.2** | 关掉是为了源站续期证书时 Let's Encrypt 能走 http 访问；客户端本来只用 https |
| Security → Bots | Bot Fight Mode **关** | 它会给 App 的请求弹人机验证，App 没法过 |
| Rules → Configuration Rules | 主机名等于 `DOMAIN_B` 时：Browser Integrity Check **关**，Security Level **Essentially Off** | 同上，别拦正常的 App 请求 |
| Rules → Cache Rules，第 1 条 | 主机名等于 `DOMAIN_B` **并且** URI 路径**不**以 `/downloads/` 开头：**Bypass cache** | 接口响应不能被缓存 |
| Rules → Cache Rules，第 2 条 | 主机名等于 `DOMAIN_B` **并且** URI 路径以 `/downloads/` 开头：**Eligible for cache**；Edge TTL 和 Browser TTL 都选**按源站的 Cache-Control** | 安装包上传后不能再改，源站给它们发 `public, max-age=31536000, immutable`，Cloudflare 缓存后国内下载不用每次回源；下载页和 `latest.json` 发 `no-cache`、还没上传的文件 404 发 `no-store`，所以页面总是最新的，也不会把 404 缓存住。App 照样核对 sha256 |
| Security → Settings | 不要开 Under Attack Mode | 同 Bot Fight Mode |

不用开 Workers，也不用买付费套餐。

## 5. 转发 VPS（入口 C）

```sh
curl -fsSL https://get.docker.com | sh
git clone https://github.com/raydocs/segue-app.git /opt/segue-app
cd /opt/segue-app/services/cloud/deploy/production
cp values.env.example values.env && nano values.env    # 只需要 DOMAIN_A、DOMAIN_C、ACME_EMAIL
./deploy.sh forwarder
```

这台机器不存数据、不放密钥，只把 `DOMAIN_C` 的请求转给源站（默认连 `DOMAIN_A:443`；如果从这台连不上 A，就把 `ORIGIN_UPSTREAM` 填成 `源站IP:443`）。

## 6. 检查三个入口

在任何一台机器上：`./deploy.sh check`，三行都应该是 `ok 200`。最好再请国内的朋友或者用测速站，分别打开 `https://三个域名/api/v1/health`。

## 7. 生成正式 cloud.json

在你自己的电脑上（`KEYS_DIR` 指向 `~/segue-keys`）：

```sh
./deploy.sh cloud-json ~/segue-release/cloud.json
```

生成的文件只有 `api_urls`（按 A、B、C 的顺序）和三类公钥各两把，不含 `allow_insecure_loopback`，也不含任何私钥（脚本发现私钥会拒绝生成）。macOS 打包时用 `apps/macos/scripts/package-macos.sh --cloud-json ~/segue-release/cloud.json`；Windows 客户端用同一个文件。记下输出的 sha256，发版时核对。

## 8. 开通第一个测试账号

三个入口健康检查通过，只说明源站在运行。空库没有目录、规则和测试账号。先按[节点手册](../node/README.md)准备 `catalog.json`，再把源站 `/etc/segue-cloud/secrets/ops_auth_token` 安全复制到自己电脑的 `~/segue-keys/ops_auth_token`（权限 600）。以下命令在自己电脑的 `services/cloud` 目录运行。把示例地址和邮箱换成入口 A 和测试者的邮箱。

```sh
url=https://api.primary.example
keys=~/segue-keys
pnpm ops check-catalog --file catalog.json
pnpm ops publish-catalog --url "$url" --token-file "$keys/ops_auth_token" \
  --file catalog.json --key-id 1 --key-file "$keys/catalog-1.pkcs8"
pnpm ops publish-policy --url "$url" --token-file "$keys/ops_auth_token" \
  --file policy-preview.json --key-id 1 --key-file "$keys/policy-1.pkcs8"
pnpm ops upsert-user --url "$url" --token-file "$keys/ops_auth_token" \
  --email tester@beta.example --status active --plan beta --device-limit 2
```

首次演练的 `policy-preview.json` 可以用 `{"version":1,"ttl_hours":72}`，默认走 `overseas`，包含内置 AI 清单。正式发布前核对路由规则。记下两次发布返回的 `expires_at`，到期前分别递增目录 `revision` 和规则 `version` 并重新签发，目录还要更新 `issued_at` 和 `expires_at`。

用已开通的邮箱登录，确认客户端拿到目录、规则和设备票据。未开通或已过期的账号请求验证码也会返回成功，但不会发邮件。`/api/v1/bootstrap` 返回 503 时，`CATALOG_UNAVAILABLE` 或 `POLICY_UNAVAILABLE` 分别表示目录或规则缺失或已过期。

## 9. 上线后的运维

- **发测试版**：每个平台一条命令，要准备的证书、公证凭据、Azure 签名和 GitHub secrets 见 [RELEASE.md](RELEASE.md)。
- **中继同步**：中继配置里的 `cloud_sync.url` 填 `https://DOMAIN_A/api/v1/relay/sync`，令牌是源站上的 `/etc/segue-cloud/secrets/relay_sync_token`。
- **日志**：`docker compose -p segue-origin logs -f cloud caddy`。
- **马上备份一次**：`./deploy.sh backup`。建议每天再把 `/var/lib/segue-cloud/backups` 拷到另一台机器。
- **恢复备份**：
  ```sh
  docker compose -p segue-origin stop cloud backup
  gunzip -c /var/lib/segue-cloud/backups/segue-cloud-<时间>.db.gz > /var/lib/segue-cloud/data/segue-cloud.db
  rm -f /var/lib/segue-cloud/data/segue-cloud.db-wal /var/lib/segue-cloud/data/segue-cloud.db-shm
  chown 1000:1000 /var/lib/segue-cloud/data/segue-cloud.db
  docker compose -p segue-origin start cloud backup
  ```
- **监控**：容器健康检查只会把状态标成 unhealthy，不会自动重启。建议用免费的外部监控（比如 UptimeRobot）每分钟访问三个入口的 `/api/v1/health`。

## 被墙了怎么办

- **某个 IP 被墙**：换一个 IP，只改那个域名的 DNS，不用发版。源站换 IP 以后，记得在转发 VPS 上重跑 `./deploy.sh forwarder`（如果填过 `ORIGIN_UPSTREAM`）。转发 VPS 换 IP 以后，改源站 `values.env` 里的 `FORWARDER_IPS`，重跑 `./deploy.sh origin`。
- **某个域名被墙**：客户端会自动换到下一个入口，登录状态不变。之后找时间注册新域名，发新版时写进 cloud.json。
- 已知问题：入口被静默丢包时，客户端现在要等 30 秒才换下一个（另一个分支正在改短）。

## 本地测试

`DOCKER="sudo docker" test/smoke.sh` 会在一台装了 Docker 的机器上，用假域名和 Caddy 自带的本地证书，把上面的密钥生成、源站、转发、假 Cloudflare 和 cloud.json 全跑一遍，并检查健康检查、真实 IP、发版上传后三个入口下载到的文件和下载页一致、入口 B 上只有下载文件可以缓存、日志轮转、备份和重启后数据还在。

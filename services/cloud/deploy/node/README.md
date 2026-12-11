# 加一个节点

每台节点服务器开三种线路，客户端按顺序用：**REALITY（TCP 443）→ Hysteria 2（UDP 443）→ XHTTP REALITY（TCP 8443）**。前一种连不上，客户端会自动换下一种；前一种恢复后，连续三次探测（大约一分钟）都能连上才切回去，所以不会来回跳。三种线路都连到这台机器上的同一个中继，所以 AI 流量始终从同一个出口出去。

REALITY 用的是**自己的域名**：每台节点有一个自己的子域名，节点上跑一个真网站、挂真证书，REALITY 把不是 Segue 客户端的访问（浏览器、扫描器）都转给这个网站。这样别人连 443 看到的就是一个普通网站，证书、域名和 IP 都对得上；网站就在本机，握手也不用多绕一趟。

本目录的模板：

| 文件 | 用途 |
|---|---|
| `Caddyfile.example` | Caddy：节点自己的网站，自动申请和续期证书 |
| `xray-server.example.json` | Xray：REALITY Vision（443/tcp）和 XHTTP REALITY（8443/tcp） |
| `sing-box-hy2.example.json` | sing-box：Hysteria 2（443/udp） |
| `catalog-node.example.json` | 写进 `catalog.json` 的那一条节点 |

两个代理模板只放行到本机中继 `127.0.0.1:7443` 的连接，其他一律丢掉，所以这台机器不会变成开放代理。

## 0. 域名那边（每台节点一次）

给节点起一个子域名，下面叫 `<NODE_DOMAIN>`，比如 `sjc-2.n.example.com`。

- 加一条 **A 记录**：`<NODE_DOMAIN>` 指向节点的公网 IP。节点有 IPv6 才加 AAAA。
- 如果 DNS 在 Cloudflare，这条记录要设成 **DNS only（灰色云朵）**，不能走代理；走了代理，REALITY 就连不上。
- 不用买证书，也不用在 DNS 里加别的记录：Caddy 会通过 80 端口自己申请证书。
- 每张证书都会出现在公开的证书透明日志里，所以子域名起个普通的名字，别带 proxy、vpn 之类的字样。

等 `dig +short <NODE_DOMAIN>` 返回节点 IP 后，再做下一步。

## 1. 在服务器上

需要 Xray-core v26.11.9 或更新的版本、sing-box 1.14 或更新的版本、Caddy 2，以及 `segue-relay`。

```sh
xray uuid                      # <UUID>
xray x25519                    # PrivateKey -> <REALITY_PRIVATE_KEY>，Password/PublicKey -> <REALITY_PUBLIC_KEY>
openssl rand -hex 4            # <SHORT_ID>
openssl rand -hex 16           # <HY2_PASSWORD>
openssl rand -hex 3            # 拼成 <XHTTP_PATH>，比如 /a1b2c3
# Hysteria 2 用自签证书，客户端按指纹固定
openssl ecparam -genkey -name prime256v1 -out /etc/segue-node/hy2.key
openssl req -new -x509 -key /etc/segue-node/hy2.key -out /etc/segue-node/hy2.crt -days 3650 \
  -subj /CN=node.segue.invalid -addext subjectAltName=DNS:node.segue.invalid
openssl x509 -in /etc/segue-node/hy2.crt -outform der | sha256sum   # <HY2_CERT_SHA256>
```

1. 防火墙放开 80/tcp、443/tcp、443/udp 和 8443/tcp。
2. **先起网站。** 把 `Caddyfile.example` 里的 `<NODE_DOMAIN>` 换掉，放到 `/etc/caddy/Caddyfile`。在 `/var/www/segue-node/` 放一个像样的静态页面（至少一个 `index.html`），然后启动 Caddy（`systemctl restart caddy`）。Caddy 只在本机 `127.0.0.1:8001` 上提供 HTTPS，公网上只占 80 端口。
3. **再起 Xray。** 把值填进 `xray-server.example.json`，`serverNames` 填 `<NODE_DOMAIN>`，`target` 保持 `127.0.0.1:8001`（就是上一步的网站）。启动 Xray 后，Caddy 会经由 443 或 80 拿到证书，一般一分钟内就好。
4. 把值填进 `sing-box-hy2.example.json`，启动 sing-box。
5. 中继照 `../relay.example.json` 配置，`node_id` 和下面目录里的 `id` 必须一样，监听 `127.0.0.1:7443`。
6. **检查：** 在自己电脑上打开 `https://<NODE_DOMAIN>`，应该看到你放的页面，浏览器不报证书错误。看到证书错误，就先看 `journalctl -u caddy`，多半是 DNS 还没生效，或者 80 端口没放开。

## 2. 写进 catalog.json

1. 把 `catalog-node.example.json` 这一条加到 `nodes` 里，填好尖括号里的值。三条线路的 `<NODE_IP>` 必须是同一个公网 IP，两条 REALITY 的 `serverName` 都填 `<NODE_DOMAIN>`。
2. `id` 和 `node_id` 填同一个新数字，不能和别的节点重复。
3. `name` 只能用小写字母、数字和 `-`，最长 32 个字符。
4. `egress_group`：AI 流量只会在同一组的节点之间切换。几台节点用的是同一批家宽出口，就写同一个组名；不确定就不写，这个节点自成一组。
5. `revision` 加 1，`expires_at` 往后推，`issued_at` 改成现在的 Unix 时间。

没有备用线路的节点，不写 `fallbacks` 就行，和以前一样。只有两种线路也可以，比如只开 REALITY 和 XHTTP，顺序不能乱。

## 3. 先检查，再签名发布

在 `services/cloud` 里执行：

```sh
pnpm ops check-catalog --file catalog.json
pnpm ops publish-catalog --url https://DOMAIN_A --token-file <令牌文件> \
  --file catalog.json --key-id 1 --key-file ~/segue-keys/catalog-1.pkcs8
```

`check-catalog` 在本地跑一遍服务器的全部检查，什么都不发布。下面这些写错了都会被拒，并报出是哪个节点、哪一条：

- 地址不是公网 IP；有跳过证书校验的字段。
- 线路顺序不对，或者同一种线路写了两次。
- 三条线路不是同一个 IP。
- REALITY 缺 `publicKey`、`serverName` 或 `shortId`。
- VLESS 的 `id` 不是 UUID；XHTTP 加了 `flow`，或者缺 `path`。
- Hysteria 2 缺密码或 TLS `serverName`。

`publish-catalog` 用目录私钥签名后上传。服务器会把同样的检查再做一遍。

**注意：** 带 `fallbacks` 的目录，只有包含这次改动的客户端才认。旧版客户端会拒收新目录，继续用之前装好的那份。所以测试用户全都更新以后，再给节点加 `fallbacks`。

## 4. 上线后看效果

```sh
pnpm ops telemetry summary --url https://DOMAIN_A --kind carrier --since 24h
```

每次换线路，客户端都会上报一条 `carrier` 事件：`step` 是 `fallback`（换到下一种）或 `recover`（切回来），`code` 是现在用的线路（`reality`、`hy2`、`xhttp_reality`），`from_carrier` 是之前那种。每 30 分钟一次的 `health` 里也带着当前线路 `carrier`。某个节点的 `fallback` 一直很多，通常说明它的 REALITY 被针对了。

# Segue 发版清单

**下面的凭据都放好以后，发一个测试版就是每个平台一条命令。** 前提是云端已经按 [README.md](README.md) 上线，并且第 7 步生成了正式的 `cloud.json`。

**测试者下载页是 `https://DOMAIN_A/downloads/`**，`DOMAIN_B`、`DOMAIN_C` 上的同一路径内容完全一样，页面底部列出三个入口，哪个快用哪个。发给测试者的就是这个地址。

| 平台 | 一条命令 |
| --- | --- |
| Mac（从 `main` 发） | `gh workflow run release-macos.yml -f version=0.1.0 -f build=7 -f dry_run=false`<br>或者在你的 Mac 上：`apps/macos/scripts/release-macos.sh --version 0.1.0 --build 7` |
| Windows（只从 `feat/segue-windows` 发，从不走 `main`） | `gh workflow run release-windows.yml --ref feat/segue-windows -f version=0.1.0 -f build=7 -f dry_run=false` |

把 `dry_run=false` 去掉（或者本地加 `--dry-run`）就是演练：照样完整构建和打包，但只做临时签名（Mac 用 ad-hoc，Windows 用测试证书），用测试用的 cloud.json，发布这一步换成在本机起一个临时云端、用临时密钥发一遍并校验签名。演练不需要任何凭据，什么都不签、不公证、不上传、不发布。改到发版相关文件的 PR 会自动跑一次演练。

## 你要创建的东西，以及放在哪里

GitHub 里的位置：仓库 **Settings → Secrets and variables → Actions**，「Secrets」放机密，「Variables」放公开的值。

### Mac 签名和公证

| 要创建的 | 在哪创建 | 放到哪里 |
| --- | --- | --- |
| **Developer ID Application 证书**（团队 YY57758GS7） | Xcode → Settings → Accounts → Manage Certificates → ＋ → Developer ID Application（需要 Account Holder 身份） | 你 Mac 的「登录」钥匙串。给 Actions 用：在「钥匙串访问」里把证书连私钥导出成 `.p12` 并设密码，`base64 -i devid.p12 \| pbcopy` 存成 secret `MACOS_DEVELOPER_ID_P12_BASE64`，密码存成 secret `MACOS_DEVELOPER_ID_P12_PASSWORD`，然后删掉 `.p12` 文件 |
| **公证凭据：App 专用密码**（本地用，二选一） | appleid.apple.com → 登录与安全 → App 专用密码 | 在 Mac 上跑 `xcrun notarytool store-credentials segue-notary --apple-id <你的 Apple ID> --team-id YY57758GS7`，按提示粘贴密码。它存在钥匙串里，名字 `segue-notary` 就是脚本默认用的 |
| **公证凭据：App Store Connect API 密钥**（Actions 必须用这个，本地也可以用） | appstoreconnect.apple.com → 用户和访问 → 集成 → App Store Connect API → 团队密钥 → ＋，角色选 Developer。`.p8` 只能下载一次 | Actions：`base64 -i AuthKey_XXXX.p8 \| pbcopy` 存成 secret `APPLE_NOTARY_KEY_P8_BASE64`，Key ID 存成 secret `APPLE_NOTARY_KEY_ID`，页面上方的 Issuer ID 存成 secret `APPLE_NOTARY_ISSUER_ID`。本地：`xcrun notarytool store-credentials segue-notary --key AuthKey_XXXX.p8 --key-id <Key ID> --issuer <Issuer ID>` |

### Windows 签名（Azure Artifact Signing）

| 要创建的 | 在哪创建 | 放到哪里 |
| --- | --- | --- |
| **Artifact Signing 账户** | Azure 门户 → 创建 Artifact Signing account（原名 Trusted Signing），选一个区域，比如 East US | variable `AZURE_SIGNING_ACCOUNT` = 账户名；`AZURE_SIGNING_ENDPOINT` = 该区域的地址，East US 是 `https://eus.codesigning.azure.net/` |
| **身份验证（Identity validation）** | 账户里 → Identity validation → Public。个人只支持美国和加拿大；要等审核通过 | 不用填，审核通过才能建下一项 |
| **证书配置（Certificate profile）** | 账户里 → Certificate profiles → ＋，类型 Public Trust，选上面通过的身份 | variable `AZURE_SIGNING_CERT_PROFILE` = 配置名 |
| **给 GitHub 的登录身份** | Microsoft Entra ID → 应用注册 → 新建。然后在它的「证书和密码 → 联合凭据」里加一条：场景 GitHub Actions，组织 `raydocs`，仓库 `segue-app`，实体类型 **Environment**，名字 **`windows-release`** | variable `AZURE_CLIENT_ID` = 应用（客户端）ID，`AZURE_TENANT_ID` = 租户 ID，`AZURE_SUBSCRIPTION_ID` = 订阅 ID |
| **签名权限** | 在证书配置（或账户）→ 访问控制 (IAM) → 添加角色分配：**Artifact Signing Certificate Profile Signer**（旧名 Trusted Signing Certificate Profile Signer），成员选上面的应用 | 不用填 |

**不要设置 `WINDOWS_ARTIFACT_SIGNING_ENABLED`。** 发版流程不看它；设成 `true` 会让日常 CI 的 `windows-installer` 也改用 Azure 签名，而那个任务没有正式内核，会失败。GitHub 第一次运行发版时会自动创建 `windows-release` 这个 environment；想加「需要你点确认才发」，就在 Settings → Environments → `windows-release` 里加 Required reviewers。

### 云端和发布

| 要准备的 | 从哪来 | 放到哪里 |
| --- | --- | --- |
| **云端地址** | `values.env` 里的 `DOMAIN_A` | variable `SEGUE_CLOUD_URL` = `https://DOMAIN_A`。本地脚本直接读 `values.env`，不用另填 |
| **正式 cloud.json** | README 第 7 步 `./deploy.sh cloud-json ~/segue-release/cloud.json` | variable `SEGUE_CLOUD_JSON` = 文件全文（只有公钥和地址，不是机密）。本地脚本默认读 `~/segue-release/cloud.json`。发版前会再查一遍：不能有占位域名、每类至少两把公钥、不能有私钥 |
| **运维令牌** | 源站 `/etc/segue-cloud/secrets/ops_auth_token` | secret `SEGUE_OPS_TOKEN`。本地：复制到 `~/segue-keys/ops_auth_token`，权限 600。安装包上传到下载页也用它，所以即使不放发布签名密钥，也建议放这个 |
| **发布签名密钥** | `~/segue-keys/policy-1.pkcs8`（云端用规则公钥校验更新信息，所以用的是规则私钥） | 本地脚本默认就读它。**放不放进 GitHub 由你决定**，见下面 |

**关于 `SEGUE_RELEASE_KEY_PKCS8`。** README 的规矩是规则私钥只留在离线位置。这个 secret 一旦放进 GitHub，Actions 就能全自动发布，代价是规则私钥上了网，而它同时也能签路由规则。不放的话，Actions 照样构建、签名、公证、上传 GitHub 预发布和云端下载页（有 `SEGUE_OPS_TOKEN` 时），最后一步打印出发布命令，你在自己电脑上下载 `release.json` 和安装包，跑一次就行：

```sh
SEGUE_RELEASE_KEY_FILE=~/segue-keys/policy-1.pkcs8 SEGUE_OPS_TOKEN_FILE=~/segue-keys/ops_auth_token \
  node scripts/release/feed.mjs publish --platform macos --cloud-url https://DOMAIN_A \
  --release-json release.json --artifact Segue-0.1.0-7.zip \
  --lzma-json release-lzma.json --lzma-artifact Segue-0.1.0-7.aar
```

Mac 的 `--lzma-json` 同时签一份 `release-lzma.json` 放在安装包旁边：能读 LZMA 的新版本下载小约三分之一的 `.aar`，旧版本照旧下载 zip。

如果 GitHub 里也没放 `SEGUE_OPS_TOKEN`，先在同一台电脑上把安装包传到下载页（`--check-urls` 填三个入口，会逐个下载回来核对 sha256）：

```sh
SEGUE_OPS_TOKEN_FILE=~/segue-keys/ops_auth_token node scripts/release/feed.mjs upload --platform macos \
  --cloud-url https://DOMAIN_A --release-json release.json --files Segue-0.1.0-7.dmg,Segue-0.1.0-7.zip,Segue-0.1.0-7.aar \
  --check-urls https://DOMAIN_A,https://DOMAIN_B,https://DOMAIN_C
```

Mac 本地脚本一条命令就包括发布，密钥不用离开你的电脑。

### 你的 Mac 上还需要

Xcode、Rust（`rustup`）、Node 22 以上和 pnpm（先在 `services/cloud` 跑一次 `pnpm install --frozen-lockfile`）、已登录的 `gh`（`gh auth login`）。在 `values.env` 里把 `KEYS_DIR` 设成你电脑上的 `~/segue-keys`。

## 一次发版会做什么

1. **检查**：凭据都在；cloud.json 是正式的；新的 `build` 比线上更新信息里的大（每个平台各自递增）；Mac 只从已推到 `main` 的干净提交发版，Windows 只从 `feat/segue-windows` 发。
2. **构建**：从 `raydocs/segue-core`（默认 `main`，可用 `core_ref` 或 `SEGUE_CORE_REF` 指定）编译正式的 `segue-kernel` 并取它的 `ai-lock.txt`，再构建应用。
3. **签名**：Mac 用团队 YY57758GS7 的 Developer ID 签名，公证并装订 app 和 DMG（更新 zip 里是装订过的 app），然后核对团队号并用 Gatekeeper 检查。Windows 先用 Azure 签里面的程序，再签 `SegueSetup`，最后核对所有签名。
4. **上传**：建一个 GitHub 预发布 `macos-v<版本>-<build>` 或 `windows-v<版本>-<build>`，附上安装包、`release.json` 和 `SHA256SUMS`（备份用）。再用运维令牌把安装包分块（每块 4 MB）传到源站的下载目录 `/var/lib/segue-cloud/downloads`，更新下载页，然后经 cloud.json 里的每个入口各下载一遍，核对 sha256。
5. **发布**：更新信息里的下载地址是 `https://DOMAIN_A/downloads/<平台>/<版本>-<build>/<文件>`。先下载它核对 sha256 和 `release.json` 一致，再用 `ops publish-release` 发到 `/api/v1/release`（Mac）或 `/api/v1/release/windows`，最后重新读一遍更新信息确认。App 更新时按 cloud.json 的顺序在每个入口上取同一路径，一个入口 6 秒没响应就换下一个，跟接口调用一样；下载来的文件照旧要过 sha256 和代码签名校验。

## 已知限制

- Mac 包只含构建机的架构：GitHub 的 `macos-26` 和 Apple 芯片 Mac 都是 arm64，Intel Mac 用不了。
- 下载页和更新包都只在源站存一份，走三个入口出去；三个入口都被墙时，测试者只能用 GitHub 预发布里的备份。
- **下载目录 `/var/lib/segue-cloud/downloads` 不在每 6 小时的备份里。** 这是有意的：源站坏了或者目录丢了，重新跑一次这个版本的发版上传（上面的 `feed.mjs upload` 命令，用 GitHub 预发布里的同一批文件）就恢复了。
- 入口 B 的 Cloudflare 会缓存 `/downloads/` 下的安装包（规则见 README 第 4 步）。因为文件上传后不能改，缓存不会过期出错；下载页本身不缓存。
- 已经上传的文件不能改：同一个版本号和 build 重新上传不同内容会被拒绝，要换一个 build。

# Segue for Android

The ARM64 lab APK targets Android 10 or newer. **Engineering preview only.** Device acceptance is pending. It cannot reach a working relay, show a successful connection or protect AI traffic. Android permits only one VPN per user. Granting consent can replace an existing VPN, even though this build routes only its own app. Use an isolated test phone.

Both builds check the networks Android exposes before asking for permission, on return from system prompts and before configuring the tunnel. A visible VPN or an unreadable network stops the attempt. The service also refuses always-on and lockdown mode for Segue itself. Android does not give an ordinary app an atomic check for VPN replacement or access to other providers’ policy settings. If another VPN or a managed policy is in use, cancel rather than disabling that protection.

Android can expose a VPN from a work profile or private space even when it does not route the personal profile. Segue conservatively blocks in that case. On Android 11 and newer, [getOwnerUid](https://developer.android.com/reference/android/net/NetworkCapabilities#getOwnerUid()) can identify Segue’s own VPN but cannot tell whether it is still active or being removed. A match changes only the message. Android 10 and networks with hidden ownership use the general warning. No warning offers a bypass.

## Try the lab build

To inspect the artwork without a server, open **Lab · 接入 → 双鱼模拟预览**. Tap empty water for ripples or touch either fish to make it jump. **Lab · 模拟 → 模拟切网** shows the waiting and reconnecting animation. **结束预览** returns to the previous screen. These transitions are local to the preview: they never request VPN access, change the selected node or establish a tunnel. Use the moon or sun to switch themes. **减少动态效果** and the system animation setting both suppress pond motion.

On a computer with Node 26, pnpm 10 and Android platform tools, run from the repository root:

```sh
pnpm --dir services/cloud install --frozen-lockfile
pnpm --dir services/cloud build:node
node apps/android/lab.mjs
```

Keep that terminal open. Connect a test phone with USB debugging enabled. In another terminal:

```sh
adb install -r apps/android/build/outputs/apk/debug/Segue-debug.apk
adb reverse tcp:18764 tcp:18764
```

For a downloaded APK, substitute its path. Open **Segue 测试**, request a code for the prefilled `android@segue.example` and enter the six digits printed in the first terminal. The local Worker uses an in-memory database and synthetic contract keys. It never sends mail. Restarting it invalidates sessions. Run `adb reverse --remove tcp:18764` after testing.

Different machines may generate different debug certificates. If Android rejects an update with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`, uninstall only `app.segue.android.lab` first. This erases its local state.

Sync, choose either lab node and tap Connect. With a visible third-party VPN, expect **检测到 VPN** and only **知道了**, without system prompts. On a clean device, check that **取消** dismisses the warning without requesting Android permissions. Tap Connect again and choose **继续授权**. The pond stays empty while Android asks for consent. Decline the VPN request and check that **重新授权** repeats the warning. A canceled result alone does not identify a policy restriction. If the configuration expires during consent, sync again. Notification permission is optional; use the app to stop if notifications are disabled.

If a conflict appears during consent, expect **连接失败** and **重新连接**. While the conflict persists, retrying must only show the warning, without requesting permission or starting the service. Once clear, retry and confirm explicitly. Only missing or revoked consent calls for **重新授权**.

Accept VPN consent on a separate attempt. Check that touching the water does not disconnect, that the notification can cancel startup, and that revoking VPN access clears the running state and offers **重新授权**. Allow another attempt to time out (about 30 seconds). Neither node should produce two fish.

On an isolated device, retry immediately after disconnecting. If Android still lists the VPN, expect a warning and no automatic retry. On Android 11, record whether the warning identifies Segue and how long it persists. Once it disappears, a new tap should show the consent sheet. Separately, with a work-profile VPN active, try connecting from the personal profile. Record whether Android exposes the VPN. If visible, expect the general warning; otherwise cancel before granting permission. Verify the work VPN remains connected.

Activity recreation retains the running service and node. After process death Segue rechecks the saved login and syncs again, starting at automatic node selection. It never restores a connected verdict, resumes consent or restarts the VPN automatically. Confirm the node before reconnecting.

## Build and verify

Use Linux x86-64 with JDK 17, [Gradle 8.11.1](https://services.gradle.org/distributions/gradle-8.11.1-bin.zip) (SHA-256 `f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6`), Android SDK 35 and build tools 35.0.0 (`ANDROID_HOME`), NDK r27c (`ANDROID_NDK_HOME`), Node and the repository's Rust 1.96 toolchain. From `apps/android`:

```sh
rustup target add aarch64-linux-android
cargo test --manifest-path native/Cargo.toml --locked
gradle assembleDebug testDebugUnitTest lintDebug
```

The `debug` variant uses a debug signing key but disables debugging and has its own application ID (`app.segue.android.lab`). Robolectric writes Compose previews under `build/screens`. Tests inject screen states; these are **not** device, VPN or relay evidence. The Rust workspace pins `raydocs/segue-core` and its transport patches independently of desktop builds. Gradle imports the interface constants from the same checkout. The generic mobile engine host does not handle Segue's session protocol, so JNI connects `segue-client` and `segue-kernel` directly to the borrowed raw-IP fd. Android owns and closes that fd.

Both variants use R8 and resource shrinking. Keep `build/outputs/mapping/<variant>/mapping.txt` and `build/symbols/libsegue_android.so.dbg` privately with each APK's SHA-256 **before rebuilding**. Use R8 retrace for managed crashes. For native crashes match the ELF build ID (`llvm-readelf -n`) and use `llvm-symbolizer --obj=...` on the library-relative PC. The sidecar contains function symbols, not source-level debug information. The APK retains unwind tables and directly loadable 16 KiB-aligned ARM64 libraries.

## Minimum integration setup

1. Confirm the operator's HTTPS API origin(s), valid TLS, shared account database, mail delivery and an invited account with device capacity. An accepted mail request alone doesn't prove delivery. Under `/api/v1`, Android posts `auth/email/start` with `client_platform=android`, then `auth/email/verify` with the same installation ID. It uses `auth/refresh` and `auth/logout` with the installation ID and refresh token. Do not replay a refresh after a lost response.
2. Publish a signed, unexpired catalog and policy. Authenticated `GET bootstrap` must return both, the matching Android device, server time and a device ticket with AI and overseas exit classes. Keep clocks synchronized. A missing or expired publication yields HTTP 503. The client rejects rollback, invalid signatures and account or device mismatches.
3. Confirm a reachable [relay](../../services/cloud/deploy/node/README.md) matching the catalog, with ticket verification and revocation sync in place. A working API or a list of VPS addresses alone doesn't establish this.
4. Use the existing [operator key set](../../services/cloud/deploy/production/README.md) from `keygen-offline.sh`, never regenerate keys for the app. On a trusted workstation, from `services/cloud`, generate **public configuration only**:

```sh
node deploy/production/make-cloud-json.mjs --values "$VALUES_ENV" \
  --keys "$PUBLIC_KEYS_JSON" --out "$SEGUE_CLOUD_JSON"
```

`--values` takes the three configured domains. For a single approved origin substitute `--api-url "$API_ORIGIN"` (without `/api/v1`). Verify the resulting domains and public keys out of band. Pass only the absolute path to this JSON to the Android build, never operator credentials, server settings or signing secrets. A separate authorized Android signer and an isolated test device are required for acceptance.

## Release boundary

`gradle assembleRelease` requires `SEGUE_CLOUD_JSON` pointing to an operator-provided file outside the checkout. The shared production validator requires HTTPS and separate catalog, policy and ticket public key sets with spares. Test keys are forbidden. There is no runtime URL override, lab fallback or release signing key in this project.

The release VPN excludes its own UID and routes IPv4 and IPv6 through the kernel for other apps in this Android profile. Two fish require a valid signed configuration, a running packet pump, connected kernel posture and an accepted relay control handshake for the selected exit. This confirms the relay, not access to any particular AI service. The kernel applies the routing policy. Android has no separate desktop-style firewall here.

On a default network change the release service retains the VPN interface, waits for unblocked network access and fresh resolvers, then restarts the engine. Existing sessions may break. A full minute without engine callbacks invalidates the prior relay confirmation. Lab uses only the pre-VPN resolvers and fails early if none are available. Invalid policy, ticket expiry or a rejected handshake pauses release traffic while the interface remains open. Disconnect explicitly, sync and reconnect. Stopping the service, losing VPN consent or process death can restore direct routing. Always-on VPN and protection outside the running VPN are unsupported. Verify system consent, actual routing, Wi-Fi to cellular recovery, cancellation, revocation and leak behavior on a disposable device with an authorized relay before distribution.

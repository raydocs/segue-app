# Segue for Windows: beta tester guide

[中文](windows.md) · The Mac guide is `docs/beta/macos.en.md` on `main`.

Segue sends AI services (Claude, ChatGPT, Cursor, Copilot, Gemini and others) only through Segue's dedicated exit, while other sites and apps keep working, either directly or through a faster overseas route. If Segue quits or fails, AI sites still cannot leak out over your own connection. They simply stop opening until Segue reconnects, and everything else keeps working.

The app's screens are in Chinese. This guide quotes each button in Chinese with an English gloss, for example **网络急救** (Network rescue).

> **[PENDING]** marks anything that depends on work not finished yet: Azure Artifact Signing, the production cloud address, the download page address, and the feedback channel. These get filled in before the beta goes out.

## What you need

- A 64-bit PC on Windows 10 (22H2) or Windows 11, where you can approve an administrator prompt.
- An email address enabled for the beta. The beta is invite-only, so send your email to the Segue team first.
- If you used Tono: **Tono accounts are not imported.** Sign up for a new Segue account with your email (see "Sign in").

## 1. Install

1. Open the download page **[PENDING: https://production-domain/downloads/]** and download `SegueSetup-<version>-<build>.exe` under Windows. If the page is slow or won't open, use one of the other entries listed at the bottom of the page; the files are identical.
2. Run it. Windows shows one User Account Control prompt; click **Yes**.
   - **[PENDING: Azure Artifact Signing]** Beta builds will carry Segue's code signature. Until then Windows (SmartScreen or Smart App Control) blocks the installer and the protection service refuses the app. Please don't work around that. Even after signing, a new publisher can see "Windows protected your PC" until it builds a reputation; click **More info** → **Run anyway**.
3. The setup window shows its progress; close it when it finishes. Setup installs Segue's background protection service too, with no further approval.
4. Open **Segue** from the **Start menu**. Segue lives in the **system tray** at the bottom right of the taskbar. Left-click the tray icon to show or hide the Segue window; right-click for **打开 Segue** (Open Segue) and **退出托盘图标** (Quit tray icon). Closing the window only hides it in the tray.
5. When the title reads **保护已关闭** (protection off), Segue is ready for sign-in.

If the window shows **未安装保护服务** (service not installed), **保护服务版本不匹配** (service version mismatch) or **保护服务拒绝连接** (service refused), run SegueSetup again. Reinstalling the same build is safe: it changes nothing when the install is healthy and repairs it when something is damaged. The Segue window itself never installs the service.

## 2. Sign in

1. In the **账号** (Account) section, type your email and click **发送验证码** (Send code).
2. Enter the 6-digit code from the email and click **验证登录** (Verify).
3. The account section now shows your email and plan.

Common cases:

- **No code arrives**: usually your email is not enabled for the beta yet. Segue only sends codes to enabled addresses. Ask the team to enable it, then try again.
- **此账号尚待激活。** (This account is pending activation.): same as above.
- **尝试次数过多，请稍后再试。** (Too many attempts): wait a few minutes and try again.
- **无法连接 Segue 云端服务。** (Couldn't reach the Segue cloud service): **[PENDING: production cloud address]** Test builds may not be able to sign in until the production cloud is live.
- Each account allows **2 devices** by default, counting Windows PCs and Macs together. Before moving to another computer, click **退出登录** (Sign out) on the old one to free its slot. If you no longer have the old computer (you reinstalled it or replaced it), see "Manage your devices" below.

### Manage your devices

1. In the account area, click **我的设备** (My devices). The list shows the devices signed in to your account, when each was last used, and how many slots are used, for example **已用 2/2** (2 of 2 used). This PC is marked **本机** (This device).
2. To free a slot, click **移除** (Remove) next to the device you no longer use, then **确认移除** (Confirm). That device is signed out at once and must sign in again to be used.
3. You can't remove this PC from the list. To take it off your account, click **退出登录** (Sign out).
4. When every slot is used, you can also just sign in on the new device: Segue removes the device that went unused the longest.

## 3. Connect and pick an exit

1. Click the **main switch** to the right of the status text. The first connect downloads your configuration automatically. If you are not signed in, the window asks you to sign in first.
2. The title shows **正在跃动建连…** (connecting), then **已保护连接** (protected). The two cards below read:
   - **AI 专属锁** (AI lock): **隧道锁定** (locked to the tunnel). AI traffic only leaves through Segue's exit.
   - **普通流量** (Other traffic): **智能分流** (smart routing). Domestic sites go direct, overseas sites go through the faster route.
3. Click **出口路线** (Exit route) to open the exit list:
   - **自动优选** (Auto, tagged 推荐, recommended): Segue picks the best exit. This is the right choice for most people.
   - Or click a specific exit.
   - The list appears once you are connected, and you can only switch while connected.
4. To turn protection off, click the switch again. Everything then goes direct and the AI lock is released.

**States you may see:**

| Window title | Meaning | What to do |
| --- | --- | --- |
| 已保护连接 (protected) | Everything works | Nothing |
| 隧道重连中 (reconnecting) | Your network changed or the exit is briefly unavailable. AI sites don't open for now; everything else works | Wait. If it doesn't recover, click **重新连接** (Reconnect) |
| 内核服务异常 (connection engine failed) | The connection engine did not start | Click **重新连接** (Reconnect). If that fails, report it |
| AI 护盾降级 (AI shield degraded) | Some protection rules didn't reach the system | Report it. Use **急救恢复网络** (Restore network) if you need to |
| 未安装保护服务 / 保护服务版本不匹配 / 保护服务拒绝连接 (service missing, wrong version, or refused) | The background protection service is missing, out of date, or doesn't accept this copy of the app | Run SegueSetup again |

**退出托盘图标** (Quit tray icon), at the bottom of the window and in the tray menu, closes the window and the tray icon. **It does not release the AI lock**: AI sites stay blocked and everything else works. To switch Segue off completely, turn off the main switch first, then quit.

## 4. Moving off Tono

You can install Segue on a PC that still has Tono. Setup does not touch Tono.

- **The first time you turn on the switch**: Segue asks Tono to release its network protection and remove its background services with Tono's own tools. Segue checks that Tono's rules are gone before it turns its own protection on. You stay online the whole time: Tono lets go before Segue takes over, and if Tono can't let go, Segue does not turn on.
- **Tono is updating**: the window says Tono is finishing an update and asks you to wait. Turn on the switch after Tono's update finishes.
- **Tono couldn't release**: the window says Tono could not release its network protection and Segue did not turn on, followed by Tono's reason. Your PC stays as it was. Report it.
- **A dead local proxy**: if the system proxy points at a local port nothing listens on, which stops web pages loading, the window names the address and offers **关闭失效代理** (Turn off broken proxy). You decide whether to press it. Segue never touches a proxy app that is running, such as Clash Verge.
- **Removing the Tono app**: while Tono is still installed, the window offers **卸载 Tono** (Uninstall Tono). It starts Tono's own uninstaller; approve the administrator prompt and follow its steps. Tono's records in `%ProgramData%\Tono` are kept.
- **Your account**: Tono accounts are not imported. When the window notes that this PC had Tono and asks you to sign up for a new Segue account, sign in with your email as in step 2.

## 5. Update Segue

Segue checks for a new version when it starts and every 6 hours after that. When there is one, a notice appears near the top of the window. Segue **never installs it on its own**; it updates only when you click:

1. When the window shows "Segue <version> 可以更新了。" (Segue <version> is ready to update), click **更新并重启** (Update and restart). If it shows "当前版本已停止支持，请更新到 Segue <version>。" (This version is no longer supported, please update to Segue <version>), your version is too old; update soon.
2. Segue already downloaded the new installer in the background when it found the update, and checked its checksum and code signature, so the click doesn't wait for a download. The button shows **正在更新…** (Updating…) while the Segue service checks the installer again and installs it. No User Account Control prompt appears and no setup window opens.
3. After about a minute Segue reopens on the new version by itself. You don't need to turn off the main switch first: the AI lock stays on during the update, and your sign-in and settings are kept.

What the other messages mean:

- **Tono 正在完成更新，完成后再更新 Segue。** (Tono is finishing an update): wait until Tono's update is done, then click again.
- **下载更新失败，请稍后重试。** (Download failed, try again later): a network problem; click again later.
- **下载的更新未通过校验，已丢弃，当前版本未改动。** (The download failed verification and was discarded): the file didn't match the published one, and Segue didn't run it. Try again; if it keeps happening, report it.
- **已取消更新，当前版本未改动。** (Update cancelled): only on an install older than this update method, where User Account Control still appears and you clicked **No**. Click again when you want to update.
- **安装程序没有完成更新，当前版本未改动。请导出诊断包并反馈。** (Setup didn't finish the update): if the new version doesn't come up properly within 60 seconds, the installer switches back to the old version on its own. Export diagnostics (section 6) and report it.

You can also update by hand: download the new `SegueSetup-<version>-<build>.exe` from the download page in section 1, double-click it, and click **Yes** in User Account Control. When it finishes, right-click the tray icon, click **退出托盘图标** (Quit tray icon) → **确认退出** (Confirm quit), then open **Segue** from the **Start menu**.

## 6. Export diagnostics and report a bug

1. Expand **保护自检与故障工具** (Self-check and troubleshooting) and click **导出诊断包** (Export diagnostics). When something is wrong, or Network rescue could not fully restore the network, the red banner offers the same button.
2. The window says "已导出诊断包：…" (Diagnostics exported) followed by the file's location. The file is `segue-diagnostics-<date-time>.zip` in your **Downloads** folder (or on the Desktop if there is no Downloads folder).
3. If it says "无法写入诊断压缩包，请检查下载目录权限。" (Couldn't write the zip; check the Downloads folder's permissions), make sure you can save to Downloads and try again.

The zip holds Segue's status, recent checks, its background services' logs and their last-failure records. Even when the background protection service doesn't respond, you still get a zip with the status and failure records. Sign-in credentials, keys, your user folder path and tunnel addresses are removed, and nothing is uploaded automatically.

Send the zip to **[PENDING: feedback channel]** with:

- what happened and what you were doing;
- roughly when;
- the window's title and any red message (a screenshot is best);
- whether this PC used Tono before.

### Automatic error reports

Segue sends error reports to us automatically, so we can find and fix problems without waiting for your report. It sends only while you are signed in. When it cannot reach us it keeps up to 500 reports on this PC and sends them later; it never slows or interrupts protection.

What it sends:

- error and refusal codes (such as `intent_write_failed`), the codes of kernel and background-service failures, and whether Segue exited unexpectedly last time;
- the result of updates, installs, repairs and the Tono migration, and the step that failed or rolled back;
- reconnects, watchdog events and how long connecting took;
- every 30 minutes: whether you are protected, whether the AI lock holds, the app, protection service and kernel builds, and the Windows version.

What it never sends: the sites you visit, URLs, DNS queries, traffic, your or the exit's IP addresses, your email, file paths or raw logs. The cloud keeps reports for 30 days.

To turn it off, expand **保护自检与故障工具** (Self-check and troubleshooting) and untick **自动发送错误报告** (Send error reports automatically). Reports still waiting on this PC are deleted too.

## 7. If your network breaks

Try these in order and stop when one works:

1. **Turn off the main switch.** Everything goes direct and the AI lock is released.
2. **Network rescue.** Expand **保护自检与故障工具** and click **网络急救** (Network rescue). When something is wrong, the red banner also offers **急救恢复网络** (Restore network). Then click **确认恢复网络** (Confirm). This disconnects the tunnel, releases the AI lock, and removes the rules Segue wrote into the system. It works even when the protection service is not responding, because a separate SegueRelease service carries it out. When it succeeds, the window says SegueRelease has restored the network.
3. **Uninstall Segue.** If Segue won't open, or Network rescue fails, uninstall it as in section 8. Uninstalling removes every network rule Segue wrote, and only those, so other apps' settings are untouched. To keep testing, run SegueSetup again.

Remember: while Segue is on but the tunnel is down, **AI sites don't open and other sites do.** That is the protection working, not a fault. You only need these steps when ordinary sites fail too.

## 8. Uninstall

1. Click **退出登录** (Sign out) in the Segue window. This removes the PC from your account and frees a device slot.
2. Turn off the main switch, then click **退出托盘图标** (Quit tray icon) → **确认退出** (Confirm quit).
3. Open **Settings → Apps → Installed apps** (**Apps & features** on Windows 10), find **Segue**, click **Uninstall**, and click **Yes** at the User Account Control prompt.
4. The uninstaller stops and removes Segue's background services and deletes all of Segue's network rules, the Start menu shortcut and the program files. It also clears the AI lock's on/off record, so after a reinstall the AI lock starts off; turn the main switch on when you want it. A few files in use may only disappear after a restart.
5. Optional: the logs in `%ProgramData%\Segue\logs` are kept to help with bug reports. Delete that folder yourself if you don't need it (needs an administrator).

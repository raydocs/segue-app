# Segue for Mac: beta tester guide

[中文](macos.md) · The Windows guide is `docs/beta/windows.en.md` on the `feat/segue-windows` branch.

Segue sends AI services (Claude, ChatGPT, Cursor, Copilot, Gemini and others) only through Segue's dedicated exit, while other sites and apps keep working, either directly or through a faster overseas route. If Segue quits or fails, AI sites still cannot leak out over your own connection. They simply stop opening until Segue reconnects, and everything else keeps working.

The app's screens are in Chinese. This guide quotes each button in Chinese with an English gloss, for example **网络急救** (Network rescue).

> **[PENDING]** marks anything that depends on work not finished yet: Apple Developer ID signing and notarization, the production cloud address, the download page address and the feedback channel. These get filled in before the beta goes out.

## What you need

- A Mac on macOS 13 or later, and its administrator password.
- An email address enabled for the beta. The beta is invite-only, so send your email to the Segue team first.

## 1. Install

1. Open the download page **[PENDING: https://production-domain/downloads/]** and download `Segue-<version>-<build>.dmg` under Mac. If the page is slow or won't open, use one of the other entries listed at the bottom of the page; the files are identical.
2. Open the DMG and drag **Segue** into **Applications**.
3. Open Segue from Applications. The first time, macOS asks whether you want to open an app downloaded from the internet. Click **Open**.
   - **[PENDING: Developer ID signing and notarization]** Beta builds will be signed with Segue's Apple Developer ID and notarized. Until then macOS blocks the app and the protection service refuses it. Please don't work around that.
4. Segue has no Dock icon. It lives in the **menu bar** at the top right of the screen; click its icon to open the Segue panel.
5. The panel says **未安装保护服务** (protection service not installed). Click **安装保护服务** (Install protection service) in the banner.
6. Segue opens **System Settings → General → Login Items & Extensions** (called **Login Items** on macOS 13 and 14). Under **Allow in the Background** (**App Background Activity** on macOS 26), turn Segue on and enter your administrator password when asked. You only do this once per Mac. macOS may also show a "Background Items Added" notification; that is expected.
7. Go back to the Segue panel. There is nothing else to click: Segue finishes installing as soon as the switch is on. While it waits, the panel asks you to allow Segue in Login Items.
8. When the panel title reads **保护已关闭** (protection off), Segue is installed and ready for sign-in.

If the install fails, the panel shows **安装失败：…** (install failed) with the reason. Click **重新检测** (Check again), or open **设置与诊断** (Settings and diagnostics) and click **修复** (Repair) on the **重装保护服务** (Reinstall protection service) row. If it still fails, use the fallback below.

### Fallback: install from Terminal

Use this only when the in-app install does not work. Open Terminal (Applications → Utilities → Terminal), paste this line, press Return, and type your Mac login password (nothing appears as you type):

```sh copy Copy Install Command
sudo "/Applications/Segue.app/Contents/Resources/install-helper.sh" --apply
```

Only run the script that ships **inside Segue in your Applications folder**, never a copy someone sends you. No error, or `already installed`, means it worked. If it says a newer build is already installed, download the latest Segue and install that instead.

## 2. Sign in

1. In the Segue panel, type your email and click **发送验证码** (Send code).
2. Enter the 6-digit code and press Return or click **验证登录** (Verify). Use **更换邮箱** to correct the address or **重新发送** to request another code.
3. The account area now shows your email and plan. After you reopen or update Segue it shows only **已登录** (signed in); that is expected.

Common cases:

- **No code arrives**: usually your email is not enabled for the beta yet. Segue only sends codes to enabled addresses. Ask the team to enable it, then try again.
- **此账号尚待激活。** (This account is pending activation): same as above.
- **登录尝试次数过多，请稍后再试。** (Too many sign-in attempts. Try again later): wait a few minutes and try again.
- **无法连接 Segue 云服务。** (Can't reach the Segue cloud service): Segue cannot reach its cloud. **[PENDING: production cloud address]** Test builds may not be able to sign in until the production cloud is live.
- Each account allows **2 devices** by default, counting Macs and Windows PCs together. Before moving to another computer, click **退出登录** (Sign out) on the old one to free its slot. If you no longer have the old computer (you reinstalled it or replaced it), see "Manage your devices" below.

### Manage your devices

1. In the account area, click **我的设备** (My devices). The list shows the devices signed in to your account, when each was last used, and how many slots are used, for example **已用 2/2** (2 of 2 used). This Mac is marked **本机** (This device).
2. To free a slot, click **移除** (Remove) next to the device you no longer use, then **确认移除** (Confirm). That device is signed out at once and must sign in again to be used.
3. Click **刷新** to refresh the list. To remove this Mac, click **退出登录** (Sign out) below the list.
4. When every slot is used, you can also just sign in on the new device: Segue removes the device that went unused the longest.

## 3. Connect and pick an exit

1. Once signed in, click **连接** (Connect) in the middle of the pond. This is the main switch. Segue downloads your configuration on the first connection. To cancel, click **取消** and wait for the service to confirm.
2. The title shows **正在连接…** (connecting), then **已保护连接** (protected). AI traffic only goes through Segue. Other traffic uses smart routing.
3. Click **节点** (Node) to open the list. It closes when the switch succeeds.
   - **自动优选** (Auto): Segue picks an exit for you. This is the right choice for most people.
   - Or click a specific exit. The number in milliseconds is its smoothed control-channel round trip.
   - The list appears once you are connected. Before that it says the list loads after connecting.
4. Click **断开** (Disconnect) to turn protection off. Once the title reads **保护已关闭**, all traffic goes direct and the AI lock is released.

Read the title to check protection. Clicking a fish never changes the connection. Turn on Reduce Motion in macOS to keep the pond still.

**连接详情** (Connection details) shows the last local rule and current node snapshot. It cannot verify the exit an AI service sees. It uses the menu’s existing two-second refresh without probing. Missing measurements show **暂无数据** (No data).

- Smoothed round trip measures the control channel, not AI response time. Replay is the share of bytes resent on another transport. Older observations gradually lose weight.
- An interruption means a transport was abandoned with work outstanding. Interruptions, fallbacks and recoveries count from kernel startup per node. Past events do not imply a current fault. The transport shown is for new connections.

**States you may see:**

| Panel title | Meaning | What to do |
| --- | --- | --- |
| 已保护连接 (protected) | Everything works | Nothing |
| 隧道重连中 (reconnecting) | Your network changed or the exit is briefly unavailable. AI sites don't open for now; everything else works | Wait. If it doesn't recover, click **重新连接** (Reconnect) |
| 内核服务异常 (connection engine failed) | The connection engine did not start | Click **重新连接** (Reconnect). If that fails, export diagnostics and report it |
| AI 保护未完全生效 (incomplete protection) | Some rules didn't take effect | Pause AI use, export diagnostics and report it. Use **急救恢复网络** (Restore network) if needed |
| 未安装保护服务 / 保护服务版本不匹配 / 保护服务拒绝连接 (service missing, wrong version, or refused) | The background protection service is missing, out of date, or doesn't accept this copy of the app | Click **安装保护服务** (Install) or **修复保护服务** (Repair) as offered, or install the latest Segue |

**退出图标** (Quit icon), at the bottom right of the panel, only removes the menu bar icon. **It does not release the AI lock**: AI sites stay blocked and everything else works. To switch Segue off completely, turn off the main switch first, then quit.

## 4. A broken local proxy or DNS

If a local proxy or DNS setting points at a port nothing listens on, every app goes offline. This happens when a proxy app quits without undoing its settings. The panel names the port and offers **关闭失效代理/DNS** (Turn off broken proxy/DNS). You decide whether to press it. Segue never touches the settings of a proxy app that is running, such as Clash Verge.

If another VPN or proxy app is taking over the network (for example Clash Verge in TUN or system-proxy mode), the panel names the program and what it holds in red, such as "Clash Verge 正在接管网络" (Clash Verge is taking over the network), and says what to do: quit or pause it, or turn off its TUN or system-proxy mode, then connect Segue again.

## 5. Update Segue

Segue checks for a new version each time it starts and every 6 hours after that. It never updates on its own: you always click the button.

1. When a new version is out, the panel shows "Segue <version> 可以更新了。" (Segue <version> is ready to update).
2. Click **更新并重启** (Update and restart). Segue already downloaded the new version in the background and checked its signature when it found it, so this takes seconds: the button changes to **正在更新…** (Updating…) while Segue replaces Segue.app in Applications and reopens itself. If the background download failed, nothing is shown; the click downloads it again.
3. After it reopens, Segue moves the background protection service to the new version too. Your connection and the main switch stay as they were, and you stay signed in.

If the notice changes to the warning-colored "当前版本已停止支持，请更新到 Segue <version>。" (This version is no longer supported), your version is too old. Click **更新并重启** soon.

If an update fails, the notice says why, and the version you have keeps working:

- **没有权限替换 Segue.app，请从 DMG 手动安装新版本。** (No permission to replace Segue.app; install the new version from the DMG): your account can't change the Applications folder. Download the latest DMG from the download page in section 1 and drag Segue into Applications over the old one, as in section 1.
- **下载的更新未通过校验，已丢弃，当前版本未改动。** (The download failed verification and was discarded) or **下载更新失败，请稍后重试。** (Download failed, try again later): try again later. If it keeps failing, export diagnostics and report it.

**[PENDING: Developer ID signing and notarization, production cloud address]** In-app updates come from the Segue cloud and only accept builds signed by Segue. Until both are in place, test builds may never show an update notice; install new versions by hand as in section 1.

## 6. Export diagnostics and report a bug

1. Open the Segue panel and expand **设置与诊断** (Settings and diagnostics) at the bottom.
2. Click **导出诊断包** (Export diagnostics), choose a folder such as Desktop, and click **Export**.
3. The panel says "诊断包已导出。" (Diagnostics exported) and the folder now holds `segue-diagnostics-<date-time>.zip`.

The zip holds Segue's status, recent checks, its background services' logs and their last-failure records. Your home folder path, sign-in credentials and tunnel addresses are removed, and nothing is uploaded automatically.

Send the zip to **[PENDING: feedback channel]** with:

- what happened and what you were doing;
- roughly when;
- the panel's title and any red message (a screenshot is best).

### Automatic error reports

Segue sends error reports to us automatically, so we can find and fix problems without waiting for your report. It sends only while you are signed in. When it cannot reach us it keeps up to 500 reports on this Mac and sends them later; it never slows or interrupts protection.

What it sends:

- error and refusal codes (such as `intent_write_failed`), the codes of kernel and background-service failures, and for a crash the process name and exception type;
- the result of updates, installs, repairs and uninstalls, and the step that failed;
- reconnects, watchdog events and how long connecting took;
- every 30 minutes: whether you are protected, whether the AI lock holds, the app, protection service and kernel builds, and the macOS version.

What it never sends: the sites you visit, URLs, DNS queries, traffic, your or the exit's IP addresses, your email, file paths or raw logs. The cloud keeps reports for 30 days.

To turn it off, expand **设置与诊断** (Settings and diagnostics) at the bottom and switch off **自动发送错误报告** (Send error reports automatically). Reports still waiting on this Mac are deleted too.

## 7. If your network breaks

Try these in order and stop when one works:

1. **Turn off the main switch.** Everything goes direct and the AI lock is released.
2. **Network rescue.** Expand **设置与诊断** and click **网络急救** (Network rescue), or click **急救恢复网络** (Restore network) below the warning. Then click **确认恢复网络** (Confirm). This disconnects the tunnel, releases the AI lock, and removes the rules Segue wrote into the system. It works even when the background protection service is stuck, because a separate recovery service carries it out.
3. **Clean up from Terminal.** If Segue won't open, or Network rescue fails, open Terminal, run this line and enter your Mac password:

   ```sh copy Copy Cleanup Command
   sudo "/Applications/Segue.app/Contents/Resources/install-helper.sh" --uninstall
   ```

   It stops Segue's background services and removes every network rule Segue wrote, and only those, so other apps' settings are untouched. Your network should come back right away, with no restart. It also clears the AI lock's on/off record. To keep testing, install the protection service again as in section 1, then turn the main switch back on.

Remember: while Segue is on but the tunnel is down, **AI sites don't open and other sites do.** That is the protection working, not a fault. You only need these steps when ordinary sites fail too.

## 8. Uninstall

1. Click **退出登录** (Sign out) in the panel. This removes the Mac from your account and frees a device slot.
2. Turn off the main switch.
3. Open Terminal and run:

   ```sh copy Copy Uninstall Command
   sudo "/Applications/Segue.app/Contents/Resources/install-helper.sh" --uninstall
   ```

4. Click **退出图标** (Quit icon) → **确认退出** (Confirm quit) at the bottom right of the panel, then drag Segue from Applications to the Trash.
5. Step 3 already turned off Segue's background installer service. If Segue is still switched on in **System Settings → General → Login Items & Extensions**, turn it off.
6. Optional, to remove everything:
   - `~/Library/Application Support/Segue` (your configuration)
   - `/Library/Application Support/Segue` and `/Library/Logs/Segue` (service state and logs; needs an administrator)

Step 3 clears the AI lock's on/off record, so after a reinstall the AI lock starts off. Turn the main switch on when you want it.

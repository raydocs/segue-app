// Renders the `View` the Rust side derives from the service read-back. The
// page keeps no state of its own besides the quit confirmation.
"use strict";

const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);
const POLL_VISIBLE_MS = 2000;
const POLL_HIDDEN_MS = 10000;

let current = null;
let quitArmed = false;
let devicesOpen = false;
let pendingRemoval = null;

function setText(id, text) {
  const el = $(id);
  el.textContent = text ?? "";
  el.hidden = !text;
}

function render(view) {
  current = view;
  document.body.dataset.phase = view.phase;
  $("chip").textContent = view.chip;
  $("title").textContent = view.title;
  $("subtitle").textContent = view.subtitle;

  const sw = $("switch");
  sw.setAttribute("aria-checked", String(view.switch_on));
  sw.classList.toggle("on", view.switch_on);
  sw.disabled = view.switch_disabled;

  $("ai-badge").textContent = view.ai_badge;
  $("ai-detail").textContent = view.ai_detail;
  $("ordinary-badge").textContent = view.ordinary_badge;
  $("ordinary-detail").textContent = view.ordinary_detail;
  $("exit").textContent = view.exit;
  renderExits(view);
  renderAccount(view.account);

  const alert = view.alert;
  $("alert").hidden = !alert;
  if (alert) {
    $("alert").classList.toggle("danger", alert.danger);
    setText("alert-notice", alert.notice);
    setText("alert-warning", alert.warning);
    setText("alert-error", alert.error);
    setText("alert-reason", alert.error ? null : alert.reason);
    setText("alert-detail", alert.detail);
    $("reconnect").hidden = !alert.offer_reconnect;
    $("recheck").hidden = !alert.offer_recheck;
    $("alert-export").hidden = !alert.offer_export;
    $("alert-restore").hidden = !alert.offer_restore;
    for (const id of ["reconnect", "recheck", "alert-export", "alert-restore"]) {
      $(id).disabled = view.busy;
    }
  }

  const mig = view.migration;
  $("migration").hidden = !mig;
  if (mig) {
    setText("mig-update", mig.update_in_flight);
    $("mig-proxy-row").hidden = !mig.dead_proxy;
    $("mig-proxy").textContent = mig.dead_proxy ?? "";
    $("clear-proxy").hidden = !mig.offer_clear_proxy;
    $("mig-tono-row").hidden = !mig.tono_prompt;
    $("mig-tono").textContent = mig.tono_prompt ?? "";
    $("uninstall-tono").hidden = !mig.offer_uninstall_tono;
    for (const id of ["clear-proxy", "uninstall-tono"]) $(id).disabled = view.busy;
  }

  // A newer build from the release feed; it installs only on this click.
  const update = view.update;
  $("update").hidden = !update;
  if (update) {
    $("update").classList.toggle("forced", update.forced);
    $("update-title").textContent = update.forced
      ? `当前版本已停止支持，请更新到 Segue ${update.version}。`
      : `Segue ${update.version} 可以更新了。`;
    setText("update-error", update.error);
    $("update-install").textContent = update.installing ? "正在更新…" : "更新并重启";
    $("update-install").disabled = update.installing || view.busy;
  }

  $("confirm").hidden = !view.restore_confirm;
  for (const id of ["confirm-restore", "cancel-restore"]) $(id).disabled = view.busy;
  $("export-diag").disabled = view.export_disabled;
  $("restore").disabled = view.restore_disabled;

  const health = $("health");
  health.replaceChildren(
    ...view.health.map((row) => {
      const line = document.createElement("div");
      line.className = "health-row";
      const label = document.createElement("span");
      label.textContent = row.label;
      const value = document.createElement("b");
      value.textContent = row.value;
      value.className = row.tone;
      line.append(label, value);
      return line;
    }),
  );

  $("footer").textContent = view.footer;
  renderQuit();
}

function exitButton(view, id, title, tag) {
  const button = document.createElement("button");
  button.className = "exit-option";
  button.setAttribute("role", "radio");
  button.setAttribute("aria-checked", String(view.exit_choice === id));
  button.disabled = !view.exit_switchable;
  const name = document.createElement("span");
  name.textContent = title;
  button.append(name);
  if (tag) {
    const label = document.createElement("span");
    label.className = "tag";
    label.textContent = tag;
    button.append(label);
  }
  button.addEventListener("click", () => {
    if (view.exit_switchable && current.exit_choice !== id) {
      invoke("select_exit", { exit: id }).then(render);
    }
  });
  return button;
}

// The picker: `auto` first, then the kernel's exits, as on the Mac.
function renderExits(view) {
  $("exit-list").replaceChildren(
    exitButton(view, "auto", "自动优选", "推荐"),
    ...view.exits.map((name) => exitButton(view, name, name, null)),
  );
  $("exit-hint").textContent = view.exits.length
    ? view.exit_switchable
      ? ""
      : "连接后可切换出口"
    : "连接内核后将自动载入可用出口列表";
}

function renderAccount(account) {
  $("account").hidden = !account.configured;
  if (!account.configured) return;
  const signedIn = account.signed_in;
  $("account-signed-in").hidden = !signedIn;
  $("account-email-form").hidden = signedIn || account.awaiting_code;
  $("account-code-form").hidden = signedIn || !account.awaiting_code;
  $("account-email").textContent = account.email ?? "";
  const plan = { plan_expired: "套餐已过期", quota_exhausted: "配额已用尽" }[account.entitlement];
  $("account-plan").textContent = signedIn ? (plan ?? account.plan ?? "") : "未登录";
  $("account-sync").textContent =
    account.policy_version != null
      ? `节点目录 v${account.catalog_revision} · 策略 v${account.policy_version}`
      : "尚未同步配置";
  if (!signedIn) {
    devicesOpen = false;
    pendingRemoval = null;
  }
  renderDevices(account);
  setText("account-status", account.status);
  setText("account-error", account.error);
  for (const el of document.querySelectorAll("#account button, #account input")) {
    el.disabled = account.working || (signedIn && current.busy);
  }
}

const PLATFORM_NAMES = { windows: "Windows", macos: "Mac" };

function lastUsed(seconds) {
  const mins = Math.max(0, Math.floor((Date.now() / 1000 - seconds) / 60));
  if (mins < 1) return "刚刚";
  if (mins < 60) return `${mins} 分钟前`;
  if (mins < 60 * 24) return `${Math.floor(mins / 60)} 小时前`;
  return `${Math.floor(mins / 60 / 24)} 天前`;
}

function textSpan(className, text) {
  const span = document.createElement("span");
  span.className = className;
  span.textContent = text;
  return span;
}

function deviceRow(device) {
  const row = document.createElement("div");
  row.className = "device-row";
  const info = document.createElement("div");
  info.className = "device-info";
  const name = document.createElement("div");
  name.className = "device-name";
  name.append(textSpan("", device.name));
  if (device.current) name.append(textSpan("tag", "本机"));
  const platform = PLATFORM_NAMES[device.platform] ?? device.platform;
  const detail = device.current
    ? `${platform} · 正在使用`
    : device.last_seen_at != null
      ? `${platform} · 最近使用 ${lastUsed(device.last_seen_at)}`
      : platform;
  info.append(name, textSpan("device-detail", detail));
  row.append(info);
  if (!device.current) {
    const buttons = document.createElement("div");
    buttons.className = "device-actions";
    if (pendingRemoval === device.id) {
      const cancel = document.createElement("button");
      cancel.className = "link";
      cancel.textContent = "取消";
      cancel.addEventListener("click", () => {
        pendingRemoval = null;
        renderDevices(current.account);
      });
      const confirm = document.createElement("button");
      confirm.className = "link danger strong";
      confirm.textContent = "确认移除";
      confirm.addEventListener("click", () => {
        pendingRemoval = null;
        invoke("device_remove", { id: device.id }).then(render);
      });
      buttons.append(cancel, confirm);
    } else {
      const remove = document.createElement("button");
      remove.className = "link danger";
      remove.textContent = "移除";
      remove.addEventListener("click", () => {
        pendingRemoval = device.id;
        renderDevices(current.account);
      });
      buttons.append(remove);
    }
    row.append(buttons);
  }
  return row;
}

// The device list: shown while `devicesOpen`, filled by `devices_load`.
function renderDevices(account) {
  $("account-devices-toggle").textContent = devicesOpen ? "收起设备" : "我的设备";
  $("devices").hidden = !devicesOpen;
  if (!devicesOpen) return;
  const devices = account.devices;
  const limit = account.device_limit;
  const full = devices != null && limit != null && devices.length >= limit;
  $("devices-count").textContent = devices != null && limit != null ? `已用 ${devices.length}/${limit}` : "";
  $("devices-count").classList.toggle("full", full);
  // The 2-second poll re-renders; rebuild rows only when they change so a
  // click in progress lands on the same button.
  const key = JSON.stringify([devices, pendingRemoval, Math.floor(Date.now() / 60000)]);
  if ($("devices-list").dataset.key !== key) {
    $("devices-list").dataset.key = key;
    $("devices-list").replaceChildren(...(devices ?? []).map(deviceRow));
  }
  $("devices-note").textContent =
    devices == null
      ? account.working
        ? "正在读取设备…"
        : ""
      : full
        ? "名额已满。移除一台设备，或直接在新设备登录：会自动移除最久没用的那台。"
        : "移除后，那台设备会退出登录，再用需要重新登录。";
  for (const el of document.querySelectorAll("#devices button")) el.disabled = account.working;
}

$("account-email-form").addEventListener("submit", (event) => {
  event.preventDefault();
  invoke("sign_in_start", { email: $("account-email-input").value }).then(render);
});
$("account-code-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const code = $("account-code-input").value;
  $("account-code-input").value = "";
  invoke("sign_in_verify", { code }).then(render);
});
$("account-cancel").addEventListener("click", () => run("sign_in_cancel"));
$("account-sync-now").addEventListener("click", () => run("sync"));
$("account-sign-out").addEventListener("click", () => run("sign_out"));
$("account-devices-toggle").addEventListener("click", () => {
  devicesOpen = !devicesOpen;
  pendingRemoval = null;
  if (devicesOpen) {
    renderDevices(current.account);
    run("devices_load");
  } else {
    renderDevices(current.account);
  }
});

function renderQuit() {
  $("quit").textContent = quitArmed ? "确认退出" : "退出托盘图标";
  $("quit").classList.toggle("armed", quitArmed);
  $("quit-notice").hidden = !quitArmed;
  if (current) {
    $("quit-notice").classList.toggle("warn", current.switch_on);
    $("quit-text").textContent = current.switch_on
      ? "退出托盘图标不会解除 AI 保护锁，如需彻底关闭请先拨动上方总开关。"
      : "确认退出托盘图标？随时可从开始菜单重新打开 Segue。";
  }
}

async function run(command) {
  render(await invoke(command));
}

$("switch").addEventListener("click", () => {
  if (!current || current.switch_disabled) return;
  run(current.switch_on ? "disconnect" : "connect");
});
$("reconnect").addEventListener("click", () => run("connect"));
$("recheck").addEventListener("click", () => run("refresh"));
$("alert-export").addEventListener("click", () => run("export_diagnostics"));
$("export-diag").addEventListener("click", () => run("export_diagnostics"));
$("alert-restore").addEventListener("click", () => run("request_restore"));
$("restore").addEventListener("click", () => run("request_restore"));
$("confirm-restore").addEventListener("click", () => run("confirm_restore"));
$("cancel-restore").addEventListener("click", () => run("cancel_restore"));
$("clear-proxy").addEventListener("click", () => run("clear_dead_proxy"));
$("uninstall-tono").addEventListener("click", () => run("uninstall_tono"));
$("update-install").addEventListener("click", () => run("install_update"));
$("quit").addEventListener("click", () => {
  if (quitArmed) {
    invoke("quit");
  } else {
    quitArmed = true;
    renderQuit();
  }
});
$("quit-cancel").addEventListener("click", () => {
  quitArmed = false;
  renderQuit();
});

async function poll() {
  try {
    render(await invoke("refresh"));
  } finally {
    setTimeout(poll, document.hidden ? POLL_HIDDEN_MS : POLL_VISIBLE_MS);
  }
}

document.addEventListener("visibilitychange", () => {
  if (!document.hidden) run("refresh");
});

$("telemetry-toggle").addEventListener("change", (event) => {
  invoke("set_telemetry", { on: event.target.checked }).then((on) => {
    $("telemetry-toggle").checked = on;
  });
});
invoke("telemetry_enabled").then((on) => {
  $("telemetry-toggle").checked = on;
});

invoke("view").then(render);
poll();

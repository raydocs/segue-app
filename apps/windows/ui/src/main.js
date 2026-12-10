// Renders the `View` the Rust side derives from the service read-back. The
// page keeps no state of its own besides the quit confirmation.
"use strict";

const invoke = window.__TAURI__.core.invoke;
const $ = (id) => document.getElementById(id);
const POLL_VISIBLE_MS = 2000;
const POLL_HIDDEN_MS = 10000;

let current = null;
let quitArmed = false;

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
    $("alert-restore").hidden = !alert.offer_restore;
    for (const id of ["reconnect", "recheck", "alert-restore"]) $(id).disabled = view.busy;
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

  $("confirm").hidden = !view.restore_confirm;
  for (const id of ["confirm-restore", "cancel-restore"]) $(id).disabled = view.busy;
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
$("alert-restore").addEventListener("click", () => run("request_restore"));
$("restore").addEventListener("click", () => run("request_restore"));
$("confirm-restore").addEventListener("click", () => run("confirm_restore"));
$("cancel-restore").addEventListener("click", () => run("cancel_restore"));
$("clear-proxy").addEventListener("click", () => run("clear_dead_proxy"));
$("uninstall-tono").addEventListener("click", () => run("uninstall_tono"));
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

invoke("view").then(render);
poll();

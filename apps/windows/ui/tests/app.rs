//! The window over the fixture stand-in (`SEGUE_FAKE_PIPE=off`), headless.
//! The core is one per process, so the flows run in one test, in order.

use std::time::Duration;

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn the_window_drives_the_core() -> Result<(), String> {
    // SAFETY: set before anything reads the environment in this process.
    unsafe { std::env::set_var("SEGUE_FAKE_PIPE", "off") };
    let mut app = Headless::start(EngineConfig::new(Root::of::<segue_windows_ui::App>())).unwrap();
    app.wait_for("保护已关闭")?;

    // The tools drawer holds the export button UI Automation presses.
    assert!(!app.shows("导出诊断包"));
    app.press("label:设置与诊断")?;
    app.wait_for("导出诊断包")?;
    app.wait_for("自动发送错误报告")?;

    // Restore asks first, and cancelling changes nothing.
    app.press("网络急救")?;
    app.wait_for("确认恢复网络")?;
    app.press("取消")?;
    app.wait_for_gone("确认恢复网络", Duration::from_secs(2))?;

    // Cancelling an arm before its first connected read-back must not
    // briefly advertise success, or strand the switch in its busy state.
    app.press("label:设置与诊断")?;
    app.press("label:AI 保护总开关")?;
    app.wait_for("正在建立隧道")?;
    app.wait_for("取消")?;
    assert!(!app.shows("AI 保护已开启"));
    app.press("label:AI 保护总开关")?;
    app.wait_for("保护已关闭")?;
    app.wait_for("连接")?;

    // Releasing a held Cancel after confirmation must not press Disconnect.
    app.press("label:AI 保护总开关")?;
    app.wait_for("正在建立隧道")?;
    app.drag_and_hold(
        "label:AI 保护总开关",
        Default::default(),
        Default::default(),
    )?;
    app.wait_for_within("AI 保护已开启", Duration::from_secs(5))?;
    app.drop_held()?;
    app.wait_for("断开")?;
    assert!(!app.shows("字节重放"));
    app.press("label:连接详情")?;
    app.wait_for("42 ms")?;
    app.wait_for("备用线路")?;
    assert!(!app.shows("42 ms / 1.2%"));
    app.press("label:设置与诊断")?;
    app.wait_for("本机隧道规则已生效")?;
    app.wait_for("42 ms / 1.2%")?;
    app.wait_for("HY2 · 备用线路")?;
    app.wait_for("1 / 0 次")?;
    app.press("label:设置与诊断")?;

    // Only collapse the picker after the service reports the selected exit.
    app.press("label:节点 纽约")?;
    app.wait_for("推荐")?;
    app.press("label:洛杉矶")?;
    app.wait_for("AI 经 洛杉矶 · 其他流量智能分流")?;
    app.wait_for_gone("推荐", Duration::from_secs(2))?;
    app.wait_for("延迟")?;
    app.wait_for("暂无数据")?;
    assert!(!app.shows("42 ms"));
    assert!(!app.shows("42 ms / 1.2%"));
    app.press("label:连接详情")?;
    app.wait_for_gone("当前节点", Duration::from_secs(2))?;

    // Quitting the tray icon asks first, and says protection stays.
    app.press("退出托盘图标")?;
    app.wait_for("退出图标不会断开连接或解除 AI 保护。")?;
    app.press("取消")?;
    app.wait_for_gone("确认退出", Duration::from_secs(2))?;
    app.press("label:AI 保护总开关")?;
    app.wait_for("保护已关闭")?;
    assert!(!app.shows("AI 保护已开启"));
    Ok(())
}

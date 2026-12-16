use std::time::Duration;

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn reconnect_finishes_after_the_failure_actions_disappear() -> Result<(), String> {
    // SAFETY: this test owns the process and sets the fixture before startup.
    unsafe { std::env::set_var("SEGUE_FAKE_PIPE", "kernel_failed") };
    let mut app = Headless::start(EngineConfig::new(Root::of::<segue_windows_ui::App>())).unwrap();
    app.wait_for("内核服务异常")?;
    app.press("急救恢复网络")?;
    app.wait_for("恢复后将断开保护，AI 流量可能直连。")?;
    app.wait_for("确认恢复网络")?;
    app.press("取消")?;
    app.wait_for("重新连接")?;
    app.press("重新连接")?;
    app.wait_for("正在建立隧道")?;
    assert!(!app.shows("急救恢复网络"));
    app.wait_for_within("AI 保护已开启", Duration::from_secs(5))?;
    app.wait_for("断开")
}

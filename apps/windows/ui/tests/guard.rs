use std::time::Duration;

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn retry_keeps_protection_on_and_removes_both_guard_actions() -> Result<(), String> {
    // SAFETY: this test owns the process and sets the fixture before startup.
    unsafe { std::env::set_var("SEGUE_FAKE_PIPE", "guard") };
    let mut app = Headless::start(EngineConfig::new(Root::of::<segue_windows_ui::App>())).unwrap();
    app.wait_for("AI 访问已暂停")?;
    app.wait_for("停止重试")?;
    app.press("立即重试")?;
    app.wait_for_within("AI 保护已开启", Duration::from_secs(5))?;
    assert!(!app.shows("停止重试") && !app.shows("立即重试"));
    app.wait_for("断开")
}

//! Clash Verge's strict route blocks Segue's DNS (#106): the window must
//! not read as plain connected. Its own binary: the core is one per process.

use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn a_dns_block_shows_in_the_window() -> Result<(), String> {
    // SAFETY: set before anything reads the environment in this process.
    unsafe { std::env::set_var("SEGUE_FAKE_PIPE", "connected,clash_strict") };
    let mut app = Headless::start(EngineConfig::new(Root::of::<segue_windows_ui::App>())).unwrap();
    app.wait_for("AI 保护未确认")?;
    app.wait_for("需要处理")?;
    app.press("重新检测")?;
    app.wait_for("断开")?;
    assert!(!app.shows("AI 保护已生效"));
    let texts = app.screen().texts();
    assert!(texts.iter().any(|t| t.contains("AI 域名")), "{texts:?}");
    assert!(
        !texts.iter().any(|t| t.contains("Clash")
            || t.contains("Meta")
            || t.contains("关闭")
            || t.contains("DNS 过滤")),
        "{texts:?}"
    );
    app.press("label:连接详情")?;
    app.wait_for("DNS 解析可能受限")?;
    Ok(())
}

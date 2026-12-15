use nsh_engine::{EngineConfig, Root};
use nsh_testing::Headless;

#[test]
fn recheck_does_not_arm_or_stack_an_error_over_the_route_warning() -> Result<(), String> {
    // SAFETY: this test owns the process and sets the fixture before startup.
    unsafe { std::env::set_var("SEGUE_FAKE_PIPE", "refuse:tun_default") };
    let mut app = Headless::start(EngineConfig::new(Root::of::<segue_windows_ui::App>())).unwrap();
    app.wait_for("默认路由冲突，AI 保护未开启")?;
    for _ in 0..2 {
        let texts = app.screen().texts();
        assert_eq!(
            texts.iter().filter(|&&t| t == "重新检测").count(),
            1,
            "{texts:?}"
        );
        assert!(
            !texts.iter().any(|&t| t == "连接"
                || t.contains("Tailscale")
                || t.contains("已生效")
                || t.contains("未启动新隧道")),
            "{texts:?}"
        );
        app.press("重新检测")?;
        app.wait_for("仍有默认路由冲突，AI 保护未开启")?;
    }
    app.press("label:连接详情")?;
    app.wait_for("默认路由经过虚拟网卡：Tailscale")
}

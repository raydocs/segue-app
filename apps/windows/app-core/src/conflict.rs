//! What the window says about other VPNs and proxies in Segue's way. The
//! service reports WFP blocks, takeover routes, foreign NRPT rules and DNS
//! overrides (`segue_helper::conflict`); this app adds the logged-in user's
//! own proxy settings (`loopback_proxy`). One Chinese line per conflict,
//! naming the program where the machine said who it is, and what to turn
//! off. Segue never changes the other program's settings.

pub use segue_helper::conflict::{
    Conflict, DNS_BLOCK, DNS_OVERRIDE, NRPT_RULE, PAC_PROXY, SYSTEM_PROXY, TUN_ROUTE, WFP_BLOCK,
};

const SOMEONE: &str = "另一个 VPN 或代理程序";

pub fn line(conflict: &Conflict) -> String {
    let who = conflict.owner.as_deref().unwrap_or(SOMEONE);
    let what = &conflict.detail;
    match conflict.kind.as_str() {
        TUN_ROUTE => format!(
            "{who} 正在接管网络（虚拟网卡 {what} 占用了默认路由）。请退出或暂停它，或关闭它的 TUN／虚拟网卡模式，然后再连接 Segue。"
        ),
        WFP_BLOCK => format!(
            "{who} 正在接管网络（防火墙中有 {what}，会拦下 Segue 的隧道）。请退出或暂停它，或关闭它的“断网保护／Kill Switch”，然后再连接 Segue。"
        ),
        DNS_BLOCK => format!(
            "{who} 拦截了 DNS（防火墙中有 {what}），Segue 连上后 AI 域名也无法解析。请关闭 {who} 的“严格路由”（Strict Route），或退出它，然后重新连接 Segue。"
        ),
        SYSTEM_PROXY => format!(
            "{who} 正在接管网络（系统代理 {what}）。请关闭它的“系统代理”模式或退出它。"
        ),
        PAC_PROXY => format!(
            "{who} 正在接管网络（自动代理 PAC {what}）。请关闭它的“系统代理”模式或退出它。"
        ),
        DNS_OVERRIDE => format!(
            "{who} 改写了系统 DNS（{what}）。请关闭它的 DNS 接管或 TUN 模式，或退出它。"
        ),
        NRPT_RULE => format!(
            "{who} 为 {what} 写入了 DNS 规则（NRPT），Segue 无法启用 AI 锁。请退出它或关闭它的 DNS 接管，然后重新连接。"
        ),
        _ => format!("{who} 正在接管网络。请退出或暂停它，然后再连接 Segue。"),
    }
}

/// At most four distinct lines, or `None` when nothing is in the way.
pub fn description(conflicts: &[Conflict]) -> Option<String> {
    let mut lines: Vec<String> = Vec::new();
    for conflict in conflicts {
        let text = line(conflict);
        if !lines.contains(&text) {
            lines.push(text);
        }
    }
    (!lines.is_empty()).then(|| lines.into_iter().take(4).collect::<Vec<_>>().join("\n"))
}

/// Another program stops AI names from resolving even while connected.
pub fn blocks_dns(conflicts: &[Conflict]) -> bool {
    conflicts.iter().any(|c| c.kind == DNS_BLOCK)
}

/// The reason for a service code another program causes, or `None` for
/// Segue's own codes.
pub fn failure_reason(code: &str, conflicts: &[Conflict]) -> Option<String> {
    let head = code.split(' ').next().unwrap_or(code);
    if head != "nrpt_rule_foreign" {
        return None;
    }
    let rules: Vec<Conflict> = conflicts
        .iter()
        .filter(|c| c.kind == NRPT_RULE)
        .cloned()
        .collect();
    Some(description(&rules).unwrap_or_else(|| {
        format!("另一个程序已为 AI 域名写入 DNS 规则（NRPT），Segue 无法启用 AI 锁。请退出其他 VPN 或代理程序，或关闭它的 DNS 接管，然后重新连接。（{head}）")
    }))
}

/// The telemetry code for a conflict kind. Only the kind leaves the machine.
pub fn telemetry_code(conflict: &Conflict) -> String {
    format!("conflict_{}", conflict.kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn named_and_unnamed_owners_and_the_foreign_rule_reason() {
        let tun = Conflict::new(TUN_ROUTE, Some("Clash Verge".into()), "Mihomo");
        let wfp = Conflict::new(WFP_BLOCK, None, "3 条拦截规则");
        assert_eq!(
            description(&[tun.clone(), tun.clone(), wfp]).unwrap(),
            "Clash Verge 正在接管网络（虚拟网卡 Mihomo 占用了默认路由）。请退出或暂停它，或关闭它的 TUN／虚拟网卡模式，然后再连接 Segue。\n\
             另一个 VPN 或代理程序 正在接管网络（防火墙中有 3 条拦截规则，会拦下 Segue 的隧道）。请退出或暂停它，或关闭它的“断网保护／Kill Switch”，然后再连接 Segue。"
        );
        assert_eq!(description(&[]), None);
        let rule = Conflict::new(NRPT_RULE, None, "openai.com");
        assert_eq!(
            failure_reason("nrpt_rule_foreign", &[tun.clone(), rule]).unwrap(),
            "另一个 VPN 或代理程序 为 openai.com 写入了 DNS 规则（NRPT），Segue 无法启用 AI 锁。请退出它或关闭它的 DNS 接管，然后重新连接。"
        );
        assert!(failure_reason("nrpt_rule_foreign", &[])
            .unwrap()
            .ends_with("（nrpt_rule_foreign）"));
        assert_eq!(failure_reason("guard_port_taken", &[tun]), None);
    }
}

//! What the window says about other VPNs and proxies in Segue's way. The
//! service reports WFP blocks, takeover routes, foreign NRPT rules and DNS
//! overrides (`segue_helper::conflict`); this app adds the logged-in user's
//! own proxy settings (`loopback_proxy`). Adapter labels and process names
//! do not prove which program controls a flow.

pub use segue_helper::conflict::{
    Conflict, DNS_BLOCK, DNS_OVERRIDE, NRPT_RULE, PAC_PROXY, SYSTEM_PROXY, TUN_DEFAULT, TUN_ROUTE,
    WFP_BLOCK,
};

pub fn line(conflict: &Conflict) -> String {
    let what = &conflict.detail;
    match conflict.kind.as_str() {
        TUN_DEFAULT => format!("默认路由经过虚拟网卡：{what}"),
        TUN_ROUTE => format!("大范围路由所在网卡：{what}"),
        WFP_BLOCK => format!("防火墙：{what}"),
        DNS_BLOCK => format!("DNS 过滤：{what}"),
        SYSTEM_PROXY => format!("系统代理：{what}"),
        PAC_PROXY => format!("自动代理 PAC：{what}"),
        DNS_OVERRIDE => format!("本机 DNS 设置：{what}"),
        NRPT_RULE => format!("AI 域名已有 DNS 规则（NRPT）：{what}"),
        _ => "检测到其他网络规则。".into(),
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
        format!("已有 DNS 规则（NRPT）可能影响 AI 保护。请联系网络管理员。（{head}）")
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
    fn details_report_observations_without_attributing_them_to_an_app() {
        let tun = Conflict::new(TUN_ROUTE, Some("Clash Verge".into()), "Mihomo");
        let wfp = Conflict::new(WFP_BLOCK, None, "3 条拦截规则");
        assert_eq!(
            description(&[tun.clone(), tun.clone(), wfp]).unwrap(),
            "大范围路由所在网卡：Mihomo\n防火墙：3 条拦截规则"
        );
        assert_eq!(description(&[]), None);
        let rule = Conflict::new(NRPT_RULE, None, "openai.com");
        assert_eq!(
            failure_reason("nrpt_rule_foreign", &[tun.clone(), rule]).unwrap(),
            "AI 域名已有 DNS 规则（NRPT）：openai.com"
        );
        assert!(failure_reason("nrpt_rule_foreign", &[])
            .unwrap()
            .ends_with("（nrpt_rule_foreign）"));
        assert_eq!(failure_reason("guard_port_taken", &[tun]), None);
    }
}

//! Rule 9: a direct rule must never cover an AI destination.
//!
//! The kernel verifies the rule table. This module reads only the `direct`
//! rules, tolerantly (anything it cannot read is left to the kernel), and
//! compares them with the AI names and prefixes: the kernel's built-in list
//! plus the bundle's own `ai_domains` and `ai_cidrs`. A domain rule covers a
//! name when it is equal to, a parent of, or a child of it. A keyword covers a
//! name that contains it. A prefix rule covers a prefix it overlaps, wider or
//! narrower.

use std::net::IpAddr;
use std::str::FromStr;

use serde_json::Value;

/// Mirror of `segue-kernel/data/ai-lock.txt` suffixes (segue-core). A test
/// compares it with the copy the macOS tests carry.
pub(crate) const BUILT_IN_SUFFIXES: &[&str] = &[
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "anthropic.ai",
    "claude.app",
    "claude.site",
    "clau.de",
    "claudestudio.com",
    "claudemcpclient.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "o33249.ingest.us.sentry.io",
    "cursor.sh",
    "cursor.com",
    "cursor-cdn.com",
    "cursorapi.com",
    "cursorvm.com",
    "anysphere-binaries.s3.us-east-1.amazonaws.com",
    "agent-stores.s3.us-east-1.amazonaws.com",
    "agent-stores.s3.amazonaws.com",
    "cursor.blob.core.windows.net",
    "accounts.spacex.ai",
    "spacexsi.com",
    "x.ai",
    "grok.com",
    "grokusercontent.com",
    "grokipedia.com",
    "grok.x.com",
    "perplexity.ai",
    "perplexity.com",
    "pplx.ai",
    "dashscope-intl.aliyuncs.com",
    "dashscope-us.aliyuncs.com",
    "maas.aliyuncs.com",
    "githubcopilot.com",
    "copilot-proxy.githubusercontent.com",
    "origin-tracker.githubusercontent.com",
    "copilot-telemetry.githubusercontent.com",
    "copilot-reports.github.com",
    "production-copilot-host.webpubsub.azure.com",
    "production-copilot-host-centralus.webpubsub.azure.com",
    "production-copilot-host-centralus-02.webpubsub.azure.com",
    "production-copilot-host-eastasia.webpubsub.azure.com",
    "production-copilot-host-austriaeast.webpubsub.azure.com",
    "production-copilot-host-westus.webpubsub.azure.com",
    "production-copilot-host-westus3.webpubsub.azure.com",
    "gemini.google.com",
    "aistudio.google.com",
    "codeassist.google.com",
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
];

/// Mirror of the same file's `cidr` lines.
pub(crate) const BUILT_IN_CIDRS: &[&str] =
    &["160.79.104.0/23", "153.61.224.0/22", "2607:6bc0::/48"];

fn bare(name: &str) -> String {
    name.trim().trim_matches('.').to_ascii_lowercase()
}

fn suffixes_overlap(a: &str, b: &str) -> bool {
    a == b || a.ends_with(&format!(".{b}")) || b.ends_with(&format!(".{a}"))
}

/// (address bits left-aligned in a u128, address width, prefix length)
fn parse_cidr(text: &str) -> Option<(u128, u32, u32)> {
    let (addr, len) = text.trim().split_once('/')?;
    let len: u32 = len.parse().ok()?;
    match IpAddr::from_str(addr).ok()? {
        IpAddr::V4(v4) if len <= 32 => Some((u128::from(u32::from(v4)), 32, len)),
        IpAddr::V6(v6) if len <= 128 => Some((u128::from(v6), 128, len)),
        _ => None,
    }
}

pub(crate) fn cidrs_overlap(a: &str, b: &str) -> bool {
    let (Some((x, width, xl)), Some((y, other, yl))) = (parse_cidr(a), parse_cidr(b)) else {
        return false;
    };
    if width != other {
        return false;
    }
    let shared = xl.min(yl);
    shared == 0 || (x >> (width - shared)) == (y >> (width - shared))
}

fn strings(value: Option<&Value>) -> impl Iterator<Item = &str> {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
}

/// The first direct rule in `body` that covers an AI destination, if any.
pub(crate) fn find_direct_conflict(body: &Value) -> Option<String> {
    let rules = body.get("rules")?.as_array()?;
    let names: Vec<String> = BUILT_IN_SUFFIXES
        .iter()
        .copied()
        .chain(strings(body.get("ai_domains")))
        .map(bare)
        .collect();
    let prefixes: Vec<&str> = BUILT_IN_CIDRS
        .iter()
        .copied()
        .chain(strings(body.get("ai_cidrs")))
        .collect();
    for rule in rules {
        let is_direct = rule
            .pointer("/action/type")
            .and_then(Value::as_str)
            .is_some_and(|kind| kind == "direct");
        if !is_direct {
            continue;
        }
        for key in ["domain_suffix", "domain"] {
            if let Some(name) = rule.get(key).and_then(Value::as_str) {
                let name = bare(name);
                if let Some(ai) = names.iter().find(|ai| suffixes_overlap(&name, ai)) {
                    return Some(ai.clone());
                }
            }
        }
        if let Some(keyword) = rule.get("domain_keyword").and_then(Value::as_str) {
            let keyword = keyword.to_ascii_lowercase();
            if let Some(ai) = names.iter().find(|ai| ai.contains(&keyword)) {
                return Some(ai.clone());
            }
        }
        if let Some(cidr) = rule.get("ip_cidr").and_then(Value::as_str) {
            if let Some(ai) = prefixes.iter().find(|ai| cidrs_overlap(cidr, ai)) {
                return Some((*ai).to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn built_ins_match_the_macos_fixture_copy_of_the_kernel_list() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../apps/macos/Tests/SegueAILayerTests/Fixtures/ai-lock.txt"
        );
        let text = std::fs::read_to_string(path).unwrap();
        let lines = |kind: &str| -> Vec<String> {
            text.lines()
                .map(|line| line.split('#').next().unwrap_or("").trim())
                .filter_map(|line| line.strip_prefix(kind))
                .filter(|rest| rest.starts_with(char::is_whitespace))
                .map(|rest| rest.trim().to_owned())
                .collect()
        };
        assert_eq!(lines("suffix"), BUILT_IN_SUFFIXES);
        assert_eq!(lines("cidr"), BUILT_IN_CIDRS);
        for tono in [
            "grok.x.com",
            "perplexity.ai",
            "maas.aliyuncs.com",
            "claude.app",
        ] {
            assert!(BUILT_IN_SUFFIXES.contains(&tono), "{tono}");
        }
    }

    #[test]
    fn overlap_is_symmetric_and_family_aware() {
        assert!(cidrs_overlap("160.79.104.0/23", "160.79.105.0/24"));
        assert!(cidrs_overlap("160.79.105.0/24", "160.79.104.0/23"));
        assert!(!cidrs_overlap("160.79.104.0/23", "160.79.106.0/24"));
        assert!(cidrs_overlap("0.0.0.0/0", "192.0.2.0/24"));
        assert!(!cidrs_overlap("0.0.0.0/0", "2001:db8::/32"));
        assert!(cidrs_overlap("2607:6bc0::/32", "2607:6bc0::/48"));
    }

    #[test]
    fn only_direct_rules_over_ai_names_conflict() {
        let rule = |matcher: Value, kind: &str| {
            let mut rule = matcher;
            rule["action"] = json!({"type": kind});
            json!({"rules": [rule], "ai_domains": ["new-ai.example"], "ai_cidrs": ["203.0.113.0/24"]})
        };
        let direct = |m: Value| find_direct_conflict(&rule(m, "direct"));
        assert_eq!(
            direct(json!({"domain_suffix": "Claude.AI."})).as_deref(),
            Some("claude.ai")
        );
        assert!(direct(json!({"domain": "x.new-ai.example"})).is_some());
        assert!(direct(json!({"domain_keyword": "perplexity"})).is_some());
        assert!(direct(json!({"ip_cidr": "203.0.113.128/25"})).is_some());
        assert!(direct(json!({"domain_suffix": "notclaude.ai"})).is_none());
        assert!(direct(json!({"domain_suffix": "example.com"})).is_none());
        assert!(
            find_direct_conflict(&rule(json!({"domain_suffix": "claude.ai"}), "reject")).is_none()
        );
    }
}

//! Diagnostics redaction shared by the service (for `kernel.last_stderr` and
//! `diagnostics_read` log tails) and tests.
//!
//! Mirrors `SegueHelperProtocol.DiagnosticsRedactor` on macOS: explicit secrets,
//! PEM private keys, JSON and `key=value` tokens/keys/passwords, HTTP `Bearer`
//! credentials, `SGT1.` device tickets, bare JWTs, home/user-profile prefixes,
//! and peer addresses are scrubbed before diagnostics leave the service or hit
//! disk.

const SECRET_KEYS: &[&str] = &[
    "token",
    "authorization",
    "proxy_authorization",
    "refreshtoken",
    "accesstoken",
    "ticket",
    "deviceticket",
    "refresh_token",
    "access_token",
    "device_ticket",
    "password",
    "obfs_password",
    "auth_str",
    "secret",
    "private_key",
    "privatekey",
    "secret_key",
    "secretkey",
    "api_key",
    "apikey",
    "psk",
    "signing_key",
    "signingkey",
];

const KV_SECRET_KEYS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "ticket",
    "device_ticket",
    "password",
    "obfs_password",
    "auth_str",
    "secret",
    "private_key",
    "secret_key",
    "api_key",
    "psk",
    "signing_key",
];

/// Scrubs `text` according to Segue's diagnostics redaction rules.
pub fn redact(text: &str, home: Option<&str>, secrets: &[&str], peer_addresses: &[&str]) -> String {
    let mut out = text.to_owned();

    let mut sorted_secrets: Vec<&str> = secrets.iter().copied().filter(|s| s.len() >= 8).collect();
    sorted_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for secret in sorted_secrets {
        out = out.replace(secret, "<redacted>");
    }

    out = redact_private_keys(&out);
    out = redact_keyed_json_secrets(&out);
    out = redact_key_value_secrets(&out);
    out = redact_bearer(&out);
    out = redact_tickets(&out);
    out = redact_jwts(&out);
    if let Some(home) = home {
        out = redact_home(&out, home);
    }
    out = redact_windows_user_profiles(&out);

    let mut peers: Vec<&str> = peer_addresses
        .iter()
        .copied()
        .filter(|p| p.len() >= 3 && (p.contains('.') || p.contains(':')))
        .collect();
    peers.sort_by_key(|p| std::cmp::Reverse(p.len()));
    for peer in peers {
        out = out.replace(peer, "<peer>");
    }
    out = redact_contextual_peers(&out);
    out
}

fn is_secret_json_key(key: &str) -> bool {
    SECRET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn is_secret_kv_key(key: &str) -> bool {
    KV_SECRET_KEYS.iter().any(|k| key.eq_ignore_ascii_case(k))
}

fn redact_private_keys(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..begin]);
        let after_begin = &rest[begin..];
        let Some(header_end) = after_begin.find("PRIVATE KEY-----") else {
            out.push_str("-----BEGIN ");
            rest = &after_begin["-----BEGIN ".len()..];
            continue;
        };
        let label = &after_begin["-----BEGIN ".len()..header_end];
        if !label
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' ')
        {
            out.push_str("-----BEGIN ");
            rest = &after_begin["-----BEGIN ".len()..];
            continue;
        }
        let body_start = header_end + "PRIVATE KEY-----".len();
        let footer = format!("-----END {label}PRIVATE KEY-----");
        if let Some(end_rel) = after_begin[body_start..].find(&footer) {
            out.push_str("<redacted-key>");
            rest = &after_begin[body_start + end_rel + footer.len()..];
        } else {
            out.push_str("<redacted-key>");
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn redact_keyed_json_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        let Some(key_end) = scan_json_string(bytes, i + 1) else {
            out.push('"');
            i += 1;
            continue;
        };
        let key = &text[i + 1..key_end];
        let mut j = skip_ascii_ws(bytes, key_end + 1);
        if is_secret_json_key(key) && j < bytes.len() && bytes[j] == b':' {
            j = skip_ascii_ws(bytes, j + 1);
            if j < bytes.len() && bytes[j] == b'"' {
                if let Some(val_end) = scan_json_string(bytes, j + 1) {
                    out.push('"');
                    out.push_str(key);
                    out.push_str("\":\"<redacted>\"");
                    i = val_end + 1;
                    continue;
                }
            }
        }
        out.push_str(&text[i..key_end + 1]);
        i = key_end + 1;
    }
    out
}

fn scan_json_string(bytes: &[u8], mut i: usize) -> Option<usize> {
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn skip_ascii_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn redact_key_value_secrets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_is_ident && is_ident_byte(bytes[i]) {
            let mut key_end = i;
            while key_end < bytes.len() && is_ident_byte(bytes[key_end]) {
                key_end += 1;
            }
            let key = &text[i..key_end];
            if is_secret_kv_key(key) {
                let eq = skip_ascii_ws(bytes, key_end);
                if eq < bytes.len() && bytes[eq] == b'=' {
                    let val_start = skip_ascii_ws(bytes, eq + 1);
                    let mut val_end = val_start;
                    while val_end < bytes.len()
                        && !bytes[val_end].is_ascii_whitespace()
                        && !matches!(bytes[val_end], b'"' | b'\'' | b',' | b';' | b'}' | b']')
                    {
                        val_end += 1;
                    }
                    if val_end > val_start {
                        let val = &text[val_start..val_end];
                        if !val.starts_with("<redacted") {
                            out.push_str(key);
                            out.push_str("=<redacted>");
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
            out.push_str(key);
            i = key_end;
            continue;
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_bearer_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn redact_bearer(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ident = i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_ident && i + 6 <= bytes.len() && bytes[i..i + 6].eq_ignore_ascii_case(b"bearer") {
            let ws_start = i + 6;
            let mut j = ws_start;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            if j > ws_start {
                let tok_start = j;
                while j < bytes.len() && is_bearer_token_byte(bytes[j]) {
                    j += 1;
                }
                if j - tok_start >= 8 {
                    out.push_str("Bearer <redacted>");
                    i = j;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn redact_tickets(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"SGT1.") {
            let p1 = i + 5;
            let mut j = p1;
            while j < bytes.len() && is_b64url_byte(bytes[j]) {
                j += 1;
            }
            if j > p1 && j < bytes.len() && bytes[j] == b'.' {
                let p2 = j + 1;
                let mut k = p2;
                while k < bytes.len() && is_b64url_byte(bytes[k]) {
                    k += 1;
                }
                if k > p2 {
                    out.push_str("<redacted-ticket>");
                    i = k;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_jwts(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_b64 = i > 0 && is_b64url_byte(bytes[i - 1]);
        if !prev_b64 && bytes[i..].starts_with(b"eyJ") {
            let mut j = i;
            while j < bytes.len() && is_b64url_byte(bytes[j]) {
                j += 1;
            }
            if j - i >= 8
                && j + 4 < bytes.len()
                && bytes[j] == b'.'
                && bytes[j + 1..].starts_with(b"eyJ")
            {
                let p2 = j + 1;
                let mut k = p2;
                while k < bytes.len() && is_b64url_byte(bytes[k]) {
                    k += 1;
                }
                if k - p2 >= 8 && k + 1 < bytes.len() && bytes[k] == b'.' {
                    let p3 = k + 1;
                    let mut m = p3;
                    while m < bytes.len() && is_b64url_byte(bytes[m]) {
                        m += 1;
                    }
                    let next_b64 = m < bytes.len() && is_b64url_byte(bytes[m]);
                    if m - p3 >= 8 && !next_b64 {
                        out.push_str("<redacted>");
                        i = m;
                        continue;
                    }
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_home(text: &str, home: &str) -> String {
    let trimmed = home.trim_end_matches(['/', '\\']);
    if trimmed.len() < 2 || trimmed == "/" {
        return text.to_owned();
    }
    let is_win_drive = trimmed.as_bytes().get(1) == Some(&b':');
    let mut out = text.to_owned();

    // JSON-escaped variants (`\/Users\/...` and `C:\\Users\\...`), URL-encoded,
    // forward-slash, and raw prefix.
    let json_slash = trimmed.replace('/', "\\/");
    if json_slash != trimmed {
        out = replace_path_prefix(&out, &json_slash, "<home>", is_win_drive);
    }
    let json_backslash = trimmed.replace('\\', "\\\\");
    if json_backslash != trimmed {
        out = replace_path_prefix(&out, &json_backslash, "<home>", true);
    }
    let forward = trimmed.replace('\\', "/");
    if forward != trimmed {
        out = replace_path_prefix(&out, &forward, "<home>", is_win_drive);
    }
    let url_encoded = percent_encode_non_alnum(trimmed);
    if !url_encoded.is_empty() && url_encoded != trimmed {
        out = replace_path_prefix(&out, &url_encoded, "<home>", true);
    }
    replace_path_prefix(&out, trimmed, "<home>", is_win_drive)
}

fn percent_encode_non_alnum(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0F));
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        _ => (b'A' + (nibble - 10)) as char,
    }
}

fn is_path_boundary(ch: char) -> bool {
    matches!(
        ch,
        '/' | '\\' | '"' | '\'' | ' ' | '\n' | '\r' | '\t' | ',' | '}' | ']' | '%'
    )
}

fn replace_path_prefix(
    text: &str,
    prefix: &str,
    replacement: &str,
    ignore_ascii_case: bool,
) -> String {
    if prefix.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if let Some(match_end) = match_prefix_at(text, i, prefix, ignore_ascii_case) {
            let boundary = match text[match_end..].chars().next() {
                None => true,
                Some(ch) => is_path_boundary(ch),
            };
            if boundary {
                out.push_str(replacement);
                i = match_end;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_prefix_at(
    text: &str,
    start: usize,
    prefix: &str,
    ignore_ascii_case: bool,
) -> Option<usize> {
    let end = start.checked_add(prefix.len())?;
    let candidate = text.get(start..end)?;
    if ignore_ascii_case {
        candidate.eq_ignore_ascii_case(prefix).then_some(end)
    } else {
        (candidate == prefix).then_some(end)
    }
}

/// Scrubs `<Drive>:\Users\<name>`, `<Drive>:\\Users\\<name>`, and
/// `<Drive>:/Users/<name>` even when the service runs as `LocalSystem` and
/// does not know the logged-in user's `%USERPROFILE%`.
fn redact_windows_user_profiles(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() && i + 2 < bytes.len() && bytes[i + 1] == b':' {
            if let Some((sep_len, user_start)) = match_users_segment(text, i + 2) {
                let mut end = user_start;
                while end < text.len() {
                    let ch = text[end..].chars().next().unwrap();
                    if is_path_boundary(ch) {
                        break;
                    }
                    end += ch.len_utf8();
                }
                if end > user_start {
                    let user = &text[user_start..end];
                    let system_profile =
                        user.eq_ignore_ascii_case("Public") || user.eq_ignore_ascii_case("Default");
                    if !system_profile {
                        let _ = sep_len;
                        out.push_str("<home>");
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_users_segment(text: &str, at: usize) -> Option<(usize, usize)> {
    let rest = text.get(at..)?;
    for prefix in ["\\\\Users\\\\", "\\Users\\", "/Users/"] {
        if rest
            .get(..prefix.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(prefix))
        {
            return Some((prefix.len(), at + prefix.len()));
        }
    }
    None
}

fn is_ip_char(b: u8) -> bool {
    b.is_ascii_hexdigit() || b == b'.' || b == b':'
}

fn redact_contextual_peers(text: &str) -> String {
    let out = redact_after_marker(text, "peer", true);
    redact_after_marker(&out, "-->", false)
}

fn redact_after_marker(text: &str, marker: &str, word_boundary: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        let prev_ident = word_boundary && i > 0 && is_ident_byte(bytes[i - 1]);
        if !prev_ident
            && text
                .get(i..i + marker.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(marker))
        {
            let ws_start = i + marker.len();
            let mut j = ws_start;
            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                j += 1;
            }
            let ok_ws = !word_boundary || j > ws_start;
            if ok_ws {
                let addr_start = j;
                while j < bytes.len() && is_ip_char(bytes[j]) {
                    j += 1;
                }
                let addr = &text[addr_start..j];
                if !addr.is_empty() && (addr.contains('.') || addr.contains(':')) {
                    out.push_str(&text[i..addr_start]);
                    out.push_str("<peer>");
                    i = j;
                    continue;
                }
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_tokens_keys_tickets_homes_and_peers() {
        let secret = "0123456789abcdef0123456789abcdef";
        let ticket = "SGT1.eyJ2IjoxLCJkZXZpY2VfaWQiOjJ9.abcdef_0123456789-XYZ";
        let jwt = [
            "eyJ0eXAiOiJKV1QifQ",
            "eyJzdWIiOiJleGFtcGxlIn0",
            "sig_0123456789abcdef",
        ]
        .join(".");
        let pem = [
            &format!("-----BEGIN {}-----", "PRIVATE KEY"),
            "synthetic-key-payload",
            &format!("-----END {}-----", "PRIVATE KEY"),
        ]
        .join("\n");
        let raw = format!(
            concat!(
                r#"{{"token":"{secret}","private_key":"raw-priv","psk":"raw-psk","#,
                r#""refreshToken":"ref-val","device_ticket":"{ticket}","#,
                r#""win":"C:\\Users\\alice\\AppData\\Local\\Segue","#,
                r#""mac":"/Users/example/Library/Segue"}} "#,
                "Bearer {secret} bare {ticket} password=my-secret-pw {jwt} utun peer 192.0.2.55 ",
                "inet 192.0.2.1 --> 2001:db8::7 C:\\Users\\bob\\Downloads /Users/example2/keep 内核服务异常\n{pem}"
            ),
            secret = secret,
            ticket = ticket,
            jwt = jwt,
            pem = pem,
        );

        let out = redact(&raw, Some("/Users/example"), &[secret], &["198.51.100.9"]);
        assert!(!out.contains(secret), "{out}");
        assert!(!out.contains("raw-priv"), "{out}");
        assert!(!out.contains("raw-psk"), "{out}");
        assert!(!out.contains("ref-val"), "{out}");
        assert!(!out.contains(ticket), "{out}");
        assert!(!out.contains(&jwt), "{out}");
        assert!(!out.contains("my-secret-pw"), "{out}");
        assert!(!out.contains("synthetic-key-payload"), "{out}");
        assert!(!out.contains("alice"), "{out}");
        assert!(!out.contains("bob"), "{out}");
        assert!(!out.contains("/Users/example/"), "{out}");
        assert!(!out.contains("192.0.2.55"), "{out}");
        assert!(!out.contains("2001:db8::7"), "{out}");
        assert!(out.contains("/Users/example2/keep"), "{out}");
        assert!(out.contains("192.0.2.1"), "{out}");
        assert!(out.contains("<redacted-ticket>"), "{out}");
        assert!(out.contains("<redacted-key>"), "{out}");
        assert!(out.contains("password=<redacted>"), "{out}");
        assert!(out.contains("<home>\\\\AppData"), "{out}");
        assert!(out.contains("<home>\\Downloads"), "{out}");
    }
}

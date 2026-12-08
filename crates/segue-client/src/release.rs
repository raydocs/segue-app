//! Signed release feed.
//!
//! `{build, version, url, sha256, minimumBuild}` in the same Ed25519 envelope
//! as the policy bundle, under its own signature context so a policy signature
//! cannot pass as a release. The client verifies the feed, then decides from the
//! installed build: [`Release::update_available`] and [`Release::forced`].
//! Nothing here consumes or stores a floor, so the same build can always be
//! installed again (rule 7).

use serde::Deserialize;
use serde_json::Value;

use crate::canonical::canonical_json;
use crate::envelope::{self, MAX_RELEASE_BYTES, RELEASE_SIG_CONTEXT};
use crate::keys::TrustedKey;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Release {
    pub build: u64,
    pub version: String,
    pub url: String,
    /// Lowercase hex SHA-256 of the download.
    pub sha256: String,
    pub minimum_build: u64,
}

impl Release {
    /// A newer build than the installed one exists.
    pub fn update_available(&self, installed_build: u64) -> bool {
        self.build > installed_build
    }

    /// The installed build is below the oldest build still supported.
    pub fn forced(&self, installed_build: u64) -> bool {
        installed_build < self.minimum_build
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    #[error("the release feed is too large")]
    Oversized,
    #[error("the release feed is malformed")]
    Malformed,
    #[error("no release key is configured")]
    NoKey,
    #[error("a release key id is configured twice")]
    DuplicateKey,
    #[error("a release key is not an Ed25519 public key")]
    BadKey,
    #[error("the release feed is signed by an unknown key")]
    UnknownKey,
    #[error("the release feed signature is not valid")]
    BadSignature,
}

impl ReleaseError {
    pub fn code(&self) -> &'static str {
        match self {
            ReleaseError::Oversized => "oversized",
            ReleaseError::Malformed => "malformed",
            ReleaseError::NoKey => "no_key",
            ReleaseError::DuplicateKey => "duplicate_key",
            ReleaseError::BadKey => "bad_key",
            ReleaseError::UnknownKey => "unknown_key",
            ReleaseError::BadSignature => "bad_signature",
        }
    }
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_plain_https_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    url.len() <= 2048
        && !authority.contains('@')
        && is_valid_authority(authority)
        && !url.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

/// `host[:port]`: a DNS name of non-empty labels (letters, digits, `-`), an
/// IPv4 literal (also a DNS-shaped name), or a bracketed IPv6 literal, and an
/// optional decimal port 1..=65535. Anything a download client could not dial
/// is refused here rather than accepted as text.
fn is_valid_authority(authority: &str) -> bool {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        if v6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match after {
            "" => return true,
            _ => match after.strip_prefix(':') {
                Some(port) => ("v6", port),
                None => return false,
            },
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, port),
            None => (authority, ""),
        }
    };
    let host_ok = host == "v6"
        || (!host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }));
    let port_ok = port.is_empty()
        || (port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && matches!(port.parse::<u32>(), Ok(1..=65535)));
    host_ok && port_ok
}

/// Verify a release envelope and return its body. The body must be the
/// canonical encoding, carry exactly the five fields, and name an https URL
/// and a lowercase hex digest.
pub fn admit_release(bytes: &[u8], keys: &[TrustedKey]) -> Result<Release, ReleaseError> {
    if bytes.len() > MAX_RELEASE_BYTES {
        return Err(ReleaseError::Oversized);
    }
    let opened = envelope::open(bytes, keys, RELEASE_SIG_CONTEXT).map_err(|error| match error {
        envelope::EnvelopeError::Malformed => ReleaseError::Malformed,
        envelope::EnvelopeError::NoKey => ReleaseError::NoKey,
        envelope::EnvelopeError::DuplicateKey => ReleaseError::DuplicateKey,
        envelope::EnvelopeError::BadKey => ReleaseError::BadKey,
        envelope::EnvelopeError::UnknownKey(_) => ReleaseError::UnknownKey,
        envelope::EnvelopeError::BadSignature => ReleaseError::BadSignature,
    })?;
    let text = std::str::from_utf8(&opened.body).map_err(|_| ReleaseError::Malformed)?;
    let value: Value = serde_json::from_str(text).map_err(|_| ReleaseError::Malformed)?;
    if canonical_json(&value).as_bytes() != opened.body.as_slice() {
        return Err(ReleaseError::Malformed);
    }
    let release: Release = serde_json::from_value(value).map_err(|_| ReleaseError::Malformed)?;
    if release.build == 0
        || release.minimum_build > release.build
        || release.version.is_empty()
        || release.version.len() > 32
        || !is_sha256_hex(&release.sha256)
        || !is_plain_https_url(&release.url)
    {
        return Err(ReleaseError::Malformed);
    }
    Ok(release)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal;
    use serde_json::json;

    fn sealed(label: &str, context: &[u8], body: &Value) -> (Vec<u8>, [TrustedKey; 1]) {
        let seed = seal::seed_from_label(label);
        let bytes = seal::envelope(context, &seed, 1, canonical_json(body).as_bytes());
        let keys = [TrustedKey {
            key_id: 1,
            public_key: seal::public_key(&seed),
        }];
        (bytes, keys)
    }

    fn body() -> Value {
        json!({
            "build": 42,
            "minimumBuild": 40,
            "sha256": "ab".repeat(32),
            "url": "https://downloads.example.test/Segue-42.zip",
            "version": "0.2.0",
        })
    }

    #[test]
    fn verifies_a_release_and_decides_from_the_installed_build() {
        let (bytes, keys) = sealed("release-unit", RELEASE_SIG_CONTEXT, &body());
        let release = admit_release(&bytes, &keys).unwrap();
        assert_eq!(release.build, 42);
        assert_eq!(release.minimum_build, 40);
        assert!(release.update_available(41));
        assert!(!release.update_available(42));
        assert!(release.forced(39));
        assert!(!release.forced(40));
    }

    #[test]
    fn a_policy_signature_is_not_a_release_signature() {
        let (bytes, keys) = sealed("release-unit", crate::POLICY_SIG_CONTEXT, &body());
        assert_eq!(
            admit_release(&bytes, &keys),
            Err(ReleaseError::BadSignature)
        );
    }

    #[test]
    fn refuses_unsafe_or_inconsistent_bodies() {
        for (field, value) in [
            ("url", json!("http://downloads.example.test/a.zip")),
            ("url", json!("https://user@downloads.example.test/a.zip")),
            ("url", json!("https://:443/a.zip")),
            ("url", json!("https://downloads..example.test/a.zip")),
            ("url", json!("https://downloads.example.test:99999/a.zip")),
            ("url", json!("https://down_loads.example.test/a.zip")),
            ("url", json!("https://[not-v6]/a.zip")),
            ("sha256", json!("AB".repeat(32))),
            ("minimumBuild", json!(43)),
            ("build", json!(0)),
        ] {
            let mut doc = body();
            doc[field] = value.clone();
            let (bytes, keys) = sealed("release-unit", RELEASE_SIG_CONTEXT, &doc);
            assert_eq!(
                admit_release(&bytes, &keys),
                Err(ReleaseError::Malformed),
                "{field} = {value}"
            );
        }
        for good in [
            "https://downloads.example.test:8443/Segue-42.zip",
            "https://[2001:db8::1]/Segue-42.zip",
            "https://192.0.2.7/Segue-42.zip",
        ] {
            let mut doc = body();
            doc["url"] = json!(good);
            let (bytes, keys) = sealed("release-unit", RELEASE_SIG_CONTEXT, &doc);
            assert!(admit_release(&bytes, &keys).is_ok(), "{good}");
        }
        let mut extra = body();
        extra["note"] = json!("unexpected");
        let (bytes, keys) = sealed("release-unit", RELEASE_SIG_CONTEXT, &extra);
        assert_eq!(admit_release(&bytes, &keys), Err(ReleaseError::Malformed));
    }
}

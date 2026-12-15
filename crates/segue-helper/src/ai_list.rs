//! The AI destination list both layers render from: name suffixes for NRPT,
//! prefixes for WFP. The built-in list is segue-kernel's `ai-lock.txt`
//! (shipped next to the binaries); a signed bundle's `ai_domains` and
//! `ai_cidrs` are merged after it. Same file format and the same validation
//! as the macOS helper.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Serialize, Serializer};

/// One IP prefix. Host bits below the prefix length are an error, not
/// masked away, so a typo cannot widen or move a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrError {
    NotAnAddress,
    MissingPrefixLength,
    ExtraSlashes,
    PrefixNotNumeric,
    PrefixOutOfRange { max: u8 },
    HostBitsSet,
}

impl Cidr {
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    pub fn is_ipv4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// true when the two prefixes share an address.
    pub fn overlaps(&self, other: &Cidr) -> bool {
        let shorter = self.prefix.min(other.prefix);
        match (self.addr, other.addr) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                masked(u32::from(a) as u128, shorter, 32)
                    == masked(u32::from(b) as u128, shorter, 32)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                masked(u128::from(a), shorter, 128) == masked(u128::from(b), shorter, 128)
            }
            _ => false,
        }
    }
}

fn masked(value: u128, prefix: u8, width: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        value >> (width - prefix)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(raw: &str) -> Result<Self, CidrError> {
        let mut parts = raw.split('/');
        let address = parts.next().unwrap_or("").trim();
        let prefix = parts.next().ok_or(CidrError::MissingPrefixLength)?.trim();
        if parts.next().is_some() {
            return Err(CidrError::ExtraSlashes);
        }
        if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
            return Err(CidrError::PrefixNotNumeric);
        }
        let addr: IpAddr = address.parse().map_err(|_| CidrError::NotAnAddress)?;
        let (bits, width) = match addr {
            IpAddr::V4(v4) => (u32::from(v4) as u128, 32u8),
            IpAddr::V6(v6) => (u128::from(v6), 128u8),
        };
        let prefix: u8 = match prefix.parse::<u32>() {
            Ok(p) if p <= width as u32 => p as u8,
            _ => return Err(CidrError::PrefixOutOfRange { max: width }),
        };
        let host_mask = 1u128
            .checked_shl(u32::from(width - prefix))
            .map_or(u128::MAX, |bit| bit - 1);
        if bits & host_mask != 0 {
            return Err(CidrError::HostBitsSet);
        }
        Ok(Cidr { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

/// `Anthropic.COM.` → `anthropic.com`. `None` when the text is not a plain
/// DNS name: empty, a path, a wildcard, a label over 63 bytes, or characters
/// outside letters, digits and interior hyphens. A suffix that passes is safe
/// as an NRPT namespace and a registry value.
pub fn normalize_suffix(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let text = lower.strip_prefix('.').unwrap_or(&lower);
    let text = text.strip_suffix('.').unwrap_or(text);
    if text.is_empty() || text.len() > 253 {
        return None;
    }
    for label in text.split('.') {
        let ok = (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return None;
        }
    }
    Some(text.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiListError {
    /// `line` is `None` for bundle entries, which have no file position.
    UnknownDirective {
        line: Option<usize>,
        directive: String,
    },
    MissingValue {
        line: Option<usize>,
        directive: String,
    },
    ExtraTokens {
        line: Option<usize>,
    },
    InvalidSuffix {
        line: Option<usize>,
        value: String,
    },
    InvalidCidr {
        line: Option<usize>,
        value: String,
        problem: CidrError,
    },
}

/// Armed destinations, in list order, each kind deduplicated so a bundle
/// cannot add a rule twice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiLockList {
    suffixes: Vec<String>,
    cidrs: Vec<Cidr>,
}

impl AiLockList {
    pub fn new(suffixes: Vec<String>, cidrs: Vec<Cidr>) -> Self {
        let mut list = Self::default();
        for suffix in suffixes {
            if !list.suffixes.contains(&suffix) {
                list.suffixes.push(suffix);
            }
        }
        for cidr in cidrs {
            if !list.cidrs.contains(&cidr) {
                list.cidrs.push(cidr);
            }
        }
        list
    }

    pub fn suffixes(&self) -> &[String] {
        &self.suffixes
    }

    pub fn cidrs(&self) -> &[Cidr] {
        &self.cidrs
    }

    /// Parses `ai-lock.txt`: `suffix <name>` or `cidr <prefix>` per line,
    /// `#` to end of line is a comment. The first bad line is the error.
    pub fn parse(text: &str) -> Result<Self, AiListError> {
        let mut suffixes = Vec::new();
        let mut cidrs = Vec::new();
        for (index, raw) in text.lines().enumerate() {
            let line = Some(index + 1);
            let content = raw.split('#').next().unwrap_or("");
            let tokens: Vec<&str> = content.split_whitespace().collect();
            let Some(&directive) = tokens.first() else {
                continue;
            };
            if directive != "suffix" && directive != "cidr" {
                return Err(AiListError::UnknownDirective {
                    line,
                    directive: directive.to_owned(),
                });
            }
            let Some(&value) = tokens.get(1) else {
                return Err(AiListError::MissingValue {
                    line,
                    directive: directive.to_owned(),
                });
            };
            if tokens.len() > 2 {
                return Err(AiListError::ExtraTokens { line });
            }
            if directive == "suffix" {
                suffixes.push(parse_suffix(value, line)?);
            } else {
                cidrs.push(parse_cidr(value, line)?);
            }
        }
        Ok(Self::new(suffixes, cidrs))
    }

    /// Appends a signed bundle's `ai_domains` and `ai_cidrs`, validated like
    /// the file. Built-ins keep their positions.
    pub fn merging(&self, suffixes: &[String], cidrs: &[String]) -> Result<Self, AiListError> {
        let mut all_suffixes = self.suffixes.clone();
        for raw in suffixes {
            all_suffixes.push(parse_suffix(raw, None)?);
        }
        let mut all_cidrs = self.cidrs.clone();
        for raw in cidrs {
            all_cidrs.push(parse_cidr(raw, None)?);
        }
        Ok(Self::new(all_suffixes, all_cidrs))
    }
}

fn parse_suffix(value: &str, line: Option<usize>) -> Result<String, AiListError> {
    normalize_suffix(value).ok_or_else(|| AiListError::InvalidSuffix {
        line,
        value: value.to_owned(),
    })
}

fn parse_cidr(value: &str, line: Option<usize>) -> Result<Cidr, AiListError> {
    value.parse().map_err(|problem| AiListError::InvalidCidr {
        line,
        value: value.to_owned(),
        problem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_rejects_host_bits_and_bad_lengths() {
        assert_eq!(
            "160.79.104.0/23".parse::<Cidr>().unwrap().to_string(),
            "160.79.104.0/23"
        );
        assert_eq!(
            "160.79.105.0/23".parse::<Cidr>(),
            Err(CidrError::HostBitsSet)
        );
        assert_eq!(
            "2607:6bc0:0::/48".parse::<Cidr>().unwrap().to_string(),
            "2607:6bc0::/48"
        );
        assert_eq!(
            "2607:6bc0::1/48".parse::<Cidr>(),
            Err(CidrError::HostBitsSet)
        );
        assert_eq!(
            "10.0.0.0/33".parse::<Cidr>(),
            Err(CidrError::PrefixOutOfRange { max: 32 })
        );
        assert_eq!(
            "10.0.0.0".parse::<Cidr>(),
            Err(CidrError::MissingPrefixLength)
        );
        assert_eq!("10.0.0.0/8/8".parse::<Cidr>(), Err(CidrError::ExtraSlashes));
        assert_eq!(
            "10.0.0.0/+8".parse::<Cidr>(),
            Err(CidrError::PrefixNotNumeric)
        );
        assert_eq!("0.0.0.0/0".parse::<Cidr>().unwrap().prefix(), 0);
    }

    #[test]
    fn overlap_is_symmetric_and_family_bound() {
        let wide: Cidr = "10.0.0.0/8".parse().unwrap();
        let narrow: Cidr = "10.1.2.0/24".parse().unwrap();
        let other: Cidr = "11.0.0.0/8".parse().unwrap();
        let v6: Cidr = "::/0".parse().unwrap();
        assert!(wide.overlaps(&narrow) && narrow.overlaps(&wide));
        assert!(!wide.overlaps(&other));
        assert!(!wide.overlaps(&v6));
    }

    #[test]
    fn suffix_normalization() {
        assert_eq!(
            normalize_suffix(" .Anthropic.COM. ").as_deref(),
            Some("anthropic.com")
        );
        for bad in [
            "",
            ".",
            "*.openai.com",
            "a/b",
            "-x.com",
            "x-.com",
            "a..b",
            "a_b.com",
        ] {
            assert_eq!(normalize_suffix(bad), None, "{bad}");
        }
        assert_eq!(normalize_suffix(&"a".repeat(64)), None);
    }

    #[test]
    fn parse_and_merge_keep_order_and_dedupe() {
        let list = AiLockList::parse(
            "# c\nsuffix Claude.ai # trailing\ncidr 160.79.104.0/23\n\nsuffix claude.ai\n",
        )
        .unwrap();
        assert_eq!(list.suffixes(), ["claude.ai"]);
        let merged = list
            .merging(
                &["openai.com".into(), "claude.ai".into()],
                &["160.79.104.0/23".into()],
            )
            .unwrap();
        assert_eq!(merged.suffixes(), ["claude.ai", "openai.com"]);
        assert_eq!(merged.cidrs().len(), 1);
        assert_eq!(
            AiLockList::parse("suffix a.com\nblock x\n"),
            Err(AiListError::UnknownDirective {
                line: Some(2),
                directive: "block".into()
            })
        );
        assert!(matches!(
            list.merging(&[], &["1.2.3.4/8".into()]),
            Err(AiListError::InvalidCidr {
                line: None,
                problem: CidrError::HostBitsSet,
                ..
            })
        ));
    }
}

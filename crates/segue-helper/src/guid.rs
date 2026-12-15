//! A Windows GUID as plain data. The service converts it to the `windows-sys`
//! `GUID` with the same field layout (`GUID::from_u128` agrees with
//! [`Guid::from_u128`]).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn from_u128(value: u128) -> Self {
        Self {
            data1: (value >> 96) as u32,
            data2: (value >> 80 & 0xffff) as u16,
            data3: (value >> 64 & 0xffff) as u16,
            data4: (value as u64).to_be_bytes(),
        }
    }

    pub const fn to_u128(self) -> u128 {
        (self.data1 as u128) << 96
            | (self.data2 as u128) << 80
            | (self.data3 as u128) << 64
            | u64::from_be_bytes(self.data4) as u128
    }

    /// A name-based GUID (RFC 9562 version 8): the first 16 bytes of
    /// SHA-256 over `domain` and `content`, with the version and variant bits
    /// set. The same content always gives the same GUID.
    pub fn derived(domain: &str, content: &[u8]) -> Self {
        let mut hash = Sha256::new();
        hash.update(domain.as_bytes());
        hash.update([0u8]);
        hash.update(content);
        let digest = hash.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        bytes[6] = (bytes[6] & 0x0f) | 0x80;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        Self::from_u128(u128::from_be_bytes(bytes))
    }

    /// `{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`, the registry key form.
    pub fn braced(&self) -> String {
        format!("{{{self}}}")
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d4 = &self.data4;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            self.data1,
            self.data2,
            self.data3,
            d4[0],
            d4[1],
            d4[2],
            d4[3],
            d4[4],
            d4[5],
            d4[6],
            d4[7]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuidParseError;

impl FromStr for Guid {
    type Err = GuidParseError;

    /// Accepts the bare and the braced form, any hex case.
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let text = raw
            .strip_prefix('{')
            .and_then(|t| t.strip_suffix('}'))
            .unwrap_or(raw);
        let groups: Vec<&str> = text.split('-').collect();
        let lengths = [8, 4, 4, 4, 12];
        if groups.len() != 5 || groups.iter().zip(lengths).any(|(g, n)| g.len() != n) {
            return Err(GuidParseError);
        }
        let hex: String = groups.concat();
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GuidParseError);
        }
        u128::from_str_radix(&hex, 16)
            .map(Self::from_u128)
            .map_err(|_| GuidParseError)
    }
}

impl Serialize for Guid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Guid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|_| serde::de::Error::custom("not a GUID"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_and_matches_field_layout() {
        let guid: Guid = "{99084A9A-C7F7-47E3-8EB8-39F7B9C90461}".parse().unwrap();
        assert_eq!(guid.data1, 0x99084a9a);
        assert_eq!(guid.data2, 0xc7f7);
        assert_eq!(guid.data3, 0x47e3);
        assert_eq!(guid.data4, [0x8e, 0xb8, 0x39, 0xf7, 0xb9, 0xc9, 0x04, 0x61]);
        assert_eq!(guid.to_string(), "99084a9a-c7f7-47e3-8eb8-39f7b9c90461");
        assert_eq!(Guid::from_u128(guid.to_u128()), guid);
        assert!("99084a9a-c7f7-47e3-8eb8-39f7b9c9046"
            .parse::<Guid>()
            .is_err());
        assert!("99084a9ac7f747e38eb839f7b9c90461".parse::<Guid>().is_err());
    }

    #[test]
    fn derived_is_stable_and_version_8() {
        let a = Guid::derived("d", b"x");
        assert_eq!(a, Guid::derived("d", b"x"));
        assert_ne!(a, Guid::derived("d", b"y"));
        assert_ne!(a, Guid::derived("e", b"x"));
        assert_eq!(a.data3 >> 12, 8);
        assert_eq!(a.data4[0] >> 6, 0b10);
    }
}

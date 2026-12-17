//! IP allow lists carried on a bind and checked against the visitor address.
//!
//! An empty list allows every address. A single address is a `/32` or `/128`.

use std::net::IpAddr;

#[derive(Clone, Copy)]
pub enum AllowNet {
    V4 { addr: u32, mask: u32 },
    V6 { addr: u128, mask: u128 },
}

pub fn parse_allow(text: &str) -> Result<AllowNet, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Err("invalid allow ip");
    }
    let (addr_text, bits) = match text.split_once('/') {
        Some((addr, prefix)) => {
            let bits: u8 = prefix.parse().map_err(|_| "invalid allow ip")?;
            (addr, Some(bits))
        }
        None => (text, None),
    };
    let ip: IpAddr = addr_text.parse().map_err(|_| "invalid allow ip")?;
    match ip {
        IpAddr::V4(ip) => {
            let bits = bits.unwrap_or(32);
            if bits > 32 {
                return Err("invalid allow ip");
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            Ok(AllowNet::V4 {
                addr: u32::from(ip) & mask,
                mask,
            })
        }
        IpAddr::V6(ip) => {
            let bits = bits.unwrap_or(128);
            if bits > 128 {
                return Err("invalid allow ip");
            }
            let mask = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            Ok(AllowNet::V6 {
                addr: u128::from(ip) & mask,
                mask,
            })
        }
    }
}

/// `None` is unknown. An empty list allows it. A non-empty list does not.
pub fn ip_allowed(allow: &[AllowNet], peer: Option<IpAddr>) -> bool {
    if allow.is_empty() {
        return true;
    }
    let Some(peer) = peer else {
        return false;
    };
    if allow.iter().any(|net| net.contains(peer)) {
        return true;
    }
    if let IpAddr::V6(ip) = peer {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return allow.iter().any(|net| net.contains(IpAddr::V4(v4)));
        }
    }
    false
}

impl AllowNet {
    /// Text form that [`parse_allow`] accepts. A full-length prefix is a bare address.
    pub fn cidr(self) -> String {
        match self {
            Self::V4 { addr, mask } => {
                format_cidr(std::net::Ipv4Addr::from(addr), mask.count_ones(), 32)
            }
            Self::V6 { addr, mask } => {
                format_cidr(std::net::Ipv6Addr::from(addr), mask.count_ones(), 128)
            }
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, mask }, IpAddr::V4(ip)) => u32::from(ip) & mask == addr,
            (Self::V6 { addr, mask }, IpAddr::V6(ip)) => u128::from(ip) & mask == addr,
            _ => false,
        }
    }
}

fn format_cidr(addr: impl std::fmt::Display, bits: u32, full: u32) -> String {
    if bits == full {
        addr.to_string()
    } else {
        format!("{addr}/{bits}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_prefix_and_a_single_address() {
        let net = parse_allow("10.1.2.0/24").unwrap();
        assert!(ip_allowed(&[net], Some("10.1.2.9".parse().unwrap())));
        assert!(!ip_allowed(&[net], Some("10.1.3.9".parse().unwrap())));
        let one = parse_allow("192.0.2.1").unwrap();
        assert!(ip_allowed(&[one], Some("192.0.2.1".parse().unwrap())));
        assert!(!ip_allowed(&[one], Some("192.0.2.2".parse().unwrap())));
        assert!(ip_allowed(&[], None));
        let mapped: IpAddr = "::ffff:192.0.2.1".parse().unwrap();
        assert!(ip_allowed(&[one], Some(mapped)));
        assert!(parse_allow("nope").is_err());
        assert_eq!(net.cidr(), "10.1.2.0/24");
        assert_eq!(one.cidr(), "192.0.2.1");
        assert_eq!(parse_allow(&net.cidr()).unwrap().cidr(), net.cidr());
    }
}

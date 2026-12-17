//! Who may bind which hostname.
//!
//! An exact grant wins over a wildcard grant. A wildcard `*.example.com` covers
//! one label (`app.example.com`), not `a.b.example.com`. Ephemeral names exist
//! only as a single label under the instance base domain, and only when the
//! user is allowed to mint them. The base domain apex is never a tunnel.

const RESERVED_LABELS: &[&str] = &[
    "www",
    "admin",
    "api",
    "mail",
    "ftp",
    "ns1",
    "ns2",
    "smtp",
    "imap",
    "pop",
    "autoconfig",
];

pub fn normalize_hostname(input: &str) -> Result<String, &'static str> {
    let name = input.trim().trim_end_matches('.').to_ascii_lowercase();
    validate_hostname(&name)?;
    Ok(name)
}

pub fn require_base_domain(input: &str) -> Result<String, &'static str> {
    let name = normalize_hostname(input)?;
    if !name.contains('.') {
        return Err("base domain needs at least two labels");
    }
    Ok(name)
}

/// Accept `app.example.com` or `*.example.com` and return the stored pattern.
pub fn parse_grant_pattern(input: &str) -> Result<String, &'static str> {
    let raw = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("*.") {
        validate_hostname(rest)?;
        Ok(format!("*.{rest}"))
    } else {
        validate_hostname(&raw)?;
        Ok(raw)
    }
}

pub fn validate_user_name(name: &str) -> Result<(), &'static str> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err("user name must be 1-63 characters");
    }
    let [first, rest @ ..] = bytes else {
        return Err("user name must be 1-63 characters");
    };
    if !first.is_ascii_alphanumeric() {
        return Err("user name must start with a letter or digit");
    }
    if !rest
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-' || *byte == b'_')
    {
        return Err("user name may contain letters, digits, '-' and '_'");
    }
    Ok(())
}

/// `*.parent` for `label.parent`, if the parent is itself a hostname.
pub fn suffix_pattern(hostname: &str) -> Option<String> {
    let (_, parent) = hostname.split_once('.')?;
    if parent.is_empty() {
        return None;
    }
    Some(format!("*.{parent}"))
}

/// True when `hostname` is the base domain or a name under it.
pub fn under_base(hostname: &str, base_domain: &str) -> bool {
    hostname == base_domain || hostname.ends_with(&format!(".{base_domain}"))
}

/// A custom hostname must resolve to one of the server's public addresses.
///
/// An empty expected list skips the check, which is how local development works.
pub fn dns_points_here(
    found: &[std::net::IpAddr],
    expected: &[std::net::IpAddr],
) -> Result<(), &'static str> {
    if expected.is_empty() {
        return Ok(());
    }
    if found.iter().any(|ip| expected.contains(ip)) {
        Ok(())
    } else {
        Err("hostname does not point at this server")
    }
}

/// Single label when `hostname` is `{label}.{base_domain}`.
pub fn base_label<'a>(hostname: &'a str, base_domain: &str) -> Option<&'a str> {
    let suffix = hostname.strip_suffix(base_domain)?;
    let label = suffix.strip_suffix('.')?;
    if label.is_empty() || label.contains('.') {
        return None;
    }
    Some(label)
}

/// `*.zone` may be one endpoint only when this user owns that grant.
///
/// The zone is a custom domain. It does not cover the instance base domain,
/// and it is one label deep: `*.example.com` is not `*.com`.
pub fn decide_wildcard_bind(
    pattern: &str,
    base_domain: &str,
    user_id: &str,
    owner: Option<&str>,
) -> Result<(), &'static str> {
    let Some(zone) = pattern.strip_prefix("*.") else {
        return Err("invalid hostname");
    };
    if !zone.contains('.') {
        return Err("wildcard must cover a domain");
    }
    if zone == base_domain || under_base(zone, base_domain) {
        return Err("a wildcard endpoint cannot cover the base domain");
    }
    match owner {
        Some(owner) if owner == user_id => Ok(()),
        Some(_) => Err("hostname is granted to another user"),
        None => Err("hostname is not granted to this user"),
    }
}

pub fn decide_bind(
    hostname: &str,
    base_domain: &str,
    user_id: &str,
    ephemeral: bool,
    exact_owner: Option<&str>,
    suffix_owner: Option<&str>,
) -> Result<(), &'static str> {
    if hostname == base_domain {
        return Err("the base domain is reserved");
    }
    if let Some(owner) = exact_owner {
        return if owner == user_id {
            Ok(())
        } else {
            Err("hostname is granted to another user")
        };
    }
    if let Some(owner) = suffix_owner {
        return if owner == user_id {
            Ok(())
        } else {
            Err("hostname is granted to another user")
        };
    }
    if let Some(label) = base_label(hostname, base_domain) {
        if !ephemeral {
            return Err("this user cannot mint ephemeral hostnames");
        }
        if RESERVED_LABELS.contains(&label) {
            return Err("hostname is reserved");
        }
        return Ok(());
    }
    Err("hostname is not granted to this user")
}

fn validate_hostname(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 253 || name.starts_with('.') || name.contains("..") {
        return Err("invalid hostname");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err("invalid hostname");
        }
        if !label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err("invalid hostname");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ephemeral_label_on_the_base_domain() {
        decide_bind("ab12.echom.test", "echom.test", "user", true, None, None).unwrap();
    }

    #[test]
    fn reserved_and_apex_are_rejected() {
        let err =
            decide_bind("www.echom.test", "echom.test", "user", true, None, None).unwrap_err();
        assert_eq!(err, "hostname is reserved");
        let err = decide_bind("echom.test", "echom.test", "user", true, None, None).unwrap_err();
        assert_eq!(err, "the base domain is reserved");
    }

    #[test]
    fn exact_grant_overrides_reserved_label() {
        decide_bind(
            "www.echom.test",
            "echom.test",
            "user",
            false,
            Some("user"),
            None,
        )
        .unwrap();
    }

    #[test]
    fn other_users_exact_grant_blocks_ephemeral() {
        let err = decide_bind(
            "app.echom.test",
            "echom.test",
            "bob",
            true,
            Some("alice"),
            None,
        )
        .unwrap_err();
        assert_eq!(err, "hostname is granted to another user");
    }

    #[test]
    fn suffix_grant_is_one_label_deep() {
        let host = "app.example.com";
        assert_eq!(suffix_pattern(host).as_deref(), Some("*.example.com"));
        decide_bind(host, "echom.test", "user", false, None, Some("user")).unwrap();

        let nested = "a.b.example.com";
        assert_eq!(suffix_pattern(nested).as_deref(), Some("*.b.example.com"));
        let err = decide_bind(nested, "echom.test", "user", false, None, None).unwrap_err();
        assert_eq!(err, "hostname is not granted to this user");
    }

    #[test]
    fn wildcard_endpoint_needs_the_zone_grant_and_stays_off_the_base_domain() {
        decide_wildcard_bind("*.example.com", "echom.test", "alice", Some("alice")).unwrap();
        let err =
            decide_wildcard_bind("*.example.com", "echom.test", "bob", Some("alice")).unwrap_err();
        assert_eq!(err, "hostname is granted to another user");
        let err = decide_wildcard_bind("*.example.com", "echom.test", "alice", None).unwrap_err();
        assert_eq!(err, "hostname is not granted to this user");
        let err =
            decide_wildcard_bind("*.echom.test", "echom.test", "alice", Some("alice")).unwrap_err();
        assert_eq!(err, "a wildcard endpoint cannot cover the base domain");
        let err = decide_wildcard_bind("*.com", "echom.test", "alice", Some("alice")).unwrap_err();
        assert_eq!(err, "wildcard must cover a domain");
    }

    #[test]
    fn custom_name_must_resolve_to_a_public_address() {
        use std::net::{IpAddr, Ipv4Addr};
        let here = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let elsewhere = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8));
        dns_points_here(&[here], &[here]).unwrap();
        assert_eq!(
            dns_points_here(&[elsewhere], &[here]).unwrap_err(),
            "hostname does not point at this server"
        );
        dns_points_here(&[elsewhere], &[]).unwrap();
        assert!(!under_base("app.example.com", "echom.test"));
        assert!(under_base("app.echom.test", "echom.test"));
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(
            normalize_hostname("App.Example.COM.").unwrap(),
            "app.example.com"
        );
        assert_eq!(
            parse_grant_pattern("*.Example.com").unwrap(),
            "*.example.com"
        );
    }
}

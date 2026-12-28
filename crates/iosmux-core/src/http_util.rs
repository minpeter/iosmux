//! Shared HTTP security and parsing primitives used by `iosmux-mcp` (Streamable HTTP)
//! and `iosmux-cli` (`iosmux ui` web studio).

use std::collections::HashMap;
use std::net::IpAddr;

/// Constant-time byte-slice comparison (prevents timing side-channels on bearer token checks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = u8::from(a.len() != b.len());
    for i in 0..max_len {
        let ab = if i < a.len() { a[i] } else { 0 };
        let bb = if i < b.len() { b[i] } else { 0 };
        diff |= ab ^ bb;
    }
    std::hint::black_box(diff) == 0
}

/// Validate an HTTP `Authorization: Bearer <token>` header in constant time.
///
/// Expects lowercase header keys (matching both `iosmux-mcp` and `iosmux-cli` HTTP parsers).
pub fn check_bearer_auth(headers: &HashMap<String, String>, expected_token: &str) -> bool {
    let Some(raw) = headers.get("authorization") else {
        return false;
    };
    let trimmed = raw.trim();
    let Some((scheme, token)) = trimmed.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    constant_time_eq(token.trim().as_bytes(), expected_token.as_bytes())
}

/// Extract `(host, optional_port)` from an HTTP authority string
/// (`host`, `host:port`, `[::1]`, `[::1]:port`), stripping brackets from IPv6 literals.
///
/// Rejects userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`), whitespace,
/// and invalid/non-numeric ports.
pub fn extract_authority_host_port(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.chars().any(char::is_whitespace)
    {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        if host.is_empty() {
            return None;
        }
        let after = &rest[close + 1..];
        if after.is_empty() {
            return Some((host, None));
        }
        let port_str = after.strip_prefix(':')?;
        if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        return Some((host, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            if host.is_empty()
                || port_str.is_empty()
                || !port_str.chars().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            let port = port_str.parse::<u16>().ok()?;
            Some((host, Some(port)))
        }
        Some(_) => None,
        None => Some((authority, None)),
    }
}

/// Extract host (without port or brackets) from an HTTP authority string
/// (`host`, `host:port`, `[::1]`, `[::1]:port`).
///
/// Rejects userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`), whitespace,
/// and non-numeric ports.
pub fn extract_authority_host(authority: &str) -> Option<&str> {
    extract_authority_host_port(authority).map(|(host, _)| host)
}

/// Returns `true` if `host_or_authority` refers to a loopback address (`localhost`,
/// `127.0.0.0/8`, `::1`), with or without an optional `:port` suffix (and optional brackets for IPv6).
pub fn is_loopback_host(host_or_authority: &str) -> bool {
    let trimmed = host_or_authority.trim();
    if trimmed.is_empty() {
        return false;
    }
    // Accept bare IPv6 literals like `::1` as well as authority strings like `[::1]:8080`.
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let Some(host) = extract_authority_host(trimmed) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_origin_tuple(raw: &str) -> Option<(&'static str, &str, u16)> {
    let trimmed = raw.trim();
    let (scheme, default_port, authority) =
        if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
            ("http", 80u16, &trimmed[7..])
        } else if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
            ("https", 443u16, &trimmed[8..])
        } else {
            return None;
        };
    let (host, port) = extract_authority_host_port(authority)?;
    Some((scheme, host, port.unwrap_or(default_port)))
}

fn extract_allowlist_host(entry: &str) -> Option<&str> {
    let trimmed = entry.trim().trim_end_matches('/');
    if let Some((_, host, _)) = parse_origin_tuple(trimmed) {
        Some(host)
    } else {
        extract_authority_host(trimmed)
    }
}

/// Normalize reverse-proxy host/origin allowlist entries:
/// - Full `http://host[:port]` / `https://host[:port]` origin entries are preserved (lowercased,
///   trailing `/` trimmed) so explicit origin matching works end-to-end (e.g. `--allowed-host http://localhost:5173`).
/// - Bare hostnames / `host:port` entries are normalized to lowercase bare hostnames.
pub fn normalize_allowed_hosts(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            let no_slash = trimmed.trim_end_matches('/');
            if let Some((scheme, _, _)) = parse_origin_tuple(no_slash) {
                let authority = &no_slash[scheme.len() + 3..];
                return Some(format!("{scheme}://{}", authority.to_ascii_lowercase()));
            }
            extract_authority_host(no_slash).map(|h| h.to_ascii_lowercase())
        })
        .collect()
}

/// Validate an HTTP `Origin` header to block CSRF / cross-site browser attacks.
///
/// - On loopback binds: requires `Origin` to be an exact loopback `(host, port)` match
///   against the request `Host` header (blocking cross-port localhost CSRF).
/// - On non-loopback binds: requires `Origin` host to match the request `Host` header.
pub fn is_allowed_origin(origin: &str, host_header: Option<&str>, loopback_bind: bool) -> bool {
    is_allowed_origin_with_allowlist(origin, host_header, loopback_bind, &[])
}

/// Validate an HTTP `Origin` header, requiring exact loopback `(host, port)` matching against
/// `host_header` on loopback binds while also permitting explicitly allowlisted reverse-proxy
/// hostnames (matching `Host`) or explicit allowlisted full origins (`scheme://host[:port]`).
pub fn is_allowed_origin_with_allowlist(
    origin: &str,
    host_header: Option<&str>,
    loopback_bind: bool,
    allowed_hosts: &[String],
) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some((origin_scheme, origin_host, origin_effective_port)) = parse_origin_tuple(trimmed)
    else {
        return false;
    };
    let req_host_port = host_header
        .map(str::trim)
        .and_then(extract_authority_host_port);

    let explicit_origin_match = allowed_hosts.iter().any(|allowed| {
        let a = allowed.trim().trim_end_matches('/');
        parse_origin_tuple(a).is_some_and(|(s, h, p)| {
            s == origin_scheme && h.eq_ignore_ascii_case(origin_host) && p == origin_effective_port
        })
    });
    if explicit_origin_match {
        return true;
    }

    if loopback_bind {
        if is_loopback_host(origin_host) {
            let Some((req_host, req_port)) = req_host_port else {
                return false;
            };
            if !is_loopback_host(req_host) || !origin_host.eq_ignore_ascii_case(req_host) {
                return false;
            }
            let default_port = if origin_scheme == "https" { 443 } else { 80 };
            let req_effective_port = req_port.unwrap_or(default_port);
            return origin_effective_port == req_effective_port;
        }
        return allowed_hosts.iter().any(|allowed| {
            let a = allowed.trim().trim_end_matches('/');
            parse_origin_tuple(a).is_none()
                && extract_authority_host(a).is_some_and(|h| origin_host.eq_ignore_ascii_case(h))
        }) && req_host_port.is_some_and(|(rh, _)| origin_host.eq_ignore_ascii_case(rh));
    }
    req_host_port.is_some_and(|(rh, _)| origin_host.eq_ignore_ascii_case(rh))
}

/// Validate the HTTP `Host` header on loopback binds to mitigate DNS rebinding attacks.
pub fn is_allowed_host_header(host_header: &str, loopback_bind: bool) -> bool {
    is_allowed_host_header_with_allowlist(host_header, loopback_bind, &[])
}

/// Validate the HTTP `Host` header on loopback binds, also permitting explicitly allowlisted
/// reverse-proxy hostnames (including hosts extracted from full `scheme://host[:port]` entries).
pub fn is_allowed_host_header_with_allowlist(
    host_header: &str,
    loopback_bind: bool,
    allowed_hosts: &[String],
) -> bool {
    if !loopback_bind {
        return true;
    }
    let trimmed = host_header.trim();
    let Some(host) = extract_authority_host(trimmed) else {
        return false;
    };
    is_loopback_host(host)
        || allowed_hosts.iter().any(|allowed| {
            extract_allowlist_host(allowed)
                .is_some_and(|allowed_host| host.eq_ignore_ascii_case(allowed_host))
        })
}

/// Percent-decode a URL path or query component (`%XX` hex escapes -> UTF-8 lossy).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_compares_equal_and_unequal_slices() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret", b"secret-123"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn bearer_auth_validates_case_insensitive_scheme() {
        let mut headers = HashMap::new();
        headers.insert("authorization".into(), "Bearer tok-xyz".into());
        assert!(check_bearer_auth(&headers, "tok-xyz"));
        assert!(!check_bearer_auth(&headers, "tok-wrong"));

        headers.insert("authorization".into(), "bearer   tok-xyz ".into());
        assert!(check_bearer_auth(&headers, "tok-xyz"));

        headers.insert("authorization".into(), "Basic tok-xyz".into());
        assert!(!check_bearer_auth(&headers, "tok-xyz"));
    }

    #[test]
    fn loopback_host_and_origin_validation_blocks_rebinding_and_csrf() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("localhost:7799"));
        assert!(is_loopback_host("127.0.0.1:8787"));
        assert!(is_loopback_host("127.0.0.42"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]:8787"));
        assert!(!is_loopback_host("evil.com"));
        assert!(!is_loopback_host("localhost.evil.com"));
        assert!(!is_loopback_host("localhost@evil.com"));

        assert!(is_allowed_origin(
            "http://127.0.0.1:7799",
            Some("127.0.0.1:7799"),
            true
        ));
        assert!(is_allowed_origin(
            "http://[::1]:8080",
            Some("[::1]:8080"),
            true
        ));
        assert!(is_allowed_origin(
            "http://localhost:80",
            Some("localhost"),
            true
        ));
        // Cross-port / cross-host loopback CSRF and missing Host must be rejected.
        assert!(!is_allowed_origin("http://127.0.0.1:7799", None, true));
        assert!(!is_allowed_origin(
            "http://127.0.0.1:3000",
            Some("127.0.0.1:7799"),
            true
        ));
        assert!(!is_allowed_origin(
            "http://localhost:3000",
            Some("localhost:7799"),
            true
        ));
        assert!(!is_allowed_origin(
            "http://localhost:7799",
            Some("127.0.0.1:7799"),
            true
        ));
        assert!(!is_allowed_origin(
            "http://[::1]:3000",
            Some("[::1]:8080"),
            true
        ));
        assert!(!is_allowed_origin(
            "http://localhost",
            Some("localhost:7799"),
            true
        ));
        assert!(!is_allowed_origin("null", Some("127.0.0.1:7799"), true));
        assert!(!is_allowed_origin(
            "https://evil.example",
            Some("127.0.0.1:7799"),
            true
        ));
        assert!(!is_allowed_origin(
            "http://127.0.0.1:7799/path",
            Some("127.0.0.1:7799"),
            true
        ));
        // Explicitly allowlisted loopback origin survives normalize_allowed_hosts end-to-end.
        let dev_allowed = normalize_allowed_hosts(&["HTTP://LocalHost:5173/".into()]);
        assert_eq!(dev_allowed, vec!["http://localhost:5173"]);
        assert!(is_allowed_origin_with_allowlist(
            "http://localhost:5173",
            Some("127.0.0.1:7799"),
            true,
            &dev_allowed
        ));
        assert!(!is_allowed_origin_with_allowlist(
            "http://localhost:3000",
            Some("127.0.0.1:7799"),
            true,
            &dev_allowed
        ));
        assert!(!is_allowed_origin_with_allowlist(
            "https://localhost:5173",
            Some("127.0.0.1:7799"),
            true,
            &dev_allowed
        ));
        assert!(is_allowed_host_header_with_allowlist(
            "localhost:5173",
            true,
            &dev_allowed
        ));
        assert!(is_allowed_host_header_with_allowlist(
            "127.0.0.1:7799",
            true,
            &dev_allowed
        ));

        assert!(is_allowed_origin(
            "https://studio.internal:8443",
            Some("studio.internal:8443"),
            false
        ));
        assert!(!is_allowed_origin(
            "https://evil.internal",
            Some("studio.internal:8443"),
            false
        ));

        assert!(is_allowed_host_header("127.0.0.1:7799", true));
        assert!(!is_allowed_host_header("rebind.attacker.test:7799", true));
        assert!(is_allowed_host_header("studio.internal:7799", false));

        let allowed = normalize_allowed_hosts(&[
            "https://iosmux.minpeter.internal:443/".into(),
            "  studio.local  ".into(),
            "".into(),
        ]);
        assert_eq!(
            allowed,
            vec!["https://iosmux.minpeter.internal:443", "studio.local"]
        );
        assert!(is_allowed_host_header_with_allowlist(
            "iosmux.minpeter.internal",
            true,
            &allowed
        ));
        assert!(is_allowed_host_header_with_allowlist(
            "studio.local",
            true,
            &allowed
        ));
        assert!(!is_allowed_host_header_with_allowlist(
            "other.minpeter.internal",
            true,
            &allowed
        ));
        assert!(is_allowed_origin_with_allowlist(
            "https://iosmux.minpeter.internal",
            Some("iosmux.minpeter.internal"),
            true,
            &allowed
        ));
        assert!(is_allowed_origin_with_allowlist(
            "https://iosmux.minpeter.internal",
            Some("127.0.0.1:7777"),
            true,
            &allowed
        ));
        assert!(!is_allowed_origin_with_allowlist(
            "http://iosmux.minpeter.internal",
            Some("iosmux.minpeter.internal"),
            true,
            &allowed
        ));
        assert!(is_allowed_origin_with_allowlist(
            "https://studio.local",
            Some("studio.local"),
            true,
            &allowed
        ));
        assert!(!is_allowed_origin_with_allowlist(
            "https://studio.local",
            Some("127.0.0.1:7777"),
            true,
            &allowed
        ));
        assert!(!is_allowed_origin_with_allowlist(
            "https://evil.example",
            Some("iosmux.minpeter.internal"),
            true,
            &allowed
        ));
    }

    #[test]
    fn percent_decode_handles_encoded_and_passthrough_bytes() {
        assert_eq!(percent_decode("sim%20iphone%2F1"), "sim iphone/1");
        assert_eq!(percent_decode("plain-id_1"), "plain-id_1");
        assert_eq!(percent_decode("bad%ZZhex"), "bad%ZZhex");
    }
}

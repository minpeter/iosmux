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

/// Extract host (without port or brackets) from an HTTP authority string
/// (`host`, `host:port`, `[::1]`, `[::1]:port`).
///
/// Rejects userinfo (`@`), paths (`/`), queries (`?`), fragments (`#`), whitespace,
/// and non-numeric ports.
pub fn extract_authority_host(authority: &str) -> Option<&str> {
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
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        return Some(host);
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.contains(':') => {
            if host.is_empty()
                || port_str.is_empty()
                || !port_str.chars().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            Some(host)
        }
        Some(_) => None,
        None => Some(authority),
    }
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

/// Validate an HTTP `Origin` header to block CSRF / cross-site browser attacks.
///
/// - On loopback binds: requires `Origin` host to be a loopback address (`localhost`, `127.0.0.0/8`, `::1`).
/// - On non-loopback binds: requires `Origin` host to match the request `Host` header.
pub fn is_allowed_origin(origin: &str, host_header: Option<&str>, loopback_bind: bool) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let authority = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(authority) = authority else {
        return false;
    };
    let Some(origin_host) = extract_authority_host(authority) else {
        return false;
    };
    if loopback_bind {
        is_loopback_host(origin_host)
    } else {
        let Some(req_host) = host_header.map(str::trim).and_then(extract_authority_host) else {
            return false;
        };
        origin_host.eq_ignore_ascii_case(req_host)
    }
}

/// Validate the HTTP `Host` header on loopback binds to mitigate DNS rebinding attacks.
pub fn is_allowed_host_header(host_header: &str, loopback_bind: bool) -> bool {
    if !loopback_bind {
        return true;
    }
    let trimmed = host_header.trim();
    let Some(host) = extract_authority_host(trimmed) else {
        return false;
    };
    is_loopback_host(host)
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

        assert!(is_allowed_origin("http://127.0.0.1:7799", None, true));
        assert!(is_allowed_origin("http://[::1]:8080", None, true));
        assert!(!is_allowed_origin("null", None, true));
        assert!(!is_allowed_origin("https://evil.example", None, true));
        assert!(!is_allowed_origin("http://127.0.0.1:7799/path", None, true));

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
    }

    #[test]
    fn percent_decode_handles_encoded_and_passthrough_bytes() {
        assert_eq!(percent_decode("sim%20iphone%2F1"), "sim iphone/1");
        assert_eq!(percent_decode("plain-id_1"), "plain-id_1");
        assert_eq!(percent_decode("bad%ZZhex"), "bad%ZZhex");
    }
}

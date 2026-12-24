//! Minimal zero-dependency RFC 4648 base64 encoder/decoder used for MCP inline images
//! and SSH screenshot transport.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn decode(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut chunk = [0u8; 4];
    let mut chunk_len = 0usize;
    let mut total_non_ws = 0usize;
    let mut saw_pad = false;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if saw_pad {
            return Err("unexpected base64 data after padding".into());
        }
        let v = match b {
            b'=' => 255u8,
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 byte: 0x{b:02x}")),
        };
        chunk[chunk_len] = v;
        chunk_len += 1;
        total_non_ws += 1;

        if chunk_len == 4 {
            if chunk[0] == 255 || chunk[1] == 255 || (chunk[2] == 255 && chunk[3] != 255) {
                return Err("unexpected base64 padding".into());
            }
            if chunk[2] == 255 || chunk[3] == 255 {
                saw_pad = true;
            }
            let a = chunk[0] as u32;
            let b = chunk[1] as u32;
            let c = if chunk[2] == 255 { 0 } else { chunk[2] as u32 };
            let d = if chunk[3] == 255 { 0 } else { chunk[3] as u32 };
            let triple = (a << 18) | (b << 12) | (c << 6) | d;
            out.push(((triple >> 16) & 0xff) as u8);
            if chunk[2] != 255 {
                out.push(((triple >> 8) & 0xff) as u8);
            }
            if chunk[3] != 255 {
                out.push((triple & 0xff) as u8);
            }
            chunk_len = 0;
        }
    }

    if chunk_len != 0 {
        return Err(format!("invalid base64 length: {total_non_ws}"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_rfc4648_vectors() {
        for (plain, expected) in [
            (&b""[..], ""),
            (&b"f"[..], "Zg=="),
            (&b"fo"[..], "Zm8="),
            (&b"foo"[..], "Zm9v"),
            (&b"foobar"[..], "Zm9vYmFy"),
        ] {
            assert_eq!(encode(plain), expected);
            assert_eq!(decode(expected).unwrap(), plain);
        }
        assert_eq!(decode("Zm9v\nYmFy\r\n").unwrap(), b"foobar");
        assert_eq!(decode("Zg==\n  \r\n").unwrap(), b"f");
    }

    #[test]
    fn rejects_corrupt_and_midstream_padding() {
        for bad in [
            "Zm=v",
            "Zg==Zm9v",
            "Zm8=Zg==",
            "Zm8=\nZg==",
            "====",
            "A===",
            "=m9v",
            "Z=9v",
            "Zg=",
        ] {
            assert!(decode(bad).is_err(), "expected decode({bad:?}) to fail");
        }
    }
}

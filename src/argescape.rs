//! Lossless byte-string editing support for the argv line editor.
//!
//! An argument that is valid UTF-8 and free of control characters is edited
//! as plain text. Anything else is edited in an escape grammar where `\` is
//! `\\`, ordinary bytes stay visible, and every other byte is `\xNN` — so
//! control bytes, invalid UTF-8, and Unicode control characters survive a
//! round trip unchanged.

/// True when `bytes` can be edited as plain text: valid UTF-8 with no
/// control-class characters.
pub(crate) fn is_clean(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    !text.chars().any(is_control_class)
}

/// C0/C1/DEL plus U+2028, U+2029, and Cf format characters are treated as
/// control and shown as `\xNN` byte sequences.
fn is_control_class(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}' || is_format_char(c)
}

/// Unicode general category Cf (format) characters. The exact set is a
/// display decision only — it never decides whether bytes are valid.
fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891
        | 0x08E2 | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E
        | 0x2060..=0x2064 | 0x2066..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB
        | 0x110BD | 0x110CD | 0x13430..=0x13438 | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0001 | 0xE0020..=0xE007F)
}

/// Encode `bytes` for editing: `\\` for backslash, the character itself for
/// ordinary text, `\xNN` per byte for control characters and invalid UTF-8.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            out.push_str("\\\\");
            i += 1;
            continue;
        }
        match utf8_char_at(&bytes[i..]) {
            Some((c, len)) if !is_control_class(c) => {
                out.push(c);
                i += len;
            }
            Some((_, len)) => {
                for byte in &bytes[i..i + len] {
                    push_hex(&mut out, *byte);
                }
                i += len;
            }
            None => {
                push_hex(&mut out, bytes[i]);
                i += 1;
            }
        }
    }
    out
}

/// Decode an edited string back into bytes: `\\` → `\`, `\xNN` → one byte,
/// anything else → its UTF-8 bytes. Errors are limited to escape-grammar
/// violations and a NUL byte in the result; decoding to non-UTF-8 is allowed.
pub(crate) fn decode(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            None => return Err("a trailing backslash needs another character".into()),
            Some('\\') => out.push(b'\\'),
            Some('x') => {
                let high = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or_else(|| "\\x must be followed by two hex digits".to_owned())?;
                let low = chars
                    .next()
                    .and_then(|c| c.to_digit(16))
                    .ok_or_else(|| "\\x must be followed by two hex digits".to_owned())?;
                out.push(((high << 4) | low) as u8);
            }
            Some(other) => {
                return Err(format!("invalid escape '\\{other}'"));
            }
        }
    }
    if out.contains(&0) {
        return Err("an argument cannot contain a NUL byte".into());
    }
    Ok(out)
}

/// Decode the UTF-8 character starting at `bytes[0]`, if any.
fn utf8_char_at(bytes: &[u8]) -> Option<(char, usize)> {
    let limit = bytes.len().min(4);
    for len in 1..=limit {
        if let Ok(text) = std::str::from_utf8(&bytes[..len]) {
            return text.chars().next().map(|c| (c, len));
        }
    }
    None
}

fn push_hex(out: &mut String, byte: u8) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push_str("\\x");
    out.push(DIGITS[(byte >> 4) as usize] as char);
    out.push(DIGITS[(byte & 0x0f) as usize] as char);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_text_stays_plain() {
        assert!(is_clean(b"user@host"));
        assert!(is_clean("héllo wörld".as_bytes()));
        assert_eq!(encode(b"plain text"), "plain text");
        assert_eq!(decode("plain text").unwrap(), b"plain text");
    }

    #[test]
    fn dirty_bytes_are_not_plain() {
        assert!(!is_clean(b"a\tb"));
        assert!(!is_clean(&[0xff, 0x61]));
        assert!(!is_clean("\u{2028}".as_bytes()));
    }

    #[test]
    fn control_and_invalid_bytes_round_trip() {
        // NUL is excluded on purpose: it is rejected at decode time.
        for bytes in [
            b"a\tb".as_slice(),
            &[0xff, 0x61][..],
            "\u{2028}x".as_bytes(),
            &[0x7f][..],
        ] {
            assert_eq!(decode(&encode(bytes)).unwrap(), bytes, "{bytes:?}");
        }
    }

    #[test]
    fn unicode_controls_encode_byte_by_byte() {
        assert_eq!(encode("\u{2028}".as_bytes()), "\\xe2\\x80\\xa8");
        assert_eq!(encode(&[0x09]), "\\x09");
        assert_eq!(encode(&[0xff, 0x61]), "\\xffa");
    }

    #[test]
    fn backslash_round_trip_and_literal_escape_text() {
        // The four plain characters \x09 re-encode as \\x09 and decode back
        // to the same four characters, never to a tab.
        assert_eq!(encode(b"\\x09"), "\\\\x09");
        assert_eq!(decode("\\\\x09").unwrap(), b"\\x09");
        assert_eq!(encode(b"a\\b"), "a\\\\b");
        assert_eq!(decode("a\\\\b").unwrap(), b"a\\b");
    }

    #[test]
    fn decode_allows_non_utf8_results() {
        assert_eq!(decode("\\xffa").unwrap(), vec![0xff, 0x61]);
    }

    #[test]
    fn decode_rejects_grammar_errors_and_nul() {
        assert!(decode("end\\").is_err());
        assert!(decode("\\x0").is_err());
        assert!(decode("\\xzz").is_err());
        assert!(decode("\\q").is_err());
        assert!(decode("\\x00").is_err());
    }
}

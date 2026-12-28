#[cfg(test)]
mod tests;

/// Parses a list of private keys of peer-to-peer servers, in the same order as in the document.
///
/// Each line contains a key, as 64 lowercase hexadecimal digits. Empty lines and lines that start
/// with `#` are ignored.
///
/// If the list is invalid, returns a human-readable error message, which never contains any part of
/// the document.
pub fn parse_by_document_order(source: &str) -> Result<Vec<[u8; 32]>, String> {
    source
        .lines()
        .enumerate()
        .map(|(index, line)| (index + 1, line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with('#'))
        .map(|(line_number, line)| {
            parse_key(line).ok_or_else(|| {
                format!("line {line_number} isn't made of 64 lowercase hexadecimal digits")
            })
        })
        .collect::<Result<Vec<_>, _>>()
}

/// Parses a public or private key made of exactly 64 lowercase hexadecimal digits. Returns `None` if
/// it is invalid.
pub fn parse_key(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut key = [0; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..][..2], 16).unwrap_or_else(|_| unreachable!());
    }
    Some(key)
}

/// Opposite of [`parse_key`].
pub fn format_key(key: &[u8; 32]) -> String {
    key.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

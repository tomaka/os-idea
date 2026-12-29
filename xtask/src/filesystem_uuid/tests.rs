#![cfg(test)]

use super::parse;

#[test]
fn formats() {
    for (uuid, expected) in [
        (
            "01234567-89ab-CDEF-0123-456789abcdef",
            Some("0123456789abcdef0123456789abcdef"),
        ),
        ("1A2B-3C4D", Some("4d3c2b1a")),
        ("0123456789ABCDEF", Some("efcdab8967452301")),
        ("", None),
        ("1A2B3C4D", None),
        ("1A2B-3C4G", None),
        ("+A2B-3C4D", None),
        ("éé-3C4D", None),
        ("0123456789abcdef0123456789abcdef", None),
    ] {
        assert_eq!(parse(uuid).ok().as_deref(), expected, "{uuid}");
    }
}

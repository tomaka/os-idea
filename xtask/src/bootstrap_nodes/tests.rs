use super::{BootstrapNode, parse_by_document_order};
use core::{net::Ipv4Addr, num::NonZero};

#[test]
fn random_documents() {
    for _ in 0..2000 {
        let nodes = (0..rand::random_range(0..6))
            .map(|_| BootstrapNode {
                ip: Ipv4Addr::from_bits(rand::random()),
                port: rand::random::<NonZero<u16>>(),
                public_key: rand::random(),
            })
            .collect::<Vec<_>>();
        let tables = nodes
            .iter()
            .map(|node| {
                format!(
                    "[[node]]\nip = \"{}\"\nport = {}\npublic_key = \"{}\"\n",
                    node.ip,
                    node.port,
                    blake3::Hash::from_bytes(node.public_key)
                )
            })
            .collect::<Vec<_>>();
        let document = tables.concat();
        assert_eq!(parse_by_document_order(&document).unwrap(), nodes);

        // Invalidate the document in a random way.
        let Some(node) = nodes.first() else { continue };
        let other_key = blake3::Hash::from_bytes(rand::random());
        let invalid = match rand::random_range(0..11) {
            0 => format!("{document}{}", tables[0]),
            1 => format!(
                "{document}[[node]]\nip = \"{}\"\nport = 1\npublic_key = \"{other_key}\"\n",
                node.ip
            ),
            2 => document.replacen("ip =", "address =", 1),
            3 => document.replacen("public_key = \"", "public_key = \"0", 1),
            4 => document.replacen("public_key = \"", "public_key = \"é", 1),
            5 => document.replacen("ip = \"", "ip = \"1.", 1),
            6 => document.replacen("[[node]]", "[node]", 1),
            7 => document.replacen("port = ", "port = 65536 # ", 1),
            8 => document.replacen("port = ", "port = 0 # ", 1),
            9 => document.replacen("port = ", "# ", 1),
            _ => format!("foo = 1\n{document}"),
        };
        assert!(parse_by_document_order(&invalid).is_err(), "{invalid}");
    }
}

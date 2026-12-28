use super::{BootstrapNode, BootstrapNodes, parse};
use core::net::Ipv4Addr;

#[test]
fn random_documents() {
    for _ in 0..2000 {
        let nodes = (0..rand::random_range(0..6))
            .map(|_| BootstrapNode {
                ip: Ipv4Addr::from_bits(rand::random()),
                public_key: rand::random(),
            })
            .collect::<Vec<_>>();
        let tables = nodes
            .iter()
            .map(|node| {
                format!(
                    "[[node]]\nip = \"{}\"\npublic_key = \"{}\"\n",
                    node.ip,
                    blake3::Hash::from_bytes(node.public_key)
                )
            })
            .collect::<Vec<_>>();
        let document = format!(
            "zone = \"fr-par-1\"\ninstance_type = \"DEV1-S\"\n{}",
            tables.concat()
        );
        assert_eq!(
            parse(&document).unwrap(),
            BootstrapNodes {
                zone: String::from("fr-par-1"),
                instance_type: String::from("DEV1-S"),
                nodes: nodes.clone(),
            }
        );

        // Invalidate the document in a random way.
        let Some(node) = nodes.first() else { continue };
        let other_key = blake3::Hash::from_bytes(rand::random());
        let invalid = match rand::random_range(0..10) {
            0 => format!("{document}{}", tables[0]),
            1 => format!(
                "{document}[[node]]\nip = \"{}\"\npublic_key = \"{other_key}\"\n",
                node.ip
            ),
            2 => document.replacen("ip =", "address =", 1),
            3 => document.replacen("public_key = \"", "public_key = \"0", 1),
            4 => document.replacen("public_key = \"", "public_key = \"é", 1),
            5 => document.replacen("ip = \"", "ip = \"1.", 1),
            6 => document.replacen("[[node]]", "[node]", 1),
            7 => document.replacen("fr-par-1", "fr/par/1", 1),
            8 => document.replacen("instance_type", "type", 1),
            _ => format!("foo = 1\n{document}"),
        };
        assert!(parse(&invalid).is_err(), "{invalid}");
    }
}

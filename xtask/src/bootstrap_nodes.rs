use crate::p2p_private_keys;
use core::{net::Ipv6Addr, num::NonZero};

#[cfg(test)]
mod tests;

/// Node of `bootstrap-nodes.toml`. See [`parse_by_document_order`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapNode {
    /// Public IP address of the node. Always a global unicast address. The first 64 bits are
    /// different for each node.
    pub ip: Ipv6Addr,
    /// UDP port that the peer-to-peer server of the node listens on.
    pub port: NonZero<u16>,
    /// Ed25519 public key of the peer-to-peer server of the node. Different for each node.
    pub public_key: [u8; 32],
}

/// Parses the content of `bootstrap-nodes.toml`. See the `README.md` next to this file for its
/// format. The nodes are returned in the same order as in the document.
///
/// If the document is invalid, returns a human-readable error message.
pub fn parse_by_document_order(source: &str) -> Result<Vec<BootstrapNode>, String> {
    let document = toml_edit::Document::parse(source).map_err(|err| err.to_string())?;
    if let Some((field, _)) = document.iter().find(|(field, _)| *field != "node") {
        return Err(format!("unknown field `{field}`"));
    }
    let Some(tables) = document.get("node") else {
        return Ok(Vec::new());
    };
    let Some(tables) = tables.as_array_of_tables() else {
        return Err(String::from("the nodes must be written as `[[node]]`"));
    };

    let mut nodes = Vec::<BootstrapNode>::with_capacity(tables.len());
    for table in tables {
        if let Some((field, _)) = table
            .iter()
            .find(|(field, _)| !matches!(*field, "ip" | "port" | "public_key"))
        {
            return Err(format!("unknown field `{field}` in a node"));
        }

        let Some(ip) = table.get("ip").and_then(|ip| ip.as_str()) else {
            return Err(String::from("a node has no `ip`, or it isn't a string"));
        };
        let Ok(ip) = ip.parse::<Ipv6Addr>() else {
            return Err(format!("`{ip}` isn't a valid IPv6 address"));
        };
        // This notably refuses the IPv4 addresses that are mapped to IPv6 addresses.
        if ip.segments()[0] & 0xe000 != 0x2000 {
            return Err(format!("{ip} isn't a global unicast address"));
        }
        if ip.segments()[4..] == [0; 4] {
            return Err(format!(
                "{ip} is a prefix rather than the address of a node"
            ));
        }

        let Some(port) = table
            .get("port")
            .and_then(|port| port.as_integer())
            .and_then(|port| u16::try_from(port).ok())
            .and_then(NonZero::new)
        else {
            return Err(format!(
                "the node {ip} has no `port`, or it isn't an integer between 1 and 65535"
            ));
        };

        let Some(public_key_hex) = table.get("public_key").and_then(|key| key.as_str()) else {
            return Err(format!(
                "the node {ip} has no `public_key`, or it isn't a string"
            ));
        };
        let Some(public_key) = p2p_private_keys::parse_key(public_key_hex) else {
            return Err(format!(
                "the `public_key` of the node {ip} isn't made of 64 lowercase hexadecimal digits"
            ));
        };

        if let Some(other) = nodes
            .iter()
            .find(|node| node.ip.segments()[..4] == ip.segments()[..4])
        {
            return Err(format!(
                "the nodes {} and {ip} are in the same /64 prefix",
                other.ip
            ));
        }
        if nodes.iter().any(|node| node.public_key == public_key) {
            return Err(format!(
                "several nodes have the public key {public_key_hex}"
            ));
        }
        nodes.push(BootstrapNode {
            ip,
            port,
            public_key,
        });
    }
    Ok(nodes)
}

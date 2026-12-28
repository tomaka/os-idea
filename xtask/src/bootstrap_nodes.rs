use core::net::Ipv4Addr;

#[cfg(test)]
mod tests;

/// Content of `bootstrap-nodes.toml`. See [`parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapNodes {
    /// Zone of Scaleway that contains the nodes, such as `fr-par-1`.
    pub zone: String,
    /// Type of the Instances, such as `DEV1-S`.
    pub instance_type: String,
    /// List of nodes, in the same order as in the document.
    pub nodes: Vec<BootstrapNode>,
}

/// See [`BootstrapNodes::nodes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapNode {
    /// Public IP address of the node. Different for each node.
    pub ip: Ipv4Addr,
    /// X25519 public key of the `init` of the node. Different for each node.
    pub public_key: [u8; 32],
}

/// Parses the content of `bootstrap-nodes.toml`. See the `README.md` next to this file for its
/// format.
///
/// If the document is invalid, returns a human-readable error message.
pub fn parse(source: &str) -> Result<BootstrapNodes, String> {
    let document = toml_edit::Document::parse(source).map_err(|err| err.to_string())?;
    if let Some((field, _)) = document
        .iter()
        .find(|(field, _)| !matches!(*field, "zone" | "instance_type" | "node"))
    {
        return Err(format!("unknown field `{field}`"));
    }

    // These values are inserted in URLs.
    let [zone, instance_type] = ["zone", "instance_type"].map(|field| {
        match document.get(field).and_then(|value| value.as_str()) {
            Some(value)
                if !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
            {
                Ok(String::from(value))
            }
            _ => Err(format!("`{field}` is missing or invalid")),
        }
    });
    let (zone, instance_type) = (zone?, instance_type?);

    let Some(tables) = document.get("node") else {
        return Ok(BootstrapNodes {
            zone,
            instance_type,
            nodes: Vec::new(),
        });
    };
    let Some(tables) = tables.as_array_of_tables() else {
        return Err(String::from("the nodes must be written as `[[node]]`"));
    };

    let mut nodes = Vec::<BootstrapNode>::with_capacity(tables.len());
    for table in tables {
        if let Some((field, _)) = table
            .iter()
            .find(|(field, _)| !matches!(*field, "ip" | "public_key"))
        {
            return Err(format!("unknown field `{field}` in a node"));
        }

        let Some(ip) = table.get("ip").and_then(|ip| ip.as_str()) else {
            return Err(String::from("a node has no `ip`, or it isn't a string"));
        };
        let Ok(ip) = ip.parse::<Ipv4Addr>() else {
            return Err(format!("`{ip}` isn't a valid IPv4 address"));
        };

        let Some(public_key_hex) = table.get("public_key").and_then(|key| key.as_str()) else {
            return Err(format!(
                "the node {ip} has no `public_key`, or it isn't a string"
            ));
        };
        let mut public_key = [0; 32];
        if public_key_hex.len() != 64
            || !public_key_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(format!(
                "the `public_key` of the node {ip} isn't made of 64 lowercase hexadecimal digits"
            ));
        }
        for (index, byte) in public_key.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&public_key_hex[index * 2..][..2], 16)
                .unwrap_or_else(|_| unreachable!());
        }

        if nodes.iter().any(|node| node.ip == ip) {
            return Err(format!("several nodes have the IP address {ip}"));
        }
        if nodes.iter().any(|node| node.public_key == public_key) {
            return Err(format!(
                "several nodes have the public key {public_key_hex}"
            ));
        }
        nodes.push(BootstrapNode { ip, public_key });
    }
    Ok(BootstrapNodes {
        zone,
        instance_type,
        nodes,
    })
}

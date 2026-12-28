# Bootstrap nodes

A machine that joins the network for the first time doesn't know any other machine. The bootstrap
nodes are well-known machines that it can contact first, in order to discover the others.

`bootstrap-nodes.toml` contains the list of bootstrap nodes. It is included in the disk images when
they are built. Each node looks like this:

```toml
[[node]]
ip = "203.0.113.1"
port = 7467
public_key = "<64 lowercase hexadecimal digits>"
```

- `ip` is the IPv4 address at which the node can be reached. As other machines rely on it, it should
  never change.
- `port` is the UDP port that the peer-to-peer server of the node listens on. It should never change
  either.
- `public_key` is the Ed25519 public key of the peer-to-peer server of the node. It identifies the
  node, and makes it possible to verify that the machine found at this address is really the
  bootstrap node.

## Private keys

Each public key has a corresponding private key, which only the node itself and its operator should
know. Private keys must never be committed.

The `.gitignore` of this directory ignores a file named `private-keys`, which can be used to store
them. This file isn't picked up automatically: its path must be passed explicitly to the tools that
need it.

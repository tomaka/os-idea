# Bootstrap nodes

`bootstrap-nodes.toml` lists the bootstrap nodes, which are machines running Redshirt on
[Scaleway](https://www.scaleway.com). Each node has:

- `ip`: IPv4 address of the node.
- `public_key`: X25519 public key of the `init` of the node, as 64 lowercase hexadecimal digits.

The file only contains public information. The secret keys must never be committed.

## Adding a node

1. In the Scaleway console, reserve an IPv4 address in the zone written in `bootstrap-nodes.toml`.
2. Generate a secret key. This creates the file, and prints the corresponding public key:

   ```sh
   cargo run -- generate-init-secret-key <path>
   ```

   Keep a copy of this file in a safe place, as it is necessary every time the nodes are deployed.
3. Add the node to `bootstrap-nodes.toml`:

   ```toml
   [[node]]
   ip = "203.0.113.1"
   public_key = "<public key>"
   ```
4. Deploy the nodes.

## Deploying the nodes

Create a file containing a Scaleway API key that has access to Instances, Block Storage, and Object
Storage, and the ID of the project that contains the IP addresses. Keep it outside of the
repository:

```toml
access_key = "..."
secret_key = "..."
project_id = "..."
```

Then, pass this file and the secret keys of all the nodes, in any order:

```sh
cargo run -- bootnodes-deploy \
    --scaleway-credentials-path <path> \
    --init-secret-key-path <path> \
    --init-secret-key-path <path>
```

This builds the disk image of each node, shows what will change, and asks for confirmation. Then:

- Nodes whose image or Instance type has changed are replaced one after the other. **The content of
  their disk is lost.** The command doesn't check that Redshirt has booted before replacing the next
  node.
- Nodes that are no longer in `bootstrap-nodes.toml` are removed.

If the command is interrupted, running it again finishes the deployment. Don't run it several times
simultaneously.

Everything that the command creates has the `redshirt-bootstrap` tag on Scaleway, except for a
bucket named `redshirt-<project ID>`. Don't add this tag to anything else, as it would be deleted.

## Removing nodes

In order to remove a node, remove it from `bootstrap-nodes.toml` and deploy again. In order to remove
all the nodes:

```sh
cargo run -- bootnodes-destroy --scaleway-credentials-path <path>
```

The IP addresses are never released, and Scaleway continues to charge for them. Release them in the
Scaleway console if they are no longer needed.

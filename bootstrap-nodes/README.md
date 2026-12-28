# Bootstrap nodes

`bootstrap-nodes.toml` lists the bootstrap nodes, which are machines running Redshirt on
[Scaleway](https://www.scaleway.com). Each node has:

- `ip`: IPv4 address of the node.
- `public_key`: X25519 public key of the `init` of the node, as 64 lowercase hexadecimal digits.

This file only contains public information. The corresponding secret keys must never be committed.
The `.gitignore` of this directory ignores a file named `private-keys`, which is the recommended
place for storing them. This file isn't picked up automatically: its path must always be passed to
the commands below.

## Adding a node

1. In the Scaleway console, reserve an IPv4 address in the zone written in `bootstrap-nodes.toml`.
2. Generate a secret key. This adds it to `private-keys`, and prints the corresponding public key:

   ```sh
   cargo run -- generate-init-secret-key bootstrap-nodes/private-keys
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

Then, from the root of the repository:

```sh
cargo run -- bootnodes-deploy \
    --scaleway-credentials-path <path> \
    --init-secret-keys-path bootstrap-nodes/private-keys
```

`private-keys` must contain the secret key of every node, in any order, with one key per line. The
other keys are ignored.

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

In order to remove a node, remove it from `bootstrap-nodes.toml` and deploy again. In order to
remove all the nodes:

```sh
cargo run -- bootnodes-destroy --scaleway-credentials-path <path>
```

The IP addresses are never released, and Scaleway continues to charge for them. Release them in the
Scaleway console if they are no longer needed.

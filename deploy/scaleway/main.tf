# Runs Redshirt on Scaleway Instances, using OpenTofu.
#
# First, create a file named `terraform.tfvars` next to this one. It is ignored by git, and can also
# contain any of the other variables below:
#
#     access_key = "..."
#     secret_key = "..."
#     project_id = "..."
#
# Then, from the root of the repository, use `cargo run -- deploy`. For example, for two nodes:
#
#     cargo run -- deploy --node alice=<path to a secret key> --node bob=<path to a secret key>
#
# This builds the disk images and applies this configuration. The list always describes all the
# nodes: running `deploy` again without one of them removes it. If the image of a node has changed,
# this replaces its disk and its Instance, and everything stored on the disk is lost. Its IP address
# stays the same.
#
# `cargo run -- destroy` removes everything.

terraform {
  required_version = ">= 1.6"

  required_providers {
    scaleway = {
      source  = "scaleway/scaleway"
      version = "~> 2.96"
    }
  }
}

variable "access_key" {
  description = "Access key of the Scaleway API key."
  type        = string
}

variable "secret_key" {
  description = "Secret key of the Scaleway API key."
  type        = string
  sensitive   = true
}

variable "project_id" {
  description = "ID of the Scaleway Project where everything is created."
  type        = string
}

variable "nodes" {
  description = "Path to the qcow2 disk image of each node, by name of node. Set by `xtask`."
  type        = map(string)
}

variable "zone" {
  description = "Availability Zone where everything is created."
  type        = string
  default     = "fr-par-1"
}

variable "instance_type" {
  description = "Commercial type of the Instances. Must be an x86-64 one."
  type        = string
  default     = "DEV1-S"
}

provider "scaleway" {
  access_key = var.access_key
  secret_key = var.secret_key
  project_id = var.project_id
  zone       = var.zone
  # A snapshot can only be imported from a bucket of the same region. The region is the zone
  # without its number.
  region = join("-", slice(split("-", var.zone), 0, 2))
}

# Changes whenever the content of the image changes. The resources below that are derived from the
# image refer to it in `replace_triggered_by`, as the provider doesn't replace them by itself.
resource "terraform_data" "image" {
  for_each = var.nodes
  input    = filesha256(each.value)
}

# The names of buckets are shared between all the users of Scaleway, and must thus be unique. The
# `id` of this resource is a random UUID that never changes.
resource "terraform_data" "bucket_suffix" {}

resource "scaleway_object_bucket" "images" {
  name = "redshirt-${terraform_data.bucket_suffix.id}"
}

resource "scaleway_object" "image" {
  for_each = var.nodes
  bucket   = scaleway_object_bucket.images.name
  key      = "${each.key}.qcow2"
  file     = each.value

  lifecycle {
    replace_triggered_by = [terraform_data.image[each.key]]
  }
}

resource "scaleway_block_snapshot" "image" {
  for_each = var.nodes
  name     = "redshirt-${each.key}"

  import {
    bucket = scaleway_object_bucket.images.name
    key    = scaleway_object.image[each.key].key
  }

  # The default of 5 minutes might be too short for importing an image.
  timeouts = {
    create = "30m"
  }

  lifecycle {
    replace_triggered_by = [terraform_data.image[each.key]]
  }
}

resource "scaleway_block_volume" "root" {
  for_each    = var.nodes
  name        = "redshirt-${each.key}"
  snapshot_id = scaleway_block_snapshot.image[each.key].id
  iops        = 5000

  lifecycle {
    replace_triggered_by = [terraform_data.image[each.key]]
  }
}

resource "scaleway_instance_ip" "node" {
  for_each = var.nodes
  type     = "routed_ipv4"
}

resource "scaleway_instance_server" "node" {
  for_each = var.nodes
  name     = "redshirt-${each.key}"
  type     = var.instance_type
  ip_id    = scaleway_instance_ip.node[each.key].id

  root_volume {
    volume_id   = scaleway_block_volume.root[each.key].id
    volume_type = "sbs_volume"
    # The volume is already deleted by `scaleway_block_volume`.
    delete_on_termination = false
  }

  lifecycle {
    replace_triggered_by = [terraform_data.image[each.key]]
  }
}

output "ip_addresses" {
  description = "Public IPv4 address of each node."
  value       = { for node, ip in scaleway_instance_ip.node : node => ip.address }
}

# Runs Redshirt on a Scaleway Instance, using OpenTofu.
#
# First, create a file named `terraform.tfvars` next to this one. It is ignored by git, and can also
# contain any of the other variables below:
#
#     access_key = "..."
#     secret_key = "..."
#     project_id = "..."
#
# Then, from the root of the repository, `cargo run -- deploy --init-secret-key-path <path>` builds
# the disk image and applies this configuration, and `cargo run -- destroy` removes everything.
#
# After modifying Redshirt, run `deploy` again with the same key. If the image has changed, this
# replaces the disk and the Instance, and everything stored on the disk is lost. The IP address
# stays the same.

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

variable "zone" {
  description = "Availability Zone where everything is created."
  type        = string
  default     = "fr-par-1"
}

variable "instance_type" {
  description = "Commercial type of the Instance. Must be an x86-64 one."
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

locals {
  # Written by `cargo run -- build --target x86_64-uefi-qcow2`.
  image_path = "${path.module}/../../target/image-x86_64-uefi.qcow2"
}

# Changes whenever the content of the image changes. The resources below that are derived from the
# image refer to it in `replace_triggered_by`, as the provider doesn't replace them by itself.
resource "terraform_data" "image" {
  # `destroy` also evaluates this, and must work even if the image no longer exists.
  input = try(filesha256(local.image_path), null)

  lifecycle {
    precondition {
      condition     = fileexists(local.image_path)
      error_message = "The disk image must be built first. Please use `cargo run -- deploy`."
    }
  }
}

# The names of buckets are shared between all the users of Scaleway, and must thus be unique. The
# `id` of this resource is a random UUID that never changes.
resource "terraform_data" "bucket_suffix" {}

resource "scaleway_object_bucket" "images" {
  name = "redshirt-${terraform_data.bucket_suffix.id}"
}

resource "scaleway_object" "image" {
  bucket = scaleway_object_bucket.images.name
  key    = "redshirt.qcow2"
  file   = local.image_path

  lifecycle {
    replace_triggered_by = [terraform_data.image]
  }
}

resource "scaleway_block_snapshot" "image" {
  name = "redshirt"

  import {
    bucket = scaleway_object_bucket.images.name
    key    = scaleway_object.image.key
  }

  # The default of 5 minutes might be too short for importing an image.
  timeouts = {
    create = "30m"
  }

  lifecycle {
    replace_triggered_by = [terraform_data.image]
  }
}

resource "scaleway_block_volume" "root" {
  name        = "redshirt"
  snapshot_id = scaleway_block_snapshot.image.id
  iops        = 5000

  lifecycle {
    replace_triggered_by = [terraform_data.image]
  }
}

resource "scaleway_instance_ip" "redshirt" {
  type = "routed_ipv4"
}

resource "scaleway_instance_server" "redshirt" {
  name  = "redshirt"
  type  = var.instance_type
  ip_id = scaleway_instance_ip.redshirt.id

  root_volume {
    volume_id   = scaleway_block_volume.root.id
    volume_type = "sbs_volume"
    # The volume is already deleted by `scaleway_block_volume`.
    delete_on_termination = false
  }

  lifecycle {
    replace_triggered_by = [terraform_data.image]
  }
}

output "ip_address" {
  description = "Public IPv4 address of the Instance."
  value       = scaleway_instance_ip.redshirt.address
}

# A GKE cluster with a dedicated node service account, Workload Identity and Dataplane V2
# (which enforces NetworkPolicy, needed for the router and judge isolation checks).
# Node pools are created by the caller through var.node_pools.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 8.0, < 9.0" # the first CI validation resolved 8.12.0
    }
  }
}

variable "project_id" { type = string }
variable "region" { type = string }
variable "name" { type = string }

variable "cluster_version" {
  type        = string
  default     = null
  description = "Minimum control plane version. Null lets the release channel choose."
}

variable "release_channel" {
  type    = string
  default = "REGULAR"
}

variable "network" {
  type    = string
  default = "default"
}

variable "node_pools" {
  description = "Node pools keyed by name."
  type = map(object({
    machine_type = string
    node_count   = number
    labels       = optional(map(string), {})
    taints = optional(list(object({
      key    = string
      value  = string
      effect = string
    })), [])
    gvisor_sandbox = optional(bool, false)
  }))
}

variable "node_sa_name" {
  type    = string
  default = "gke-node"
}

resource "google_service_account" "node" {
  project      = var.project_id
  account_id   = var.node_sa_name
  display_name = "GKE nodes for ${var.name}"
}

# Logging, monitoring and nothing else. Image pulls are granted by the caller on its repository.
resource "google_project_iam_member" "node_default" {
  project = var.project_id
  role    = "roles/container.defaultNodeServiceAccount"
  member  = "serviceAccount:${google_service_account.node.email}"
}

resource "google_container_cluster" "this" {
  project  = var.project_id
  name     = var.name
  location = var.region
  network  = var.network

  remove_default_node_pool = true
  initial_node_count       = 1
  deletion_protection      = false # set true for a long-lived cluster

  min_master_version = var.cluster_version

  release_channel {
    channel = var.release_channel
  }

  datapath_provider = "ADVANCED_DATAPATH" # Dataplane V2

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  node_config {
    service_account = google_service_account.node.email
  }
}

resource "google_container_node_pool" "pools" {
  for_each = var.node_pools

  project    = var.project_id
  name       = each.key
  location   = var.region
  cluster    = google_container_cluster.this.name
  node_count = each.value.node_count

  node_config {
    machine_type    = each.value.machine_type
    service_account = google_service_account.node.email
    labels          = each.value.labels
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]

    dynamic "taint" {
      for_each = each.value.taints
      content {
        key    = taint.value.key
        value  = taint.value.value
        effect = taint.value.effect
      }
    }

    dynamic "sandbox_config" {
      for_each = each.value.gvisor_sandbox ? [1] : []
      content {
        type = "gvisor"
      }
    }

    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }

    workload_metadata_config {
      mode = "GKE_METADATA"
    }
  }
}

output "cluster_name" { value = google_container_cluster.this.name }
output "datapath_provider" { value = google_container_cluster.this.datapath_provider }
output "min_master_version" { value = google_container_cluster.this.min_master_version }
output "node_pools" {
  value = {
    for k, p in google_container_node_pool.pools : k => {
      machine_type = p.node_config[0].machine_type
      taint_keys   = [for t in p.node_config[0].taint : t.key]
      gvisor       = length(p.node_config[0].sandbox_config) > 0
    }
  }
}
output "node_sa_email" { value = google_service_account.node.email }
output "workload_pool" { value = "${var.project_id}.svc.id.goog" }
output "get_credentials" {
  value = "gcloud container clusters get-credentials ${google_container_cluster.this.name} --region ${var.region} --project ${var.project_id}"
}

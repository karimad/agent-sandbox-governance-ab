# Stack B on GKE: the GCP resources Agent Substrate needs, mirroring what substrate-gke's
# setup-gcp creates (https://github.com/ai-on-gke/substrate-gke, tools/setup-gcp/README.md):
# a GKE >= 1.37 cluster with Workload Identity and Dataplane V2, system node pools, a snapshot
# bucket, a microVM asset bucket, a snapshot transfer service account and the IAM bindings.
#
# Substrate and ax themselves are installed afterwards with deploy/stack-b/install.sh gke (it runs the
# upstream substrate-gke wizard, then ax install). Substrate brings its own gVisor (runsc) through a SandboxConfig,
# so the nodes do not need GKE Sandbox.
#
# Not applied against a real project here: validated only with terraform validate. Check the
# table in setup-gcp's README before relying on the IAM list, because it changes between releases.

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 8.0, < 9.0"
    }
  }
}

variable "project_id" { type = string }

variable "region" {
  type    = string
  default = "europe-west1"
}

variable "name" {
  type    = string
  default = "substrate-b"
}

variable "bucket_name" {
  type        = string
  description = "Snapshot bucket name (globally unique, 54 characters or fewer). The asset bucket is NAME-assets."
}

variable "cluster_version" {
  type        = string
  default     = "1.37"
  description = "GKE 1.37 is the minimum setup-gcp supports, for the control plane and every node pool."
}

variable "worker_machine_type" {
  type    = string
  default = "n4-standard-8"
}

variable "worker_node_count" {
  type    = number
  default = 1
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "this" {
  project_id = var.project_id
}

locals {
  wi_pool   = "${var.project_id}.svc.id.goog"
  wi_prefix = "principal://iam.googleapis.com/projects/${data.google_project.this.number}/locations/global/workloadIdentityPools/${local.wi_pool}/subject/ns/ate-system/sa"
  atelet    = "${local.wi_prefix}/atelet"
  ate_api   = "${local.wi_prefix}/ate-api-server"
}

module "cluster" {
  source          = "../modules/gke-cluster"
  project_id      = var.project_id
  region          = var.region
  name            = var.name
  cluster_version = var.cluster_version
  release_channel = "RAPID"
  node_sa_name    = "ate-gke-node"

  node_pools = {
    ate-system-infra = {
      machine_type = "e2-standard-4"
      node_count   = 1
      labels       = { "ate.dev/workloadType" = "ate-system-infra" }
      taints       = [{ key = "ate.dev/workloadType", value = "ate-system-infra", effect = "NO_SCHEDULE" }]
    }
    ate-postgres = {
      machine_type = "e2-standard-4" # the bundled PostgreSQL requests 2 CPUs
      node_count   = 1
      labels       = { "ate.dev/workloadType" = "ate-postgres" }
      taints       = [{ key = "ate.dev/workloadType", value = "ate-postgres", effect = "NO_SCHEDULE" }]
    }
    workers = {
      machine_type = var.worker_machine_type
      node_count   = var.worker_node_count
    }
  }
}

resource "google_artifact_registry_repository" "images" {
  project       = var.project_id
  location      = var.region
  repository_id = "${var.name}-images"
  format        = "DOCKER"
}

resource "google_storage_bucket" "snapshots" {
  project                     = var.project_id
  name                        = var.bucket_name
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}

resource "google_storage_bucket" "assets" {
  project                     = var.project_id
  name                        = "${var.bucket_name}-assets"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
}

resource "google_service_account" "snapshot_transfer" {
  project      = var.project_id
  account_id   = "ate-snapshot-transfer"
  display_name = "Substrate snapshot transfer"
}

# Image pulls: nodes and atelet read the repository.
resource "google_artifact_registry_repository_iam_member" "nodes_pull" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${module.cluster.node_sa_email}"
}

resource "google_artifact_registry_repository_iam_member" "atelet_pull" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.reader"
  member     = local.atelet
}

# Snapshot bucket: ate-api-server and the transfer service account.
resource "google_storage_bucket_iam_member" "api_object_admin" {
  bucket = google_storage_bucket.snapshots.name
  role   = "roles/storage.objectAdmin"
  member = local.ate_api
}

resource "google_storage_bucket_iam_member" "api_bucket_viewer" {
  bucket = google_storage_bucket.snapshots.name
  role   = "roles/storage.bucketViewer"
  member = local.ate_api
}

resource "google_storage_bucket_iam_member" "transfer_object_admin" {
  bucket = google_storage_bucket.snapshots.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.snapshot_transfer.email}"
}

resource "google_storage_bucket_iam_member" "transfer_bucket_viewer" {
  bucket = google_storage_bucket.snapshots.name
  role   = "roles/storage.bucketViewer"
  member = "serviceAccount:${google_service_account.snapshot_transfer.email}"
}

# ate-api-server impersonates the transfer account for per-actor downscoped snapshot credentials.
resource "google_service_account_iam_member" "api_token_creator" {
  service_account_id = google_service_account.snapshot_transfer.name
  role               = "roles/iam.serviceAccountTokenCreator"
  member             = local.ate_api
}

# Asset bucket: atelet reads microVM assets. atelet gets no role on the snapshot bucket.
resource "google_storage_bucket_iam_member" "atelet_assets" {
  bucket = google_storage_bucket.assets.name
  role   = "roles/storage.objectViewer"
  member = local.atelet
}

output "get_credentials" { value = module.cluster.get_credentials }
output "image_repository" { value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.images.repository_id}" }
output "snapshot_location" { value = "gs://${google_storage_bucket.snapshots.name}/" }
output "snapshot_transfer_gsa_name" { value = google_service_account.snapshot_transfer.account_id }
output "next_step" { value = "Run get_credentials, then CONFIRM_CONTEXT=\"$(kubectl config current-context)\" deploy/stack-b/install.sh gke. Keep the snapshot location and the snapshot transfer GSA name from the outputs above at hand for the wizard." }

# Stack A on GKE: cluster, an Artifact Registry repository for the sandbox runtime image, and an
# optional gVisor node pool (GKE Sandbox) that sandbox pods can select with
# runtimeClassName: gvisor. After `terraform apply`, install the stack A components on the
# cluster (the install script for it is not written yet).
#
# Not applied against a real project in this repository: validated only with terraform validate.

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
  default = "sandbox-a"
}

variable "enable_gvisor_pool" {
  type        = bool
  default     = true
  description = "Add a GKE Sandbox (gVisor) node pool for the sandbox pods."
}

provider "google" {
  project = var.project_id
  region  = var.region
}

module "cluster" {
  source     = "../modules/gke-cluster"
  project_id = var.project_id
  region     = var.region
  name       = var.name

  node_pools = merge(
    {
      general = {
        machine_type = "e2-standard-4"
        node_count   = 1 # per zone: a regional cluster creates this many in each zone
      }
    },
    var.enable_gvisor_pool ? {
      sandbox = {
        machine_type   = "e2-standard-4"
        node_count     = 1
        gvisor_sandbox = true
        labels         = { "workload" = "sandbox" }
      }
    } : {}
  )
}

resource "google_artifact_registry_repository" "images" {
  project       = var.project_id
  location      = var.region
  repository_id = "${var.name}-images"
  format        = "DOCKER"
}

resource "google_artifact_registry_repository_iam_member" "nodes_pull" {
  project    = var.project_id
  location   = var.region
  repository = google_artifact_registry_repository.images.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${module.cluster.node_sa_email}"
}

output "get_credentials" { value = module.cluster.get_credentials }
output "image_repository" { value = "${var.region}-docker.pkg.dev/${var.project_id}/${google_artifact_registry_repository.images.repository_id}" }
output "runtime_class_hint" { value = var.enable_gvisor_pool ? "Set runtimeClassName: gvisor in the SandboxTemplate; GKE adds the gvisor RuntimeClass." : "No gVisor pool: sandbox pods use the default runtime." }

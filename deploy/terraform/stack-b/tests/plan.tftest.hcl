# Plan-level checks with a mocked provider: no cloud account, nothing is created.
# They check what this configuration asks for, not what GCP does with it.

mock_provider "google" {}

variables {
  project_id  = "test-project"
  bucket_name = "test-snapshots"
}

run "stack_b_plan" {
  command = plan

  assert {
    condition     = module.cluster.datapath_provider == "ADVANCED_DATAPATH"
    error_message = "Dataplane V2 must be on: NetworkPolicy enforcement depends on it."
  }

  assert {
    condition     = module.cluster.min_master_version == "1.37"
    error_message = "Substrate on GKE needs 1.37 or newer."
  }

  assert {
    condition     = toset(keys(module.cluster.node_pools)) == toset(["ate-system-infra", "ate-postgres", "workers"])
    error_message = "Expected the two system pools and the worker pool."
  }

  assert {
    condition     = contains(module.cluster.node_pools["ate-system-infra"].taint_keys, "ate.dev/workloadType") && contains(module.cluster.node_pools["ate-postgres"].taint_keys, "ate.dev/workloadType")
    error_message = "System pools must be tainted so nothing else schedules there."
  }

  assert {
    condition     = length(module.cluster.node_pools["workers"].taint_keys) == 0 && !module.cluster.node_pools["workers"].gvisor
    error_message = "Workers carry no taint and do not use GKE Sandbox: Substrate brings its own gVisor."
  }

  assert {
    condition     = google_storage_bucket.snapshots.public_access_prevention == "enforced" && google_storage_bucket.assets.public_access_prevention == "enforced"
    error_message = "Buckets must block public access."
  }

  assert {
    condition     = google_storage_bucket.assets.name == "test-snapshots-assets"
    error_message = "The asset bucket is NAME-assets."
  }

  assert {
    condition     = endswith(google_storage_bucket_iam_member.atelet_assets.member, "/ns/ate-system/sa/atelet") && google_storage_bucket_iam_member.atelet_assets.bucket == "test-snapshots-assets"
    error_message = "atelet may read only the asset bucket."
  }

  assert {
    condition     = endswith(google_storage_bucket_iam_member.api_object_admin.member, "/ns/ate-system/sa/ate-api-server") && google_storage_bucket_iam_member.api_object_admin.bucket == "test-snapshots"
    error_message = "ate-api-server administers objects in the snapshot bucket."
  }

  assert {
    condition     = google_service_account.snapshot_transfer.account_id == "ate-snapshot-transfer"
    error_message = "The transfer account name is the default Substrate expects."
  }
}

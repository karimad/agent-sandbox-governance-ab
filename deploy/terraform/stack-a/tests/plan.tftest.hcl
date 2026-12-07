# Plan-level checks with a mocked provider: no cloud account, nothing is created.

mock_provider "google" {}

variables {
  project_id = "test-project"
}

run "with_gvisor_pool" {
  command = plan

  assert {
    condition     = module.cluster.datapath_provider == "ADVANCED_DATAPATH"
    error_message = "Dataplane V2 must be on: the router and judge isolation depend on NetworkPolicy."
  }

  assert {
    condition     = toset(keys(module.cluster.node_pools)) == toset(["general", "sandbox"])
    error_message = "Expected a general pool and a sandbox pool."
  }

  assert {
    condition     = module.cluster.node_pools["sandbox"].gvisor && !module.cluster.node_pools["general"].gvisor
    error_message = "Only the sandbox pool uses GKE Sandbox."
  }
}

run "without_gvisor_pool" {
  command = plan

  variables {
    enable_gvisor_pool = false
  }

  assert {
    condition     = toset(keys(module.cluster.node_pools)) == toset(["general"])
    error_message = "Turning the gVisor pool off must leave only the general pool."
  }
}

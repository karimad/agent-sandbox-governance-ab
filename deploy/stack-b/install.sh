#!/usr/bin/env bash
# Install stack B (Agent Substrate + google/ax) and the in-cluster LLMs it uses.
#
#   kind  Local cluster through upstream `make e2e-setup` (what the stack-b-battery workflow runs).
#         Needs docker, go, git, make, kubectl.
#   gke   An existing GKE cluster (for example the one from deploy/terraform/stack-b). Substrate itself is
#         installed by the upstream ai-on-gke/substrate-gke wizard, which is interactive, so this mode
#         runs its preflight and then the wizard; run it from a terminal. `ax install` and the LLM
#         manifests follow once the wizard finishes. Needs gcloud, kubectl, go, git, make and the ax CLI.
#
# Usage:
#   deploy/stack-b/install.sh kind [--with-judge]
#   CONFIRM_CONTEXT="$(kubectl config current-context)" deploy/stack-b/install.sh gke [--with-judge]
set -euo pipefail

mode="${1:-}"
WITH_JUDGE=0
[ "${2:-}" = "--with-judge" ] && WITH_JUDGE=1

AX_NS="${AX_NS:-ax-system}"
AX_REF="${AX_REF:-main}"                 # upstream e2e-setup is what the battery workflow uses on main
WORK_DIR="${WORK_DIR:-$(mktemp -d)}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

need() {
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
  done
}

apply_llms() {
  kubectl apply -f "$root/stack-b/llm.yaml"
  kubectl -n "$AX_NS" rollout status deployment/llm --timeout=600s
  if [ "$WITH_JUDGE" = 1 ]; then
    kubectl apply -f "$root/k8s/judge.yaml"
    kubectl -n judge rollout status deployment/judge --timeout=900s
  fi
}

case "$mode" in
  kind)
    need docker go git make kubectl
    git clone -q --depth 1 --branch "$AX_REF" https://github.com/google/ax.git "$WORK_DIR/ax"
    cd "$WORK_DIR/ax"
    SKIP_REMOTE_KIND=true AX_WORKER_REPLICAS=2 make e2e-setup
    set -a; . .tmp/e2e.env; set +a
    echo "KUBECONFIG=$KUBECONFIG"
    echo "AX_BIN=$AX_BIN"
    echo "TASK_IMAGE=$AX_E2E_TASK_IMAGE"
    apply_llms
    ;;
  gke)
    need gcloud kubectl go git make ax
    ctx="$(kubectl config current-context)"
    if [ "${CONFIRM_CONTEXT:-}" != "$ctx" ]; then
      echo "kubectl points at '$ctx'. Re-run with CONFIRM_CONTEXT='$ctx' to install there." >&2
      exit 1
    fi
    # The wizard checks that the control plane and every node pool run GKE 1.37 or newer.
    git clone -q --depth 1 https://github.com/ai-on-gke/substrate-gke.git "$WORK_DIR/substrate-gke"
    cd "$WORK_DIR/substrate-gke"
    make doctor
    echo "Starting the interactive Substrate installer. Choose the existing cluster '$ctx' when asked."
    make run
    ax ctx "$ctx"
    ax install
    apply_llms
    ;;
  *)
    echo "usage: $0 kind|gke [--with-judge]" >&2
    exit 2
    ;;
esac

echo "stack B installed ($mode). Next: ax apply -f stack-b/gateway.yaml (replace __TASK_IMAGE__ with a digest-pinned ax-runner image)."

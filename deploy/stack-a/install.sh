#!/usr/bin/env bash
# Install stack A (agent-sandbox controller, router, gateway, template, warm pool) on the cluster
# that kubectl currently points at. The same steps run in the stack-a-battery workflow.
#
# Needs: kubectl, helm, and a cluster whose CNI enforces NetworkPolicy (GKE Dataplane V2, Cilium, ...).
# The sandbox runtime image must already be pullable by the nodes. Build it from the Dockerfile at the
# repository root, then push it to your registry (or `kind load docker-image` / `k3d image import`).
#
# Usage:
#   CONFIRM_CONTEXT="$(kubectl config current-context)" IMAGE=registry.example/runtime:dev \
#     deploy/stack-a/install.sh [--with-judge]
set -euo pipefail

ENVOY_GATEWAY_VERSION="${ENVOY_GATEWAY_VERSION:-v1.10.0}"
IMAGE="${IMAGE:-agent-sandbox-local/runtime:dev}"
DEMO_NAMESPACE="${DEMO_NAMESPACE:-agent-sandbox-demo}"
WITH_JUDGE=0
[ "${1:-}" = "--with-judge" ] && WITH_JUDGE=1

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

for tool in kubectl helm; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done

ctx="$(kubectl config current-context)"
if [ "${CONFIRM_CONTEXT:-}" != "$ctx" ]; then
  echo "kubectl points at '$ctx'. Re-run with CONFIRM_CONTEXT='$ctx' to install there." >&2
  exit 1
fi

echo "Installing stack A on '$ctx' with runtime image '$IMAGE'"

kubectl apply --server-side -f "$root/k8s/agent-sandbox-controller.yaml"
kubectl -n agent-sandbox-system rollout status deployment/agent-sandbox-controller --timeout=180s

kubectl create namespace "$DEMO_NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f "$root/k8s/sandbox_router.yaml"
kubectl apply -f "$root/k8s/router-label-lock.yaml"
kubectl -n agent-sandbox-system rollout status deployment/sandbox-router-deployment --timeout=120s

# Gateway in front of the router; a NetworkPolicy drops any other pod that calls the router directly.
helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version "$ENVOY_GATEWAY_VERSION" \
  -n envoy-gateway-system --create-namespace --wait --timeout 300s
kubectl apply -f "$root/k8s/gateway.yaml"
kubectl -n agent-sandbox-system wait --for=condition=Programmed gateway/sandbox-gateway --timeout=180s
kubectl apply -f "$root/k8s/router-netpol.yaml"

# The template names the default image; substitute yours when it differs.
sed "s#agent-sandbox-local/runtime:dev#${IMAGE}#" "$root/k8s/python-sandbox-template.yaml" | kubectl apply -f -
kubectl apply -f "$root/k8s/python-sandbox-warmpool.yaml"

for _ in $(seq 1 60); do
  ready="$(kubectl -n "$DEMO_NAMESPACE" get sandboxwarmpool -o jsonpath='{.items[0].status.readyReplicas}' 2>/dev/null || echo 0)"
  [ "${ready:-0}" = "1" ] && break
  sleep 5
done
[ "${ready:-0}" = "1" ] || { echo "warm pool did not become ready" >&2; kubectl -n "$DEMO_NAMESPACE" get pods >&2; exit 1; }

if [ "$WITH_JUDGE" = 1 ]; then
  kubectl apply -f "$root/k8s/judge.yaml"
  kubectl -n judge rollout status deployment/judge --timeout=900s
fi

kubectl -n agent-sandbox-system get gateway sandbox-gateway
echo "stack A is ready on '$ctx'"

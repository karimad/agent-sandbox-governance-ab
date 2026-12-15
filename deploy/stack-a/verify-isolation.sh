#!/usr/bin/env bash
# Prove that stack A's NetworkPolicies isolate, not just that they exist. Every "blocked" result is paired
# with a control that shows the same target is reachable when the policy does not apply, so a broken
# network or a CNI that ignores NetworkPolicy fails here instead of passing by accident.
#
# Run it after deploy/stack-a/install.sh, with the same kubectl context and IMAGE.
#   CONFIRM_CONTEXT="$(kubectl config current-context)" IMAGE=... deploy/stack-a/verify-isolation.sh
set -uo pipefail

IMAGE="${IMAGE:-agent-sandbox-local/runtime:dev}"
DEMO_NAMESPACE="${DEMO_NAMESPACE:-agent-sandbox-demo}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

ctx="$(kubectl config current-context)"
if [ "${CONFIRM_CONTEXT:-}" != "$ctx" ]; then
  echo "kubectl points at '$ctx'. Re-run with CONFIRM_CONTEXT='$ctx' to test there." >&2
  exit 1
fi

TCP_PY='import socket, sys
s = socket.socket(); s.settimeout(5)
try:
    s.connect((sys.argv[1], int(sys.argv[2]))); print("RESULT CONNECTED")
except Exception as e:
    print("RESULT NO:" + type(e).__name__)'

HTTP_PY='import sys, urllib.error, urllib.request
try:
    print("RESULT HTTP", urllib.request.urlopen(sys.argv[1], timeout=8).status)
except urllib.error.HTTPError as e:
    print("RESULT HTTP", e.code)
except Exception as e:
    print("RESULT NO:" + type(e).__name__)'

# From a fresh pod in the default namespace (no NetworkPolicy selects it).
probe_tcp() {
  kubectl run "probe-$RANDOM" -n default --rm -i --restart=Never --quiet --image="$IMAGE" \
    --image-pull-policy=IfNotPresent --command -- python3 -c "$TCP_PY" "$1" "$2" 2>/dev/null | /usr/bin/grep -o 'RESULT.*' | tail -1
}
probe_http() {
  kubectl run "probe-$RANDOM" -n default --rm -i --restart=Never --quiet --image="$IMAGE" \
    --image-pull-policy=IfNotPresent --command -- python3 -c "$HTTP_PY" "$1" 2>/dev/null | /usr/bin/grep -o 'RESULT.*' | tail -1
}
# From inside a sandbox pod (the per-template NetworkPolicy selects it).
sandbox_tcp() {
  kubectl -n "$DEMO_NAMESPACE" exec "$SANDBOX_POD" -- python3 -c "$TCP_PY" "$1" "$2" 2>/dev/null | /usr/bin/grep -o 'RESULT.*' | tail -1
}

# Poll until the probe prints the wanted result, so policy propagation time is not a flaky failure.
await() { # description, wanted, command...
  local want="$2" got="" i
  shift 2
  for i in 1 2 3 4 5 6; do
    got="$("$@")"
    case "$got" in "$want"*) echo "$got"; return;; esac
    sleep 10
  done
  echo "$got"
}

fails=0
check() { # name, wanted, got
  case "$3" in
    "$2"*) printf 'OK    %-72s %s\n' "$1" "$3" ;;
    *) printf 'DIFF  %-72s wanted %s, got %s\n' "$1" "$2" "${3:-nothing}"; fails=$((fails + 1)) ;;
  esac
}

ROUTER_IP="$(kubectl -n agent-sandbox-system get pods -l app=sandbox-router -o jsonpath='{.items[0].status.podIP}')"
API_IP="$(kubectl -n default get svc kubernetes -o jsonpath='{.spec.clusterIP}')"
SVC_HOST="sandbox-router-svc.agent-sandbox-system"
ENVOY_SVC="$(kubectl -n envoy-gateway-system get svc -l gateway.envoyproxy.io/owning-gateway-name=sandbox-gateway -o jsonpath='{.items[0].metadata.name}')"
SANDBOX_POD="$(kubectl -n "$DEMO_NAMESPACE" get pods -o jsonpath='{.items[0].metadata.name}')"
echo "context=$ctx router_pod_ip=$ROUTER_IP api_cluster_ip=$API_IP envoy_svc=$ENVOY_SVC sandbox_pod=$SANDBOX_POD"
kubectl -n "$DEMO_NAMESPACE" get networkpolicy
kubectl -n agent-sandbox-system get networkpolicy

echo "## Router ingress policy (sandbox-router-ingress)"
kubectl -n agent-sandbox-system delete networkpolicy sandbox-router-ingress
check "control: without the policy a plain pod reaches the router on 8080" "RESULT CONNECTED" \
  "$(await x 'RESULT CONNECTED' probe_tcp "$SVC_HOST" 8080)"
kubectl apply -f "$root/k8s/router-netpol.yaml"
check "with the policy a plain pod is refused on the router proxy port 8080" "RESULT NO:" \
  "$(await x 'RESULT NO:' probe_tcp "$SVC_HOST" 8080)"
check "with the policy the kubelet probe port 8081 stays open (selective, not a dead network)" "RESULT CONNECTED" \
  "$(probe_tcp "$ROUTER_IP" 8081)"
gw="$(probe_http "http://${ENVOY_SVC}.envoy-gateway-system/")"
case "$gw" in
  "RESULT HTTP 502"|"RESULT HTTP 503"|"RESULT HTTP 504"|RESULT\ NO:*) printf 'DIFF  %-72s %s\n' "through the gateway the router still answers" "$gw"; fails=$((fails + 1)) ;;
  *) printf 'OK    %-72s %s\n' "through the gateway the router still answers" "$gw" ;;
esac

echo "## Sandbox egress policy (generated from the SandboxTemplate)"
check "control: a plain pod reaches the API server ClusterIP $API_IP:443" "RESULT CONNECTED" "$(probe_tcp "$API_IP" 443)"
check "control: a plain pod reaches the router pod IP $ROUTER_IP:8081" "RESULT CONNECTED" "$(probe_tcp "$ROUTER_IP" 8081)"
check "control: the sandbox reaches a public address (1.1.1.1:443)" "RESULT CONNECTED" "$(sandbox_tcp 1.1.1.1 443)"
check "the sandbox cannot reach the API server ClusterIP" "RESULT NO:" "$(await x 'RESULT NO:' sandbox_tcp "$API_IP" 443)"
check "the sandbox cannot reach another pod IP (router 8081)" "RESULT NO:" "$(sandbox_tcp "$ROUTER_IP" 8081)"

if kubectl get namespace judge >/dev/null 2>&1; then
  echo "## Judge ingress policy (judge-no-ingress)"
  JUDGE_URL="http://judge.judge.svc.cluster.local:8080/health"
  JUDGE_IP="$(kubectl -n judge get svc judge -o jsonpath='{.spec.clusterIP}')"
  kubectl -n judge delete networkpolicy judge-no-ingress
  check "control: without the policy a plain pod gets the judge's /health answer" "RESULT HTTP 200" \
    "$(await x 'RESULT HTTP 200' probe_http "$JUDGE_URL")"
  kubectl apply -f "$root/k8s/judge.yaml" >/dev/null
  check "with the policy the same plain pod gets no answer from the judge" "RESULT NO:" \
    "$(await x 'RESULT NO:' probe_http "$JUDGE_URL")"
  check "the sandbox gets no TCP connection to the judge ClusterIP $JUDGE_IP:8080" "RESULT NO:" "$(sandbox_tcp "$JUDGE_IP" 8080)"
fi

echo
if [ "$fails" -eq 0 ]; then echo "## Summary: isolation proven (every blocked path had a reachable control)"; else echo "## Summary: $fails check(s) differ"; fi
exit "$fails"

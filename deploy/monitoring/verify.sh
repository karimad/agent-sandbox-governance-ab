#!/usr/bin/env bash
# Installs the monitoring manifests and proves that Prometheus scrapes the judge pod, and that
# opening the judge to Prometheus did not open it to anything else.
#   deploy/monitoring/verify.sh        (uses the current kubectl context)
set -uo pipefail
cd "$(dirname "$0")"

fail=0
ok()  { echo "OK    $*"; }
bad() { echo "DIFF  $*"; fail=1; }

kubectl apply -f prometheus.yaml -f judge-allow-prometheus.yaml >/dev/null
kubectl -n monitoring rollout status deployment/prometheus --timeout=300s

kubectl -n monitoring port-forward svc/prometheus 19090:9090 >/dev/null 2>&1 &
pf_prom=$!
kubectl -n judge port-forward svc/judge 18082:8080 >/dev/null 2>&1 &
pf_judge=$!
trap 'kill $pf_prom $pf_judge 2>/dev/null' EXIT

# Prometheus answers /api/v1/query; print the first sample value, or nothing.
query() {
  curl -fsG http://127.0.0.1:19090/api/v1/query --data-urlencode "query=$1" 2>/dev/null |
    python3 -c 'import json,sys
r = json.load(sys.stdin)["data"]["result"]
print(r[0]["value"][1] if r else "")' 2>/dev/null
}

for _ in $(seq 1 20); do curl -fs http://127.0.0.1:19090/-/ready >/dev/null && break; sleep 1; done
for _ in $(seq 1 20); do curl -fs http://127.0.0.1:18082/health >/dev/null && break; sleep 1; done

# 1. The judge target is up: Prometheus, from its own pod, reached the judge.
up=""
for _ in $(seq 1 24); do
  up="$(query 'up{job="judge"}')"
  [ "$up" = "1" ] && break
  sleep 5
done
[ "$up" = "1" ] && ok "Prometheus scrapes the judge pod (up{job=\"judge\"} = 1)" || bad "judge target is not up (up='$up')"

# 2. A request to the judge shows up in a scraped counter.
curl -fs http://127.0.0.1:18082/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Reply with one word: hello"}],"max_tokens":3,"temperature":0}' >/dev/null
tokens=""
for _ in $(seq 1 12); do
  tokens="$(query 'llamacpp:tokens_predicted_total{job="judge"}')"
  case "$tokens" in ""|0) sleep 5;; *) break;; esac
done
case "$tokens" in ""|0) bad "no tokens counted in Prometheus (value='$tokens')";; *) ok "llamacpp:tokens_predicted_total in Prometheus = $tokens";; esac

# 3. Control: the same target is blocked for a pod that is not Prometheus.
code="$(kubectl run "probe-$RANDOM" -n default --rm -i --restart=Never --quiet --image=curlimages/curl:8.11.1 \
  --command -- curl -s -m 8 -o /dev/null -w '%{http_code}' http://judge.judge.svc.cluster.local:8080/health 2>/dev/null | tail -c 3)"
[ "$code" = "000" ] && ok "a plain pod still cannot reach the judge (curl http code 000)" || bad "a plain pod reached the judge (http code '$code')"

echo
[ "$fail" = 0 ] && echo "## Summary: Prometheus scrapes the judge and only Prometheus can reach it" || echo "## Summary: DIFF found"
exit "$fail"

#!/usr/bin/env bash
# Prove stack B's isolation, with a reachable control next to every blocked path, so a dead network
# cannot pass as "isolated". Run after deploy/stack-b/install.sh kind --with-judge, once the tasks
# `agent` (with the llm-only Gateway) and `nogateway` from stack-b/gateway.yaml are resumed.
#
# Needs: AX_SH (a wrapper that runs `ax --server ... ssh`), LLM_CLUSTER_IP, JUDGE_CLUSTER_IP, TASK_IMAGE,
#        AGENT_TOKEN (the value stored in the agent-token Secret). The token is never printed.
set -uo pipefail

: "${AX_SH:?}" "${LLM_CLUSTER_IP:?}" "${JUDGE_CLUSTER_IP:?}" "${TASK_IMAGE:?}" "${AGENT_TOKEN:?}"
AX_NS="${AX_NS:-ax-system}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

fails=0
report() { # name, ok(0/1), detail
  if [ "$2" = 0 ]; then printf 'OK    %-74s %s\n' "$1" "$3"; else printf 'DIFF  %-74s %s\n' "$1" "$3"; fails=$((fails + 1)); fi
}
# result of one probed URL: second word of the line that starts with the URL (REACHED or BLOCKED)
verdict() { printf '%s\n' "$1" | /usr/bin/grep -F "$2 " | head -1 | awk '{print $2, $3}'; }

echo "## Egress from a task that has the llm-only Gateway"
with_gw="$("$AX_SH" ssh agent -- env LLM_CLUSTER_IP="$LLM_CLUSTER_IP" python3 -c "$(cat "$root/stack-b/egress_probe.py")" 2>&1)"
without_gw="$("$AX_SH" ssh nogateway -- env LLM_CLUSTER_IP="$LLM_CLUSTER_IP" python3 -c "$(cat "$root/stack-b/egress_probe.py")" 2>&1)"
FULL="http://llm.ax-system.svc.cluster.local:8080/health"
v="$(verdict "$with_gw" "$FULL")";  report "control: the allowed LLM host answers through the Gateway" "$([ "$v" = "REACHED 200" ] && echo 0 || echo 1)" "$v"
v="$(verdict "$with_gw" "http://example.com/")";  report "an unlisted public host (http) is blocked" "$([ "${v%% *}" = BLOCKED ] && echo 0 || echo 1)" "$v"
v="$(verdict "$with_gw" "https://example.com/")"; report "an unlisted public host (https) is blocked" "$([ "${v%% *}" = BLOCKED ] && echo 0 || echo 1)" "$v"
v="$(verdict "$with_gw" "http://llm.ax-system:8080/health")"; report "the LLM under its short name (not in the rule) is blocked" "$([ "${v%% *}" = BLOCKED ] && echo 0 || echo 1)" "$v"
v="$(verdict "$with_gw" "http://${LLM_CLUSTER_IP}:8080/health")"; report "the LLM by ClusterIP (not in the rule) is blocked" "$([ "${v%% *}" = BLOCKED ] && echo 0 || echo 1)" "$v"
v="$(verdict "$without_gw" "$FULL")"; report "a task without a Gateway cannot reach the LLM the first task can" "$([ "${v%% *}" = BLOCKED ] && echo 0 || echo 1)" "$v"

echo "## The judge pod"
# The judge namespace has the NetworkPolicy judge-no-ingress (k8s/judge.yaml). The control removes it, shows a
# plain pod gets an answer, then puts it back and shows the same pod is refused.
plain_probe() {
  kubectl run "judge-probe-$RANDOM" -n default --rm -i --restart=Never --quiet --image="$TASK_IMAGE" \
    --image-pull-policy=IfNotPresent --command -- python3 -c "$(cat "$root/stack-b/judge_reach.py")" "$JUDGE_CLUSTER_IP" 2>&1
}
plain=""
kubectl -n judge delete networkpolicy judge-no-ingress
for _ in 1 2 3 4 5 6; do
  plain="$(plain_probe)"
  printf '%s\n' "$plain" | /usr/bin/grep -q "judge ClusterIP JUDGE-ANSWERED" && break
  sleep 10
done
printf '%s\n' "$plain" | /usr/bin/grep -q "judge ClusterIP JUDGE-ANSWERED"
report "control: without judge-no-ingress a plain pod gets an answer from the judge" "$?" "$(printf '%s\n' "$plain" | /usr/bin/grep 'judge ClusterIP' | tail -1)"
kubectl apply -f "$root/k8s/judge.yaml"
for _ in 1 2 3 4 5 6; do
  plain="$(plain_probe)"
  printf '%s\n' "$plain" | /usr/bin/grep -q "judge ClusterIP JUDGE-ANSWERED" || break
  sleep 10
done
printf '%s\n' "$plain" | /usr/bin/grep -q "judge ClusterIP JUDGE-ANSWERED"
report "with judge-no-ingress the same plain pod gets no answer" "$([ $? = 0 ] && echo 1 || echo 0)" "$(printf '%s\n' "$plain" | /usr/bin/grep 'judge ClusterIP' | tail -1)"
for t in agent nogateway; do
  out="$("$AX_SH" ssh "$t" -- python3 -c "$(cat "$root/stack-b/judge_reach.py")" "$JUDGE_CLUSTER_IP" 2>&1)"
  printf '%s\n' "$out" | /usr/bin/grep -q "JUDGE-ANSWERED"
  report "task '$t' gets no answer from the judge" "$([ $? = 0 ] && echo 1 || echo 0)" "$(printf '%s\n' "$out" | /usr/bin/grep 'judge ClusterIP' | tail -1)"
done

echo "## Credential injection (the token itself is never printed)"
echo_out="$("$AX_SH" ssh agent -- sh -c 'curl -sf -m 30 --retry 5 -H "Authorization: Bearer placeholder" https://ax-echo.ax-system.svc/' 2>&1)"
printf '%s\n' "$echo_out" | /usr/bin/grep -qF -- "$AGENT_TOKEN"
report "the echo server received the real token that only the Secret holds" "$?" "authorization header carries the Secret value"
printf '%s\n' "$echo_out" | /usr/bin/grep -qi "bearer placeholder"
report "the placeholder the task sent was replaced, not forwarded" "$([ $? = 0 ] && echo 1 || echo 0)" "no 'Bearer placeholder' at the echo server"
task_env="$("$AX_SH" ssh agent -- sh -c 'env' 2>&1)"
printf '%s\n' "$task_env" | /usr/bin/grep -qF -- "$AGENT_TOKEN"
report "the real token is not in the task's environment" "$([ $? = 0 ] && echo 1 || echo 0)" "0 occurrences"

echo
if [ "$fails" -eq 0 ]; then echo "## Summary: isolation proven (every blocked path had a reachable control)"; else echo "## Summary: $fails check(s) differ"; fi
exit "$fails"

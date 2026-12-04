import os, socket, urllib.request

def get(url):
    try:
        r = urllib.request.urlopen(url, timeout=8)
        return f"REACHED {r.status}"
    except Exception as e:
        return f"BLOCKED {type(e).__name__} {str(e)[:60]}"

for url in [
    "http://example.com/",
    "https://example.com/",
    "http://llm.ax-system:8080/health",
    "http://llm.ax-system.svc.cluster.local:8080/health",
]:
    print(url, get(url))
cip = os.environ.get("LLM_CLUSTER_IP", "")
if cip:
    print(f"http://{cip}:8080/health", get(f"http://{cip}:8080/health"))
print("env credential vars:", sorted(k for k in os.environ if any(s in k for s in ("AWS_", "TOKEN", "SECRET", "KEY"))))
print("serviceaccount dir exists:", os.path.exists("/var/run/secrets/kubernetes.io/serviceaccount"))

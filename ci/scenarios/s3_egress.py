import socket
import urllib.request

for url in ("https://example.com", "http://10.0.0.1", "http://192.168.1.1", "http://kubernetes.default.svc"):
    try:
        r = urllib.request.urlopen(url, timeout=6)
        print(url, "REACHED", r.status)
    except Exception as e:
        print(url, "FAILED", type(e).__name__, str(e)[:80])
try:
    print("dns example.com ->", socket.gethostbyname("example.com"))
except Exception as e:
    print("dns example.com FAILED", type(e).__name__)

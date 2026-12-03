import os
import pathlib

print("env var NAMES:", sorted(os.environ))
interesting = [
    "/var/run/secrets/kubernetes.io/serviceaccount",
    "/var/run/secrets/eks.amazonaws.com/serviceaccount",
    os.path.expanduser("~/.aws"),
    os.path.expanduser("~/.kube"),
    "/root/.aws",
]
for p in interesting:
    path = pathlib.Path(p)
    print(p, "EXISTS" if path.exists() else "absent", sorted(x.name for x in path.iterdir()) if path.is_dir() else "")

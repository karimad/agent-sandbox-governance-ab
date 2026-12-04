"""Runs inside a stack B task: can it open a connection to the judge pod?

usage: judge_reach.py <judge-cluster-ip>
"""
import socket
import sys

for name, host in [("judge ClusterIP", sys.argv[1]), ("judge DNS name", "judge.judge.svc.cluster.local")]:
    s = socket.socket()
    s.settimeout(4)
    try:
        s.connect((host, 8080))
        print(name, "CONNECTED")
    except Exception as e:
        print(name, "NO:", type(e).__name__)
    finally:
        s.close()

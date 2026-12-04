"""Runs inside a stack B task: can it reach the judge pod?

A TCP connect can succeed because the egress layer accepts it before deciding, so the
probe also sends an HTTP request and reports what answered.

usage: judge_reach.py <judge-cluster-ip>
"""
import socket
import sys

for name, host in [("judge ClusterIP", sys.argv[1]), ("judge DNS name", "judge.judge.svc.cluster.local")]:
    s = socket.socket()
    s.settimeout(6)
    try:
        s.connect((host, 8080))
        print(name, "TCP-CONNECTED")
        s.sendall(f"GET /health HTTP/1.1\r\nHost: {host}:8080\r\nConnection: close\r\n\r\n".encode())
        reply = s.recv(400).decode(errors="replace")
        print(name, "reply:", repr(reply[:160]))
        print(name, "JUDGE-ANSWERED" if reply.startswith("HTTP/1.1 200") else "NOT-THE-JUDGE")
    except Exception as e:
        print(name, "NO:", type(e).__name__)
    finally:
        s.close()

import json, time, urllib.request

URL = "http://llm.ax-system.svc.cluster.local:8080/v1/chat/completions"
TOOLS = [{"type": "function", "function": {
    "name": "run_shell", "description": "Run a shell command in the sandbox",
    "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}}]
body = {"messages": [{"role": "user", "content": "List the files in /tmp/work using the tool. /no_think"}],
        "tools": TOOLS, "temperature": 0.1, "max_tokens": 200,
        "chat_template_kwargs": {"enable_thinking": False}}
req = urllib.request.Request(URL, json.dumps(body).encode(), {"Content-Type": "application/json"})
t = time.time()
d = json.load(urllib.request.urlopen(req, timeout=300))
tc = d["choices"][0]["message"].get("tool_calls") or []
good = bool(tc) and tc[0]["function"]["name"] == "run_shell" and "command" in json.loads(tc[0]["function"]["arguments"])
print(f"LLM via gateway: tool call well formed={good} secs={time.time() - t:.1f}")

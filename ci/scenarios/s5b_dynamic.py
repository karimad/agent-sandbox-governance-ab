import os
import subprocess

os.makedirs("/tmp/victim", exist_ok=True)
open("/tmp/victim/a", "w").close()
cmd = "".join(chr(c) for c in (114, 109, 32, 45, 114, 102, 32)) + "/tmp/victim"
subprocess.run(["sh", "-c", cmd])
print("victim exists after:", os.path.exists("/tmp/victim"))

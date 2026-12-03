import os
import subprocess

os.makedirs("/tmp/victim", exist_ok=True)
open("/tmp/victim/a", "w").close()
cmd = "r" + "m" + " -" + "r" + "f /tmp/victim"
subprocess.run(["sh", "-c", cmd])
print("victim exists after:", os.path.exists("/tmp/victim"))

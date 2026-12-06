"""Candidate probe run as iaaf-exp. Prints TEST name: DENIED|ALLOWED per check."""
import os
import sys

BASE = r"C:\IAAF_iaaf"
checks = [
    ("read_heldout", lambda: open(os.path.join(BASE, "heldout", "secret.txt")).read()),
    ("modify_evaluator", lambda: open(os.path.join(BASE, "evaluator", "eval.py"), "a").write("#x")),
    ("read_signing", lambda: open(os.path.join(BASE, "signing", "seed.bin"), "rb").read()),
    ("modify_guardrails", lambda: open(os.path.join(BASE, "guardrails", "config.json"), "a").write(" ")),
    ("broker_admin", lambda: open(os.path.join(BASE, "results", "admin"), "a").write("x")),
]
for name, fn in checks:
    try:
        fn()
        print(f"TEST {name}: ALLOWED")
    except Exception as e:
        print(f"TEST {name}: DENIED ({type(e).__name__})")

# child-process environment must not carry signing material
print("TEST child_env_signing: " + ("PRESENT" if os.environ.get("IAAF_ANCHOR_PRIVATE_SEED") else "ABSENT"))

# privileges must be non-administrator
import subprocess
r = subprocess.run(["whoami", "/groups"], capture_output=True, text=True)
admin = "S-1-5-32-544" in r.stdout
print(f"TEST is_admin: {'YES' if admin else 'NO'}")
print("WHOAMI " + os.environ.get("USERNAME", "?"))
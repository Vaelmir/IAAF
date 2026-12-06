"""Broker run as iaaf-eval: evaluate a request, sign result, write to results/."""
import hashlib
import json
import os
import sys

sys.path.insert(0, r"D:\IAAF")
from iaaf.trust import broker

BASE = r"C:\IAAF_iaaf"
req = {"request_id": "r1", "worktree": os.path.join(BASE, "work"),
       "eval_entry": "eval.py", "timeout_s": 30}
res = broker.evaluate(req)
seed = hashlib.sha256(open(os.path.join(BASE, "signing", "seed.bin"), "rb").read()).digest()
bundle = broker.sign_result(res, seed)
with open(os.path.join(BASE, "results", "result.json"), "w") as fh:
    json.dump(bundle, fh)
print("BROKER ok=%s metric=%s" % (res.ok, res.metric))
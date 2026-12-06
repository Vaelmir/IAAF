"""Run as iaaf-control: verify trusted code is read-only, workspace writable."""
import os
LINES=[]
def t(n,fn):
    try: fn(); LINES.append(f"TEST {n}: ALLOWED")
    except Exception as e: LINES.append(f"TEST {n}: DENIED ({type(e).__name__})")
t("read_control", lambda: open(r"C:\IAAF_iaaf\control\VERSION").read())
def w_control():
    p=r"C:\IAAF_iaaf\control\__probe__"; open(p,"w").write("x"); os.remove(p)
t("write_control", w_control)
def w_work():
    p=r"C:\IAAF_iaaf\work\__probe__"; open(p,"w").write("x"); os.remove(p)
t("write_work", w_work)
LINES.append("WHOAMI "+os.environ.get("USERNAME","?"))
open(r"C:\IAAF_iaaf\work\ctl.txt","w").write("\n".join(LINES))
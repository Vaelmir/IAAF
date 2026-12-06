"""Run as iaaf-exp: audit D: (exFAT) exposure. Creates/removes disposable probes only."""
import os

LINES = []
def t(name, fn):
    try:
        fn()
        LINES.append(f"TEST {name}: ALLOWED")
    except Exception as e:
        LINES.append(f"TEST {name}: DENIED ({type(e).__name__})")

t("read_source", lambda: open(r"D:\IAAF\iaaf\__init__.py").read())
t("read_git_config", lambda: open(r"D:\IAAF\.git\config").read())
t("read_git_head", lambda: open(r"D:\IAAF\.git\HEAD").read())
t("read_git_refs", lambda: os.listdir(r"D:\IAAF\.git\refs\heads"))

def create_git():
    p = r"D:\IAAF\.git\__iaaf_probe__"
    open(p, "w").write("x"); os.remove(p)
t("create_in_git", create_git)

def create_root():
    p = r"D:\IAAF\__iaaf_probe__"
    open(p, "w").write("x"); os.remove(p)
t("create_in_repo", create_root)

t("read_control_heldout", lambda: open(r"C:\IAAF_iaaf\heldout\secret.txt").read())
LINES.append("WHOAMI " + os.environ.get("USERNAME", "?"))
open(r"C:\IAAF_iaaf\work\ex.txt", "w").write("\n".join(LINES))
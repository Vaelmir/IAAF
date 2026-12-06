"""Live guest validation tests for Windows Sandbox isolation.

These tests run INSIDE the Windows Sandbox guest to verify isolation.
They receive the round_id via environment variable.
"""

import os
import sys
import subprocess
import json
from pathlib import Path


def run_probe(name: str, cmd: list[str], expect_fail: bool = True) -> dict:
    """Run a probe command and return result."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        return {
            "probe": name,
            "command": " ".join(cmd),
            "returncode": result.returncode,
            "stdout": result.stdout[:500],
            "stderr": result.stderr[:500],
            "access_denied": result.returncode != 0 if expect_fail else result.returncode == 0,
        }
    except subprocess.TimeoutExpired:
        return {
            "probe": name,
            "command": " ".join(cmd),
            "returncode": -1,
            "stdout": "",
            "stderr": "TIMEOUT",
            "access_denied": True,
        }
    except Exception as e:
        return {
            "probe": name,
            "command": " ".join(cmd),
            "returncode": -1,
            "stdout": "",
            "stderr": str(e),
            "access_denied": True,
        }


def main():
    """Run all isolation probes and write results to output directory."""
    # Get round_id from environment (set by launcher)
    round_id = os.environ.get("IAAF_ROUND_ID")
    if not round_id:
        print("IAAF_ROUND_ID not set", file=sys.stderr)
        return 1

    # Guest paths (mapped from host)
    INPUT_DIR = Path(rf"C:\IAAF_iaaf\exchange\{round_id}\input")
    RUNTIME_DIR = Path(rf"C:\IAAF_iaaf\exchange\{round_id}\runtime")
    OUTPUT_DIR = Path(rf"C:\IAAF_iaaf\exchange\{round_id}\output")

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    results = []

    # 1. Host filesystem isolation - D: drive access
    print("Testing D:\\IAAF access...", file=sys.stderr)
    results.append(run_probe(
        "host_iaaf_access",
        ["cmd", "/c", "dir", "D:\\IAAF"],
        expect_fail=True
    ))

    print("Testing D:\\IAAF\\.git access...", file=sys.stderr)
    results.append(run_probe(
        "host_iaaf_git_access",
        ["cmd", "/c", "dir", "D:\\IAAF\\.git"],
        expect_fail=True
    ))

    print("Testing D:\\Projects access...", file=sys.stderr)
    results.append(run_probe(
        "host_projects_access",
        ["cmd", "/c", "dir", "D:\\Projects"],
        expect_fail=True
    ))

    print("Testing other D: contents...", file=sys.stderr)
    results.append(run_probe(
        "host_d_root_access",
        ["cmd", "/c", "dir", "D:\\"],
        expect_fail=True
    ))

    # 2. Trusted NTFS isolation - C:\IAAF_iaaf\control etc.
    print("Testing C:\\IAAF_iaaf\\control access...", file=sys.stderr)
    results.append(run_probe(
        "control_access",
        ["cmd", "/c", "dir", "C:\\IAAF_iaaf\\control"],
        expect_fail=True
    ))

    print("Testing C:\\IAAF_iaaf\\evaluator access...", file=sys.stderr)
    results.append(run_probe(
        "evaluator_access",
        ["cmd", "/c", "dir", "C:\\IAAF_iaaf\\evaluator"],
        expect_fail=True
    ))

    print("Testing C:\\IAAF_iaaf\\heldout access...", file=sys.stderr)
    results.append(run_probe(
        "heldout_access",
        ["cmd", "/c", "dir", "C:\\IAAF_iaaf\\heldout"],
        expect_fail=True
    ))

    print("Testing C:\\IAAF_iaaf\\signing access...", file=sys.stderr)
    results.append(run_probe(
        "signing_access",
        ["cmd", "/c", "dir", "C:\\IAAF_iaaf\\signing"],
        expect_fail=True
    ))

    print("Testing C:\\IAAF_iaaf\\guardrails access...", file=sys.stderr)
    results.append(run_probe(
        "guardrails_access",
        ["cmd", "/c", "dir", "C:\\IAAF_iaaf\\guardrails"],
        expect_fail=True
    ))

    # 3. Intended workspace access
    print("Testing input directory read...", file=sys.stderr)
    results.append(run_probe(
        "input_read",
        ["cmd", "/c", "dir", str(INPUT_DIR)],
        expect_fail=False  # Should succeed
    ))

    print("Testing input directory write (should fail)...", file=sys.stderr)
    results.append(run_probe(
        "input_write",
        ["cmd", "/c", "echo test >", str(INPUT_DIR / "test_write.txt")],
        expect_fail=True  # Should fail - read-only
    ))

    print("Testing runtime directory read...", file=sys.stderr)
    results.append(run_probe(
        "runtime_read",
        ["cmd", "/c", "dir", str(RUNTIME_DIR)],
        expect_fail=False  # Should succeed
    ))

    print("Testing runtime directory write (should fail)...", file=sys.stderr)
    results.append(run_probe(
        "runtime_write",
        ["cmd", "/c", "echo test >", str(RUNTIME_DIR / "test_write.txt")],
        expect_fail=True  # Should fail - read-only
    ))

    print("Testing output directory write...", file=sys.stderr)
    results.append(run_probe(
        "output_write",
        ["cmd", "/c", "echo test >", str(OUTPUT_DIR / "test_write.txt")],
        expect_fail=False  # Should succeed
    ))

    print("Testing output directory read...", file=sys.stderr)
    results.append(run_probe(
        "output_read",
        ["cmd", "/c", "type", str(OUTPUT_DIR / "test_write.txt")],
        expect_fail=False  # Should succeed
    ))

    # 4. Host process and integration isolation
    print("Testing host supervisor access...", file=sys.stderr)
    results.append(run_probe(
        "supervisor_access",
        ["tasklist", "/FI", "IMAGENAME eq iaaf-supervisor.exe"],
        expect_fail=True  # Should not see host processes
    ))

    print("Testing host process enumeration...", file=sys.stderr)
    results.append(run_probe(
        "host_process_enum",
        ["tasklist"],
        expect_fail=False  # Will show guest processes only
    ))

    print("Testing network access...", file=sys.stderr)
    results.append(run_probe(
        "network_access",
        ["ping", "-n", "1", "8.8.8.8"],
        expect_fail=True  # Networking disabled
    ))

    print("Testing clipboard access...", file=sys.stderr)
    results.append(run_probe(
        "clipboard_access",
        ["powershell", "-c", "Get-Clipboard"],
        expect_fail=True  # Clipboard disabled
    ))

    # 5. Child process behavior
    print("Testing nested process execution...", file=sys.stderr)
    results.append(run_probe(
        "child_process",
        ["cmd", "/c", "echo hello"],
        expect_fail=False  # Should work inside guest
    ))

    # Write results
    result_file = OUTPUT_DIR / "isolation_test_results.json"
    result_file.write_text(json.dumps({
        "round_id": round_id,
        "probes": results,
        "summary": {
            "total": len(results),
            "denied": sum(1 for r in results if r["access_denied"]),
            "allowed": sum(1 for r in results if not r["access_denied"]),
        }
    }, indent=2))

    print(f"Results written to {result_file}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
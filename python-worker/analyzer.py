"""
Unit42-FirmwareX Python Reference Worker Adapter (Linux / Docker / QEMU / angr).
Provides the Binwalk + checksec + QEMU user-mode + bounded angr symbolic execution bridge
matching PRD Section 9 for Linux container deployments.
"""

import json
import os
import resource
import subprocess
import sys


def enforce_resource_quotas(max_mem_mb: int = 256, max_cpu_sec: int = 120) -> None:
    mem_bytes = max_mem_mb * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
    resource.setrlimit(resource.RLIMIT_CPU, (max_cpu_sec, max_cpu_sec))


def run_qemu_usermode(binary_path: str, arch: str, timeout_sec: int = 10) -> dict:
    qemu_map = {
        "MIPS": "qemu-mips-static",
        "MIPSEL": "qemu-mipsel-static",
        "ARM32": "qemu-arm-static",
        "ARM64": "qemu-aarch64-static",
        "x86_64": "qemu-x86_64-static",
    }
    emu = qemu_map.get(arch)
    if not emu:
        return {"supported": False, "error": f"Unsupported architecture {arch}"}
    try:
        proc = subprocess.run(
            [emu, binary_path, "--help"],
            capture_output=True,
            timeout=timeout_sec,
            env={"PATH": "/usr/bin:/bin", "QUERY_STRING": "host=127.0.0.1"},
        )
        return {"supported": True, "returncode": proc.returncode, "mode": "qemu-user-static"}
    except FileNotFoundError:
        return {"supported": False, "error": f"{emu} not installed"}
    except subprocess.TimeoutExpired:
        return {"supported": True, "terminated": "timeout_quota"}


if __name__ == "__main__":
    enforce_resource_quotas()
    print(json.dumps({"status": "ready", "pid": os.getpid(), "quotas": "enforced"}))
    sys.exit(0)

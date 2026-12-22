"""Record tool and model versions used for the results -> results/environment.json."""
import json
import platform
import subprocess
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"unavailable: {e}"


def main():
    pkgs = ["semgrep", "pip-audit", "mcp", "pydantic", "ollama", "sqlite-vec", "defusedxml", "pytest"]
    models = {}
    for line in run(["ollama", "list"]).splitlines()[1:]:
        parts = line.split()
        if parts:
            models[parts[0]] = {"id": parts[1], "size": " ".join(parts[2:4])}
    import sqlite3
    env = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": run(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "memory_bytes": run(["sysctl", "-n", "hw.memsize"]),
        "sqlite": sqlite3.sqlite_version,
        "packages": {p: metadata.version(p) for p in pkgs},
        "ollama": run(["ollama", "--version"]).splitlines()[-1] if run(["ollama", "--version"]) else None,
        "ollama_models": models,
    }
    out = ROOT / "results" / "environment.json"
    out.write_text(json.dumps(env, indent=2) + "\n")
    print(json.dumps(env, indent=2))


if __name__ == "__main__":
    main()

"""Unified launcher for IntraSocial REST API (FastAPI) and Web UI (Streamlit)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from app.config import API_HOST, API_PORT, UI_HOST, UI_PORT, get_lan_ip

ROOT = Path(__file__).resolve().parent


def wait_for_api(url: str, timeout_seconds: float = 15.0) -> bool:
    """Poll the FastAPI health endpoint until it responds or times out."""
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.3)
    return False


def main() -> int:
    """Start FastAPI and Streamlit bound to 0.0.0.0 for LAN access."""
    lan_ip = get_lan_ip()
    env = os.environ.copy()
    env.setdefault("INTRASOCIAL_API_URL", f"http://127.0.0.1:{API_PORT}")

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.api.main:app",
        "--host",
        API_HOST,
        "--port",
        str(API_PORT),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(ROOT / "app" / "ui" / "streamlit_app.py"),
        "--server.address",
        UI_HOST,
        "--server.port",
        str(UI_PORT),
        "--server.headless",
        "true",
    ]

    print("Starting IntraSocial REST API...")
    api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT), env=env)
    if not wait_for_api(f"http://127.0.0.1:{API_PORT}/api/v1/health"):
        print("Error: FastAPI backend failed to start within timeout.")
        api_proc.terminate()
        return 1

    print("Starting IntraSocial Streamlit Web UI...")
    ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT), env=env)

    print("\nIntraSocial is running:")
    print(f"  Local UI:   http://127.0.0.1:{UI_PORT}")
    print(f"  LAN UI:     http://{lan_ip}:{UI_PORT}")
    print(f"  REST API:   http://{lan_ip}:{API_PORT}/docs")
    print("Press Ctrl+C to stop both services.\n")

    def shutdown(*_: object) -> None:
        for proc in (ui_proc, api_proc):
            if proc.poll() is None:
                proc.terminate()

    signal.signal(signal.SIGINT, shutdown)
    signal.signal(signal.SIGTERM, shutdown)

    try:
        while True:
            if api_proc.poll() is not None or ui_proc.poll() is not None:
                break
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()
        for proc in (ui_proc, api_proc):
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

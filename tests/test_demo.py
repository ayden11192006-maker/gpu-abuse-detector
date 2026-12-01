import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_demo_end_to_end():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "demo_hijack.py")],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "all expected detectors fired" in r.stdout


def test_cli_login_generate_and_analyze(tmp_path):
    log = tmp_path / "auth.csv"
    env = {**os.environ, "PYTHONPATH": ROOT}
    subprocess.run([sys.executable, "-m", "gpuguard", "login-generate", str(log)], check=True, env=env)
    r = subprocess.run([sys.executable, "-m", "gpuguard", "login-analyze", str(log)],
                       capture_output=True, text=True, check=True, env=env)
    assert "credential_stuffing" in r.stdout


def test_cli_agent_once_mock(tmp_path):
    env = {**os.environ, "PYTHONPATH": ROOT}
    r = subprocess.run([sys.executable, "-m", "gpuguard", "agent", "--once", "--gpu-source", "mock",
                        "--persist-root", str(tmp_path), "--baseline", str(tmp_path / "b.json")],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr

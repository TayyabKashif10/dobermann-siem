"""The command line, run as a real subprocess against a running company."""
import os
import subprocess
import sys
import time

import pytest

from dobermann.company.core.settings import PROJECT


def cli(co, *args, input_text=None, timeout=30):
    env = {**os.environ, "PYTHONPATH": str(PROJECT), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "dobermann.company", "--state", str(co.state), *args],
                          capture_output=True, text=True, input=input_text, timeout=timeout, env=env, cwd=str(PROJECT))


def test_offline_queries(co):
    assert "db01" in cli(co, "hosts").stdout
    assert co.password("ext-dmercer") in cli(co, "users", "ext-dmercer", "--passwords").stdout
    assert "Information security policy" in cli(co, "policy", "docs").stdout
    audit = cli(co, "policy", "audit").stdout
    assert "anonymous-ftp" in audit and "rpemberton" in audit


def test_smb_command_fetches_a_file(co):
    user = co.user(dept="finance").username
    listing = cli(co, "smb", user, "--from", "operator", input_text=co.password(user) + "\n")
    assert "finance" in listing.stdout
    got = cli(co, "smb", user, "finance", "Budget.csv", "--get", "--from", "operator", input_text=co.password(user) + "\n")
    assert "department,budget" in got.stdout


def test_proxy_presents_a_chosen_source(co):
    """`proxy --from ws-...` lets curl reach an internal page as that workstation."""
    import shutil
    if not shutil.which("curl"):
        pytest.skip("no curl on this PC")
    proc = subprocess.Popen([sys.executable, "-m", "dobermann.company", "--state", str(co.state), "proxy", "--from", "ws-sal-02", "--port", "18771"],
                            env={**os.environ, "PYTHONPATH": str(PROJECT)}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=str(PROJECT))
    try:
        time.sleep(2.5)
        done = subprocess.run(["curl", "-sk", "--socks5-hostname", "127.0.0.1:18771", f"https://intra01.{co.company.domain}/login"], capture_output=True, text=True, timeout=20)
        assert "Log in to Intranet" in done.stdout
        blocked = subprocess.run(["curl", "-sk", "-m", "8", "--socks5-hostname", "127.0.0.1:18771", f"https://cache01.{co.company.domain}:6379/"], capture_output=True, text=True, timeout=20)
        assert blocked.returncode != 0                    # a workstation may not reach the cache
    finally:
        proc.terminate()
        proc.wait(10)

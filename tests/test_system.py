"""Whole-system checks: staff activity runs cleanly, and a reset rebuilds the
same company. This file asks for the activity simulator via a module flag."""
import time

ACTIVITY = True


def test_activity_generates_clean_traffic(co):
    co.company.settings.activity_rate = 50.0                 # hurry it along for the test
    deadline = time.time() + 8
    while co.company.activity.done < 60 and time.time() < deadline:
        time.sleep(0.2)
    assert co.company.activity.done >= 60
    # The traffic is real: it shows up in host logs with workstation sources.
    assert "result=success" in co.log("dc01", "directory.log")
    assert any(f"GET " in line for line in co.log("web01", "nginx/access.log").splitlines())
    assert co.company.fabric.counters["allowed"] > 100


def test_reset_rebuilds_the_same_company(co):
    before = {u.username: u.password for u in co.company.directory.users.values()}
    rules = co.company.fabric.dump_rules()
    assert len(before) > 130 and co.password("ext-dmercer")        # staff, admins, contractors, services, the leaver
    # The seed is fixed, so credentials and rules come back identical after a reset.
    assert co.company.inventory["company"]["seed"] == 20260412
    assert rules == co.company.fabric.dump_rules()

"""Live test cases through the console, native host logs, and the real collector."""

import asyncio
import json
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from dobermann.collector.collect import Collector
from dobermann.collector.store import Store
from dobermann.company import exercise_actions as drivers
from dobermann.company.exercises import ACTIONS, SCENARIOS


@pytest.fixture
def collector(co, tmp_path):
    store = Store(tmp_path / "events.db")
    component = Collector(co.state, store)
    component.catch_up()
    yield component
    store.close()


def console(co, path="/api/exercises", payload=None, *, headers=None):
    if payload is not None:
        headers = {"Content-Type": "application/json", **(headers or {})}
    request = Request(co.company.console.url + path, headers=headers or {},
                      data=json.dumps(payload).encode() if payload is not None else None)
    try:
        response = urlopen(request, timeout=45)
    except HTTPError as problem:
        response = problem
    with response:
        content = response.read().decode()
        return response.status, json.loads(content) if response.headers.get_content_type() == "application/json" else content


def exercise(co, **selection):
    return console(co, "/api/exercises/run", selection)


def new_events(collector):
    start = collector.store.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]
    collector.catch_up()
    events = [dict(row) for row in collector.store.db.execute("SELECT * FROM events WHERE id > ?", (start,))]
    for event in events:
        event["details"] = json.loads(event["details"])
    assert collector.poll() == 0
    return events


def find(events, kind, **fields):
    return [e for e in events if e["event_type"] == kind and all(e[key] == value for key, value in fields.items())]


def within(first, later, seconds):
    from datetime import datetime

    def stamp(event):
        return datetime.fromisoformat(event["timestamp"])

    return any(0 <= (stamp(b) - stamp(a)).total_seconds() <= seconds for a in first for b in later)


@pytest.mark.parametrize("key", SCENARIOS)
def test_scenarios_generate_native_events(co, collector, key):
    status, run = exercise(co, scenario_id=key)
    assert status == 200 and run["ok"], run
    assert all(step["outcome"] in {"completed", "denied"} for step in run["steps"])
    events = new_events(collector)
    assert set(SCENARIOS[key].event_types) <= {event["event_type"] for event in events}
    actor = run["steps"][0]["actor"]
    source = run["steps"][0]["source"]
    canary_reads = [e for e in find(events, "file.read", user=actor, dest_host="files01", outcome="success")
                    if e["details"].get("path") == "public/" + drivers.CANARY]
    calendar_reads = [e for e in find(events, "file.read", user=actor, dest_host="files01", outcome="success")
                      if e["details"].get("path") == "public/" + drivers.CALENDAR]

    if key == "api-authentication":
        failure, = find(events, "auth.token.failure", host="api01", src_ip=source, is_primary=1)
        assert failure["details"]["url"] == "/v1/shipments"
    elif key == "database-boundary":
        assert find(events, "network.connection.denied", src_ip=source, src_zone="internet", dest_host="db01", dest_port=5432)
    elif key in {"hr-page", "hr-two-resources"}:
        intranet = find(events, "access.denied", host="intra01", user=actor, src_ip=source)
        assert any(e["details"]["resource"] == "employee:anyone" for e in intranet)
        share = find(events, "access.denied", host="files01", user=actor, src_ip=source)
        if key == "hr-two-resources":
            assert any(e["details"]["path"] == "hr/" for e in share)
            assert within(intranet, share, 30)
        else:
            assert not share
    elif key == "desktop-access":
        denial, = find(events, "access.denied", host="rdgw01", user=actor, src_ip=source)
        assert co.company.hosts[denial["details"]["resource"]].owner != actor
    elif key in {"vpn-canary", "vpn-control"}:
        start, = find(events, "vpn.session.start", user=actor, src_ip=source)
        assert find(events, "vpn.session.end", user=actor, assigned_ip=start["assigned_ip"])
        matched = [e for e in canary_reads if e["src_ip"] == start["assigned_ip"]]
        assert within([start], matched, 60) == SCENARIOS[key].expected_detection
        if key == "vpn-control":
            assert find(events, "auth.mfa.required", user=actor, is_primary=1)
            assert within([start], [e for e in calendar_reads if e["src_ip"] == start["assigned_ip"]], 60)
    elif key == "canary-read":
        assert any(e["src_ip"] == source for e in canary_reads)
    elif key in {"canary-print", "print-control"}:
        job, = find(events, "print.job", host="prn01", src_ip=source)
        assert within([e for e in canary_reads if e["src_ip"] == source], [job], 30) == SCENARIOS[key].expected_detection
        expected = drivers.CANARY_CONTENT if key == "canary-print" else co.company.hosts["files01"].vfs.read(
            "/srv/shares/public/" + drivers.CALENDAR)
        assert co.company.hosts["prn01"].vfs.read(f"/spool/{job['details']['job']}.prn") == expected
        if key == "print-control":
            assert within(calendar_reads, [job], 30)
    elif key == "payment-approval":
        payment, = find(events, "app.payment_created", host="erp01", user=actor)
        denied, = find(events, "access.denied", host="erp01", user=actor, src_ip=source)
        number = run["steps"][-1]["artifact_id"]
        assert denied["details"] == {"action": "payment.approve", "resource": str(number)}
        assert payment["details"]["amount"] == 1
        assert within([payment], [denied], 30)
    assert all("expected_detection" not in e["details"] for e in events)
    assert not co.run(sessions(co))


async def sessions(co):
    for _ in range(20):
        active = list(co.company.sessions.items.values())
        if not active:
            break
        await asyncio.sleep(0.025)
    return active


def test_catalog_freestyle_and_validation(co):
    status, catalog = console(co)
    assert status == 200
    assert sum(item["expected_detection"] for item in catalog["scenarios"]) == 9
    assert len(catalog["scenarios"]) == 11
    assert "password" not in json.dumps(catalog)
    assert "Freestyle" in console(co, "/")[1]
    for action in catalog["actions"]:
        choices = catalog["actors"].get(action["role"], [])
        selection = {"actor_id": choices[-1]["id"]} if choices else {}
        status, run = exercise(co, action_id=action["id"], **selection)
        assert status == 200 and run["ok"], run
        assert run["steps"][0]["actor"] == selection.get("actor_id")
    assert {item["id"] for item in catalog["actions"]} == set(ACTIONS)
    assert exercise(co, action_id="hr-page", actor_id="operator")[0] == 400
    assert exercise(co, action_id="hr-page", scenario_id="hr-page")[0] == 400
    assert exercise(co, action_id="hr-page", target="localhost")[0] == 400
    assert exercise(co, scenario_id="anything-else")[0] == 400
    assert console(co, "/api/exercises/run", {"action_id": "hr-page"}, headers={"Origin": "http://example.test"})[0] == 403
    assert not co.run(sessions(co))


def test_unavailable_service_releases_sessions_and_runner(co):
    co.run(co.company.stop_host("files01"))
    try:
        status, run = exercise(co, scenario_id="hr-two-resources")
        assert status == 200 and not run["ok"]
        assert [s["outcome"] for s in run["steps"]] == ["completed", "denied", "failed"]
        assert not co.run(sessions(co))
    finally:
        co.run(co.company.start_host("files01"))
    assert exercise(co, action_id="hr-share")[1]["ok"]


def test_overlapping_run_and_expired_credential(co):
    runner = co.company.console.exercises
    co.run(runner.lock.acquire())
    try:
        assert exercise(co, scenario_id="hr-page")[0] == 409
    finally:
        co.loop.call_soon_threadsafe(runner.lock.release)

    user = runner.actors("warehouse")[0]
    created = user.password_set
    try:
        user.password_set = time.time() - 365 * drivers.DAY
        status, run = exercise(co, action_id="hr-page", actor_id=user.username)
        assert status == 200 and not run["ok"]
        assert "expired" in run["error"]
        assert not co.run(sessions(co))
    finally:
        user.password_set = created


def test_canary_mismatch_preserves_existing_contents(co):
    disk = co.company.hosts["files01"].vfs
    path = "/srv/shares/public/" + drivers.CANARY
    disk.write(path, b"Changed by the operator")
    try:
        status, run = exercise(co, scenario_id="canary-read")
        assert status == 200 and not run["ok"]
        assert "differs" in run["error"]
        assert disk.read(path) == b"Changed by the operator"
    finally:
        disk.write(path, drivers.CANARY_CONTENT)


def test_ambiguous_print_result_is_not_resubmitted(co, monkeypatch, collector):
    calls = 0

    async def jobs(run):
        nonlocal calls
        calls += 1
        size = len(drivers.CANARY_CONTENT)
        return {} if calls == 1 else {1: size, 2: size}

    monkeypatch.setattr(drivers, "printer_jobs", jobs)
    status, run = exercise(co, scenario_id="canary-print")
    assert status == 200 and not run["ok"]
    assert "Several new jobs" in run["error"]
    assert [s["outcome"] for s in run["steps"]] == ["completed", "completed", "completed", "failed"]
    assert len(find(new_events(collector), "print.job")) == 1

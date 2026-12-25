"""Live operations used by the operator console's detection test cases."""
from __future__ import annotations

import asyncio
import base64
import json
import re
import time
from contextlib import asynccontextmanager, suppress
from datetime import datetime, timezone
from urllib.parse import urlencode, urlsplit

from .core import clients
from .core.directory import User, password_matches
from .core.outside import Outside, vpn_dial
from .core.policy import DAY
from .services.smb import ROOT as SHARE_ROOT

CANARY = "Reference/Office relocation draft.txt"
CANARY_CONTENT = b"Office relocation draft\nMeeting rooms and furniture inventory are pending review.\n"
CALENDAR = "Holiday calendar.csv"
DB_PORT = 5432
PAYMENT_SUPPLIER = "PalletWorks"
STEP_TIMEOUT = 8
PRINTER_ROW = re.compile(r"<tr><td>(\d+)</td><td>(\d+)</td>")


class ExerciseError(Exception):
    """A failed step with a message suitable for the operator."""


class ExerciseRun:
    def __init__(self, company, user: User | None) -> None:
        self.company = company
        self.user = user
        self.outside_ip = f"{company.settings.internet}.66.81"
        self.source = company.hosts[user.workstation].ip if user else self.outside_ip
        self.steps: list[dict] = []

    @property
    def password(self) -> str:
        user = self.user
        password = self.company.credentials.get(user.username, {}).get("password", "")
        if not password or not password_matches(password, user.password):
            raise ExerciseError("The stored credential no longer matches this account.")
        days = self.company.policy.auth["max_age_days"]
        if not user.never_expires and time.time() - user.password_set > days * DAY:
            raise ExerciseError("The account password has expired.")
        return password

    @asynccontextmanager
    async def step(self, title: str, target: str, *, source: str | None = None, writes: bool = False):
        entry = {"title": title, "target": target, "actor": self.user.username if self.user else None,
                 "source": source or self.source, "started_at": datetime.now(timezone.utc).isoformat()}
        self.steps.append(entry)
        try:
            async with asyncio.timeout(STEP_TIMEOUT):
                yield entry
        except (ExerciseError, TimeoutError, OSError, asyncio.IncompleteReadError, ValueError, KeyError) as error:
            if isinstance(error, ExerciseError):
                message = str(error)
            elif isinstance(error, TimeoutError):
                message = "The service did not respond in time."
            else:
                message = "The service was unavailable or returned an unexpected response."
            if writes:
                message += " Check the resource before repeating this operation."
            entry.update(outcome="failed", message=message)
            raise ExerciseError(message) from None
        else:
            entry.setdefault("outcome", "completed")


def require_status(reply: clients.Response, expected: int) -> None:
    if reply.status != expected:
        raise ExerciseError(f"Expected HTTP {expected}, received HTTP {reply.status}.")


async def form(net, src: str, url: str, fields: dict, cookie: dict | None = None) -> clients.Response:
    return await clients.http(net, src, "POST", url,
                              {"Content-Type": "application/x-www-form-urlencoded", **(cookie or {})},
                              urlencode(fields).encode())


@asynccontextmanager
async def web_session(run: ExerciseRun, host: str, service: str, *, source: str | None = None, mfa_prompt: bool = False):
    net, src = run.company.fabric, source or run.source
    url = f"https://{host}"
    token = None
    try:
        async with run.step("Sign in", host, source=src) as step:
            password = run.password
            fields = {"username": run.user.username, "password": password}
            needs_code = run.company.policy.mfa_required(run.user, service)
            if mfa_prompt and needs_code:
                challenge = await form(net, src, url + "/login", fields)
                token = challenge.cookies().get("session")
                require_status(challenge, 401)
                if 'name="code"' not in challenge.text:
                    raise ExerciseError("The sign-in did not offer the expected one-time code prompt.")
                step["message"] = "Completed the one-time code prompt."
            if needs_code:
                fields["code"] = run.company.policy.totp(run.user.totp_secret)
            reply = await form(net, src, url + "/login", fields)
            token = reply.cookies().get("session")
            require_status(reply, 302)
            if not token:
                raise ExerciseError("The service did not issue a session.")
        yield {"Cookie": "session=" + token}
    finally:
        if token:
            try:
                async with asyncio.timeout(2):
                    await clients.http(net, src, "GET", url + "/logout", {"Cookie": "session=" + token})
            except (OSError, TimeoutError):
                pass
            finally:
                session = run.company.sessions.items.get(token)
                if session is not None:
                    run.company.sessions.end(session)


async def api_authentication(run: ExerciseRun) -> None:
    async with run.step("Check authentication on the shipment list", "api01") as step:
        reply = await clients.http(run.company.fabric, run.source, "GET", "https://api01/v1/shipments")
        require_status(reply, 401)
        step.update(outcome="denied", message="HTTP 401 from the shipment API.")


async def database_boundary(run: ExerciseRun) -> None:
    async with run.step("Check the external firewall boundary", f"db01:{DB_PORT}") as step:
        # Dial the registered listener to exercise its firewall gate. Send no application data.
        started = time.time()
        _, writer = await Outside(run.company.state).connect(run.source, "db01", DB_PORT)
        try:
            while True:
                event = next((e for e in reversed(run.company.fabric.events)
                              if e["time"] >= started and e["src"] == run.source
                              and e["dst"] == "db01" and e["port"] == DB_PORT), None)
                if event is not None:
                    break
                await asyncio.sleep(0.02)
        finally:
            writer.close()
        if event["ok"]:
            raise ExerciseError("The firewall allowed the connection.")
        step.update(outcome="denied", message="The firewall denied the connection.")


async def hr_page(run: ExerciseRun) -> None:
    async with web_session(run, "intra01", "intranet") as cookie:
        async with run.step("Check HR page access", "intra01") as step:
            reply = await clients.http(run.company.fabric, run.source, "GET", "https://intra01/hr", cookie)
            require_status(reply, 403)
            step.update(outcome="denied", message="HTTP 403 from the intranet.")


async def desktop_access(run: ExerciseRun) -> None:
    target = next((host.name for host in sorted(run.company.hosts.values(), key=lambda host: host.name)
                   if host.owner and host.owner != run.user.username and "rdp" in host.services), None)
    if target is None:
        raise ExerciseError("There is no second workstation in the company inventory.")
    async with web_session(run, "rdgw01", "rdweb") as cookie:
        async with run.step("Check assigned-desktop policy", "rdgw01 / " + target) as step:
            reply = await clients.http(run.company.fabric, run.source, "GET", f"https://rdgw01/desktop/{target}", cookie)
            require_status(reply, 403)
            step.update(outcome="denied", message="HTTP 403 from the desktop gateway.")


@asynccontextmanager
async def smb_session(run: ExerciseRun, net, src: str):
    link = await clients.smb_connect(net, src, "files01", run.user.username, run.password)
    try:
        yield link
    finally:
        link.close()
        with suppress(OSError):
            await link.writer.wait_closed()


async def hr_share(run: ExerciseRun) -> None:
    async with run.step("Check HR share access", "files01 / hr") as step:
        async with smb_session(run, run.company.fabric, run.source) as link:
            try:
                await link.ask(op="list", share="hr", path="")
            except clients.NetError as error:
                if str(error) != "STATUS_ACCESS_DENIED":
                    raise
                step.update(outcome="denied", message="The file server denied the directory listing.")
            else:
                raise ExerciseError("The file server allowed the HR directory listing.")


def provision_canary(run: ExerciseRun) -> None:
    disk = run.company.hosts["files01"].vfs
    path = f"{SHARE_ROOT}/public/{CANARY}"
    if not disk.exists(path):
        disk.write(path, CANARY_CONTENT, owner="root", mode=0o644)
    if disk.read(path) != CANARY_CONTENT:
        raise ExerciseError("The canary file differs from the seeded copy. Restore it before running this case.")


async def read_document(run: ExerciseRun, path: str, *, net=None, source: str | None = None) -> bytes:
    src = source or run.source
    async with run.step("Read document", f"files01 / public/{path}", source=src) as step:
        if path == CANARY:
            provision_canary(run)
        async with smb_session(run, net or run.company.fabric, src) as link:
            response = await link.ask(op="read", share="public", path=path)
            data = base64.b64decode(response["data"], validate=True)
        if path == CANARY and data != CANARY_CONTENT:
            raise ExerciseError("The file server returned unexpected canary contents.")
        step["message"] = f"Read {len(data)} bytes."
        return data


async def read_canary(run: ExerciseRun) -> None:
    await read_document(run, CANARY)


class VpnFileShare:
    def __init__(self, fabric, outside_ip: str, tunnel: dict) -> None:
        self.fabric = fabric
        self.outside_ip = outside_ip
        self.tunnel = tunnel

    async def connect(self, src: str, host: str, port: int, *, limit: int):
        if (src, host, port) != (self.tunnel["pool_ip"], "files01", 4450):
            raise ExerciseError("The VPN exercise can only use the company file share.")
        return await vpn_dial(self.fabric, self.outside_ip, self.tunnel, host, port)


async def remote_document(run: ExerciseRun, path: str) -> None:
    net, outside = run.company.fabric, run.outside_ip
    async with web_session(run, "vpn01", "vpn", source=outside, mfa_prompt=True) as cookie:
        async with run.step("Get the VPN address", "vpn01", source=outside) as step:
            reply = await clients.http(net, outside, "GET", "https://vpn01/", {**cookie, "Accept": "application/json"})
            require_status(reply, 200)
            tunnel = json.loads(reply.text)
            pool_ip = tunnel["pool_ip"]
            if net.zone(pool_ip) != "vpn":
                raise ExerciseError("The VPN did not assign an address from the company VPN pool.")
            step["message"] = f"Assigned address {pool_ip}."
        await read_document(run, path, net=VpnFileShare(net, outside, tunnel), source=pool_ip)


async def remote_canary(run: ExerciseRun) -> None:
    await remote_document(run, CANARY)


async def remote_calendar(run: ExerciseRun) -> None:
    await remote_document(run, CALENDAR)


async def printer_jobs(run: ExerciseRun) -> dict[int, int]:
    reply = await clients.http(run.company.fabric, run.source, "GET", "http://prn01/")
    require_status(reply, 200)
    return {int(job): int(size) for job, size in PRINTER_ROW.findall(reply.text)}


async def print_document(run: ExerciseRun, path: str) -> None:
    data = await read_document(run, path)
    async with run.step("Read the printer queue", "prn01"):
        before = await printer_jobs(run)
    async with run.step("Submit the document", "prn01:9100", writes=True) as step:
        _, writer = await run.company.fabric.connect(run.source, "prn01", 9100)
        try:
            writer.write(data)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()
        step["message"] = f"Submitted {len(data)} bytes."
    async with run.step("Verify the queued job", "prn01", writes=True) as step:
        while True:
            jobs = await printer_jobs(run)
            candidates = [job for job in jobs.keys() - before.keys() if jobs[job] == len(data)]
            if candidates:
                break
            await asyncio.sleep(0.05)
        if len(candidates) != 1:
            raise ExerciseError("Several new jobs match the document size.")
        step.update(message=f"Job {candidates[0]} is in the queue.", artifact_id=candidates[0])


async def print_canary(run: ExerciseRun) -> None:
    await print_document(run, CANARY)


async def print_calendar(run: ExerciseRun) -> None:
    await print_document(run, CALENDAR)


async def payment_approval(run: ExerciseRun) -> None:
    net, src = run.company.fabric, run.source
    async with web_session(run, "erp01", "erp") as cookie:
        async with run.step("Create a £1 pending payment", "erp01", writes=True) as step:
            response = await form(net, src, "https://erp01/payments/new", {"supplier": PAYMENT_SUPPLIER, "amount": 1}, cookie)
            require_status(response, 302)
            location = urlsplit(response.header("Location"))
            match = re.fullmatch(r"payment-(\d+)", location.fragment)
            if location.path != "/m/payments" or not match:
                raise ExerciseError("The ERP did not identify the newly created payment.")
            number = int(match[1])
            step.update(message=f"Created payment {number}.", artifact_id=number)
        async with run.step("Check the creator's approval authority", "erp01", writes=True) as step:
            response = await form(net, src, "https://erp01/payments/approve", {"id": number}, cookie)
            require_status(response, 403)
            step.update(outcome="denied", message=f"The ERP denied approval of payment {number}.", artifact_id=number)
        async with run.step("Verify payment status", "erp01") as step:
            response = await clients.http(net, src, "GET", "https://erp01/m/payments", cookie)
            require_status(response, 200)
            if f'id="payment-{number}" data-status="pending"' not in response.text:
                raise ExerciseError(f"Could not confirm payment {number} is still pending.")
            step.update(message=f"Payment {number} is still pending.", artifact_id=number)

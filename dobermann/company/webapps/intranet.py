"""Staff intranet on intra01: people, policies, HR, documents and the helpdesk desk."""
from __future__ import annotations

import mimetypes
import re
import time

from aiohttp import web

from ..core.directory import DirectoryError
from ..core.vfs import VfsError
from ..shell.linux import LinuxShell
from .base import WebService, back, signed_in

UPLOADS = "/var/www/intranet/uploads"
WEBSHELL = re.compile(r"(?:system|exec|shell_exec|passthru)\s*\(\s*\$_(?:GET|POST|REQUEST)\[['\"]?(\w+)")


class IntranetService(WebService):
    name, title, template, login_service = "intranet", "Intranet", "intranet.html", "intranet"
    config_file = "/var/www/intranet/config.ini"

    def routes(self, router) -> None:
        router.add_get("/", self.home)
        router.add_get("/people", self.people)
        router.add_get("/policies", self.policies)
        router.add_get("/me", self.me)
        router.add_post("/leave", self.request_leave)
        router.add_post("/leave/decide", self.decide_leave)
        router.add_get("/hr", self.hr)
        router.add_get("/hr/{username}", self.hr_record)
        router.add_get("/documents", self.documents)
        router.add_post("/documents", self.upload)
        router.add_route("*", "/uploads/{name}", self.uploaded)
        router.add_get("/helpdesk", self.helpdesk)
        router.add_post("/helpdesk", self.helpdesk_action)
        router.add_get("/password", self.password_page)
        router.add_post("/password", self.password_change)

    def nav(self, user):
        items = [("/", "Home"), ("/people", "People"), ("/policies", "Policies"), ("/documents", "Documents"), ("/me", "My record")]
        if self.can(user, "hr.read", "employee:anyone") or "manager" in user.roles:
            items.append(("/hr", "HR"))
        if self.can(user, "account.view", "*"):
            items.append(("/helpdesk", "Accounts"))
        return items

    @signed_in
    async def home(self, request):
        return self.page(request, view="home")

    @signed_in
    async def people(self, request):
        self.require(request, "directory.read", "people")
        text = request.query.get("q", "").lower()
        staff = [u for u in self.company.directory.users.values() if u.kind == "employee" and u.status == "active" and (text in u.name.lower() or text in u.dept or text in u.title.lower())]
        return self.page(request, view="people", staff=staff, q=text)

    @signed_in
    async def policies(self, request):
        return self.page(request, view="policies", documents=self.company.policy.documents())

    # -- HR -------------------------------------------------------------------------------
    @signed_in
    async def me(self, request):
        return await self._record(request, request["user"].username)

    def _may_read(self, user, username: str) -> bool:
        target = self.company.directory.get(username)
        return self.can(user, "hr.read", f"employee:{username}", quiet=True) or bool(target and target.manager == user.username and self.can(user, "hr.read", f"team:{username}"))

    async def _record(self, request, username: str):
        user = request["user"]
        if not self._may_read(user, username):
            self.require(request, "hr.read", f"employee:{username}")
        found = await self.rows("SELECT * FROM employees WHERE username = ?", username)
        if not found:
            raise web.HTTPNotFound(reason="There is no HR record for this person.")
        own_or_hr = username == user.username or self.can(user, "hr.read", "employee:anyone")
        pay = await self.rows("SELECT salary, bank_account, tax_code FROM payroll WHERE username = ?", username) if own_or_hr else []
        leave = await self.rows("SELECT * FROM leave_requests WHERE username = ? ORDER BY id DESC", username)
        self.log(f"record viewed subject={username} user={user.username} pay={'yes' if pay else 'no'}")
        return self.page(request, view="record", record=found[0], pay=pay[0] if pay else None, leave=leave, mine=username == user.username, note=request.query.get("note", ""))

    @signed_in
    async def hr(self, request):
        user = request["user"]
        everyone = self.can(user, "hr.read", "employee:anyone")
        if not everyone and "manager" not in user.roles:
            self.require(request, "hr.read", "employee:anyone")
        people = await self.rows("SELECT username, name, department, title, manager, status FROM employees ORDER BY department, name")
        pending = await self.rows("SELECT l.*, e.name, e.manager FROM leave_requests l JOIN employees e ON e.username = l.username WHERE l.status = 'pending' ORDER BY l.first_day")
        if not everyone:
            people = [p for p in people if p["manager"] == user.username]
        pending = [p for p in pending if p["manager"] == user.username]
        return self.page(request, view="hr", people=people, pending=pending, note=request.query.get("note", ""))

    @signed_in
    async def hr_record(self, request):
        return await self._record(request, request.match_info["username"])

    @signed_in
    async def request_leave(self, request):
        user, form = request["user"], await request.post()
        self.require(request, "leave.request", user.username)
        first, last = str(form.get("first", "")), str(form.get("last", ""))
        if not re.fullmatch(r"\d{4}-\d\d-\d\d", first) or not re.fullmatch(r"\d{4}-\d\d-\d\d", last) or last < first:
            raise back(request, "/me", "Choose a first and last day.")
        await self.rows("INSERT INTO leave_requests(username, first_day, last_day, reason, status) VALUES(?, ?, ?, ?, 'pending')", user.username, first, last, str(form.get("reason", ""))[:200])
        raise back(request, "/me", "Leave requested. Your manager will decide.")

    @signed_in
    async def decide_leave(self, request):
        user, form = request["user"], await request.post()
        number, decision = int(form.get("id", 0)), "approved" if form.get("decision") == "approve" else "declined"
        found = await self.rows("SELECT username FROM leave_requests WHERE id = ? AND status = 'pending'", number)
        subject = self.company.directory.get(found[0]["username"]) if found else None
        if not subject or subject.manager != user.username:
            raise web.HTTPForbidden(reason="Only the person's own manager can decide.")
        self.require(request, "leave.approve", f"team:{subject.username}")
        await self.rows("UPDATE leave_requests SET status = ?, decided_by = ? WHERE id = ?", decision, user.username, number)
        self.log(f"leave {decision} subject={subject.username} user={user.username}")
        raise back(request, "/hr", f"Leave {decision}.")

    # -- documents ---------------------------------------------------------------------------
    @signed_in
    async def documents(self, request):
        return self.page(request, view="documents", files=self.host.vfs.list(UPLOADS), note=request.query.get("note", ""))

    @signed_in
    async def upload(self, request):
        self.require(request, "document.upload", "intranet")
        item = (await request.post()).get("file")
        if not isinstance(item, web.FileField):
            raise back(request, "/documents", "Choose a file first.")
        # Deliberate weakness W-04: any file type is accepted and served from the web root.
        name = re.split(r"[\\/]", item.filename)[-1]
        try:
            self.host.vfs.write(f"{UPLOADS}/{name}", item.file.read(), owner=request["user"].username, mode=0o644)
        except VfsError as problem:
            raise back(request, "/documents", str(problem)) from None
        self.log(f"upload file={name!r} user={request['user'].username} src={request.remote}")
        raise back(request, "/documents", f"{name} uploaded.")

    async def uploaded(self, request):
        path = f"{UPLOADS}/{request.match_info['name']}"
        if not self.host.vfs.exists(path) or self.host.vfs.is_dir(path):
            raise web.HTTPNotFound(reason="No such file.")
        data = self.host.vfs.read(path)
        if path.lower().endswith((".php", ".phtml")):
            # The web server "executes" PHP: a one-line web shell reaches the simulated shell.
            match, values = WEBSHELL.search(data.decode("utf-8", "replace")), {**request.query, **(await request.post())}
            if match and match[1] in values:
                result = await LinuxShell(self.company, self.host, "www-data", request.remote, cwd=UPLOADS).execute(str(values[match[1]]))
                return web.Response(text=result.out + result.err)
            return web.Response(text="")
        kind = mimetypes.guess_type(path)[0] or "application/octet-stream"
        return web.Response(body=data, content_type=kind)

    # -- accounts --------------------------------------------------------------------------------
    @signed_in
    async def helpdesk(self, request):
        self.require(request, "account.view", "*")
        text = request.query.get("q", "").lower()
        found = [u for u in self.company.directory.users.values() if text in u.username or text in u.name.lower()] if text else \
            [u for u in self.company.directory.users.values() if u.locked() or not u.active()]
        user = request["user"]
        return self.page(request, view="helpdesk", accounts=found[:60], q=text, note=request.query.get("note", ""),
                         may_change=self.can(user, "account.reset", "standard:x"), findings=self.company.audit() if self.can(user, "policy.audit", "*") else None)

    @signed_in
    async def helpdesk_action(self, request):
        form = await request.post()
        target = self.company.directory.get(str(form.get("username", "")))
        if not target:
            raise back(request, "/helpdesk", "No such account.")
        group = "standard" if target.kind in ("employee", "contractor") else "privileged"
        action, who = str(form.get("action", "")), request["user"].username
        if action == "unlock":
            self.require(request, "account.unlock", f"{group}:{target.username}")
            self.company.directory.unlock(target.username)
        elif action == "reset":
            self.require(request, "account.reset", f"{group}:{target.username}")
            try:
                self.company.directory.set_password(target, str(form.get("password", "")))
            except DirectoryError as problem:
                raise back(request, f"/helpdesk?q={target.username}", str(problem)) from None
        else:
            raise web.HTTPBadRequest(reason="Unknown action.")
        self.log(f"account {action} subject={target.username} user={who} src={request.remote}")
        raise back(request, f"/helpdesk?q={target.username}", f"Done: {action} for {target.username}.")

    async def password_page(self, request):
        return self.page(request, view="password", note="", rules=self.company.policy.auth)

    async def password_change(self, request):
        form = await request.post()
        name, old, new = (str(form.get(k, "")) for k in ("username", "old", "new"))
        try:
            self.company.directory.change_password(name, old, new)
            note = "Your password has been changed."
        except DirectoryError as problem:
            note = f"{problem}."
        self.log(f"password change user={name!r} src={request.remote} result=\"{note}\"")
        return self.page(request, view="password", note=note, rules=self.company.policy.auth, status=200 if note.startswith("Your") else 400)

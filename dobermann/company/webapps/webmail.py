"""Webmail on mail01."""
from __future__ import annotations

from aiohttp import web

from ..core import clients
from .base import WebService, back, signed_in


class WebmailService(WebService):
    name, title, template, login_service = "webmail", "Webmail", "webmail.html", "webmail"

    def routes(self, router) -> None:
        router.add_get("/", self.inbox)
        router.add_get("/m/{id:\\d+}", self.read)
        router.add_get("/compose", self.compose)
        router.add_post("/compose", self.send)

    def nav(self, user):
        return [("/", "Inbox"), ("/compose", "Write a message")]

    @property
    def store(self):
        return self.host.services["smtp"]

    @signed_in
    async def inbox(self, request):
        return self.page(request, view="inbox", messages=self.store.messages(request["user"].username), note=request.query.get("note", ""))

    @signed_in
    async def read(self, request):
        message = self.store.message(request["user"].username, request.match_info["id"])
        if not message:
            raise web.HTTPNotFound(reason="That message does not exist.")
        return self.page(request, view="read", message=message)

    @signed_in
    async def compose(self, request):
        return self.page(request, view="compose", to=request.query.get("to", ""), subject=request.query.get("subject", ""), error="")

    @signed_in
    async def send(self, request):
        form, user = await request.post(), request["user"]
        to, subject, body = (str(form.get(k, "")) for k in ("to", "subject", "body"))
        recipients = [a.strip() if "@" in a else f"{a.strip()}@{self.company.domain}" for a in to.replace(";", ",").split(",") if a.strip()]
        try:
            await clients.send_mail(self.company.fabric, self.host.ip, "mail01", user.email, recipients or ["-"], subject, body)
        except clients.NetError as problem:
            return self.page(request, view="compose", to=to, subject=subject, error=f"Not sent: {problem}", status=400)
        self.log(f"sent user={user.username} to={','.join(recipients)} src={request.remote}")
        raise back(request, "/", "Message sent.")

"""Turns events into signals. A signal is one notable behaviour, not a verdict: most
need several log lines to exist at all, and even ordinary work sends out weak ones.
Weights are how suspicious the behaviour is by itself, from 0 to 1; the correlator
and the model decide what a set of them means."""
from __future__ import annotations

import math
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .actors import FRONTS, Actor, Actors, kind_of_person
from .baseline import Baseline, origin_class, refusal
from ..company.core.fabric import CONTAINED
from .knowledge import Knowledge
from .language import (DISCOVERY, METACHARACTERS, PROBE_PATHS, SCANNERS, SCRIPTS, opens_the_firewall, program, read_sql, shell_traits, sql_shape,
                       web_shape, web_traits)

HOUR, DAY = 3600, 86400
CACHE_ADMIN = {"KEYS", "CONFIG", "FLUSHALL", "FLUSHDB", "INFO", "DBSIZE", "SCAN", "MONITOR", "SAVE", "BGSAVE", "SLAVEOF", "REPLICAOF", "MODULE", "EVAL", "DEBUG", "SHUTDOWN", "CLIENT", "SCRIPT"}
KNOWN_ENDINGS = {"txt", "csv", "doc", "docx", "xls", "xlsx", "pdf", "png", "jpg", "jpeg", "ppt", "pptx", "md", "json", "xml", "msg", "eml", "zip", "gif", "log", "cfg", "ini", "sql", "bak", "old", "tmp", "html", "rtf", "odt"}
PASSWORDS = re.compile(r"((?:PGPASSWORD|REDISCLI_AUTH|password|passwd|pwd|api_key|token)=)[^\s&;'\"]+", re.I)
RANSOM_NOTE = re.compile(r"(how.?to|readme|recover|restore|decrypt|ransom|unlock|your.?files|instructions).{0,24}\.(txt|html?|hta|md)$|decrypt|ransom", re.I)


@dataclass
class Signal:
    kind: str
    tactic: str
    weight: float
    title: str
    technique: str
    time: float
    actor: Actor
    events: list[int]
    mark: str = ""                            # signals of one kind with one mark count once
    host: str = ""                            # the machine it happened on
    success: bool = True                      # did it work, or was it refused?
    value: float = 0.0                        # how sensitive the thing touched is
    bits: float = 0.0                         # how unusual it is here
    floor: float = 0.0                        # enough by itself for this much risk
    link: tuple[str, ...] = field(default_factory=tuple)     # joins other cases


def grade(count: float, *steps: tuple[float, float]) -> float:
    """Weight for a count, straight lines between (count, weight) points."""
    if count < steps[0][0]:
        return 0.0
    for (a, low), (b, high) in zip(steps, steps[1:]):
        if count < b:
            return low + (high - low) * (count - a) / (b - a)
    return steps[-1][1]


class Memory:
    """What happened lately, by name and key: (time, value, event id)."""

    def __init__(self) -> None:
        """Create bounded observation windows indexed by name and correlation key."""
        self.held: dict[tuple[str, str], deque] = defaultdict(lambda: deque(maxlen=1500))

    def add(self, name: str, key: str, t: float, value, event: int) -> None:
        """Record an observation and the event that supports it."""
        self.held[name, key].append((t, value, event))

    def recent(self, name: str, key: str, t: float, seconds: float) -> list[tuple]:
        """Return entries within the window, allowing slight timestamp skew."""
        entries = self.held.get((name, key), ())
        return [entry for entry in entries if -5 <= t - entry[0] <= seconds]

    def drop(self, name: str, key: str) -> None:
        """Forget observations for a given name and correlation key."""
        self.held.pop((name, key), None)

    def prune(self, t: float) -> None:
        """Drop empty or stale windows from memory."""
        for key in [k for k, q in self.held.items() if not q or t - q[-1][0] > DAY]:
            del self.held[key]


def distinct(entries: list[tuple]) -> int:
    """Count the distinct observed values in a list of memory entries."""
    return len({e[1] for e in entries})


def ids(entries: list[tuple]) -> list[int]:
    """Return the most recent evidence IDs from memory entries."""
    return [e[2] for e in entries][-60:]


class Sensors:
    def __init__(self, know: Knowledge, baseline: Baseline, actors: Actors) -> None:
        """Bind the defensive event handlers and initialize their observation windows."""
        self.know, self.base, self.actors, self.memory = know, baseline, actors, Memory()
        # Dispatch by normalized event type so each handler can focus on evidence.
        self.routes = {
            "auth.login.failure": self.login_failed,
            "auth.login.success": self.login,
            "auth.mfa.required": self.code_asked,
            "auth.token.failure": self.no_token,
            "account.locked": self.locked,
            "account.password_changed": self.password_changed,
            "account.unlocked": self.unlocked,
            "access.denied": self.refused,
            "network.connection.denied": self.dropped,
            "network.connection.allowed": self.connected,
            "web.request": self.web,
            "db.query": self.query,
            "db.error": self.db_error,
            "cache.command": self.cache,
            "process.start": self.command,
            "privilege.denied": self.sudo_refused,
            "privilege.su": self.su,
            "device.command": self.device,
            "config.changed": self.device,
            "task.created": self.task,
            "service.changed": self.service,
            "dns.query": self.dns,
            "directory.search": self.directory,
            "directory.bind": self.directory,
            "directory.change_refused": self.directory,
            "directory.malformed": self.directory,
            "print.job": self.printed,
            "vpn.refused": self.tunnel,
            "vpn.failed": self.tunnel,
            "vpn.session.start": self.vpn,
            "mail.delivered": self.mail,
            "mail.rejected": self.mail,
            "mail.sent": self.mail,
            "app.diagnostics": self.diagnostics,
            "app.file_uploaded": self.uploaded,
            "app.payment_created": self.payment,
            "app.payment_approved": self.approved,
            "app.record_updated": self.record_changed,
            "app.record_viewed": self.record_viewed,
            "unparsed": self.unparsed,
        }
        for name in ("read", "write", "delete", "list", "access"):
            self.routes[f"file.{name}"] = self.file
        for name in ("truncated", "modified", "deleted", "cleared"):
            self.routes[f"log.{name}"] = self.log_touched

    def look(self, event: dict, actor: Actor, t: float) -> list[Signal]:
        """Dispatch one event and collect the findings produced by its handler."""
        self.event, self.actor, self.t, self.found = event, actor, t, []
        self.key = actor.keys[0]
        details = event["details"]
        # Copied lines from a rewritten log are retained as evidence. The sensor
        # uses the separate log-tampering event to report the rewrite itself.
        if details.get("after_tampering"):
            return self.found
        if handler := self.routes.get(event["event_type"]):
            handler(event, details)
        return self.found

    def say(self, kind: str, tactic: str, weight: float, title: str, technique: str = "", *, events: list[int] | None = None, **more) -> None:
        """Create a finding with sanitized text and deduplicated evidence IDs."""
        if not weight >= .02:
            return
        # Default to the current event's outcome and attribution.
        event = self.event
        more.setdefault("host", event.get("dest_host") or event["host"])
        more.setdefault("success", event["outcome"] not in ("failure", "denied"))
        actor = more.pop("actor", self.actor)

        # Redact secrets for the incident view and always include the current event.
        title = PASSWORDS.sub(r"\1***", title)
        evidence = list(dict.fromkeys([*(events or []), event["id"]]))
        self.found.append(Signal(kind, tactic, min(weight, .99), title, technique, self.t, actor, evidence, **more))

    def recall(self, name: str, value, seconds: float, key: str | None = None) -> list[tuple]:
        """Add this event to a memory and return what that memory holds now."""
        key = key or self.key
        self.memory.add(name, key, self.t, value, self.event["id"])
        return self.memory.recent(name, key, self.t, seconds)

    # -- logging in -----------------------------------------------------------------------
    def login_failed(self, e, d) -> None:
        """Correlate failed logins by account, source, and authentication step."""
        # Authentication can appear in several logs. Count the authoritative record.
        if not e["is_primary"]:
            return
        user, source, reason, service = e.get("user") or "?", self.key, e.get("reason") or "", e.get("dest_service") or ""
        victim, own = f"user:{user}", self.know.at_own_desk(user, e.get("src_host"))
        by_pair = self.recall("fail", user, 900, f"{source}|{user}")
        from_source, to_user = self.recall("fail-from", user, DAY), self.recall("fail-to", source, DAY, victim)
        outside = e.get("src_zone") == "internet"
        special = {"account disabled": .5, "account expired": .5, "not authorised": .42, "unknown user": .13, "account locked": .12, "wrong one-time code": .14}.get(reason, .05)
        if reason == "not authorised":
            special *= 1 if self.base.novelty(f"login:{self.know.peers(user)}", f"{origin_class(self.know, e)}>{service}") > .3 else .5
            self.say("not-entitled", "policy-violation", special, f"{user} tried to log in to {service} on {e.get('dest_host')}, which their role does not include", "T1078", mark=f"{service}")
        else:
            self.say("login-failed", "credential-access", special, f"Failed login as {user}: {reason or 'refused'}", "T1110", mark=reason)
        # Detect repeated failures for the same source and account at two timescales.
        count = len(by_pair)
        self.say("guessing", "credential-access", grade(count, (3, .1), (4, .42), (5, .55), (8, .85), (15, .95)) * (.4 if own else 1),
                 f"{count} failed logins as {user} within 15 minutes", "T1110.001", events=ids(by_pair), mark=user)
        slow = self.memory.recent("fail", f"{source}|{user}", self.t, DAY)
        self.say("slow-guessing", "credential-access", grade(len(slow), (7, .4), (12, .75), (20, .9)) * (.35 if own else 1), f"{len(slow)} failed logins as {user} spread over the day", "T1110.001", events=ids(slow), mark=user)
        # Distinguish sources that touch many accounts from accounts targeted widely.
        names = distinct(from_source)
        self.say("spraying", "credential-access", grade(names, (2, .15), (3, .55), (5, .8), (8, .95)), f"{names} different accounts tried from one place", "T1110.003", events=ids(from_source))
        places = distinct(to_user)
        self.say("many-places", "credential-access", grade(places, (3, .5), (4, .7), (6, .92)), f"{user} was attacked from {places} different addresses", "T1110.003", events=ids(to_user), mark=user, link=(victim,))
        codes = [x for x in self.recall("code", reason, HOUR, f"{victim}#") if x[1] == "wrong one-time code"]
        self.say("code-guessing", "credential-access", grade(len(codes), (3, .5), (5, .85)), f"{len(codes)} wrong one-time codes for {user}, whose password is already known", "T1111", events=ids(codes), mark=user)
        if outside:
            crowd = self.recall("fail-outside", source, 1200, "internet")
            sources, people = distinct(crowd), len({x[2] for x in crowd})
            self.say("distributed-guessing", "credential-access", grade(sources, (4, .3), (5, .55), (8, .85)), f"{people} failed logins from {sources} internet addresses in 20 minutes", "T1110.004", events=ids(crowd), link=("wave:internet",))

    def code_asked(self, e, d) -> None:
        """Track primary MFA challenges that have not led to a successful login."""
        if not e["is_primary"]:
            return
        user = e.get("user") or "?"
        asked = self.recall("asked", self.key, 1800, f"user:{user}")
        self.say("code-pending", "credential-access", grade(len(asked), (1, .04), (2, .3), (3, .62), (5, .88)), f"Right password for {user} but no one-time code given, {len(asked)} times", "T1621", events=ids(asked), mark=user, success=False)

    def login(self, e, d) -> None:
        """Check a successful login against preceding failures, account history, and origin."""
        user, source, service, know = e.get("user") or "?", self.key, e.get("dest_service") or "", self.know
        kind, host, zone = know.kind(user), e.get("src_host"), e.get("src_zone") or ""
        if not e["is_primary"]:
            return
        self.memory.drop("asked", f"user:{user}")
        if d.get("local_account"):
            self.say("built-in-account", "initial-access", .85, f"The built-in account '{user}' of {e['host']} was used", "T1078.001", value=.7)
            return
        if d.get("anonymous"):
            self.say("anonymous-ftp", "initial-access", .42, "Anonymous login to the file server", "T1078.001")
            return
        # what came before
        failed = self.memory.recent("fail-to", f"user:{user}", self.t, 2 * HOUR)
        own = know.at_own_desk(user, host)
        here = self.memory.recent("fail-from", source, self.t, 2 * HOUR)
        if len(failed) >= 4:
            self.say("in-after-guessing", "initial-access", grade(len(failed), (4, .55), (6, .85), (10, .95)) * (.3 if own else 1), f"{user} got in after {len(failed)} failed attempts", "T1078", events=ids(failed), value=.4)
        others = [x for x in here if x[1] != user]
        if distinct(others) >= 2:
            self.say("in-after-spraying", "initial-access", grade(distinct(others), (2, .6), (4, .95)), f"{user} got in from a place that also tried {distinct(others)} other accounts", "T1078", events=ids(others), value=.4)
        if kind == "customer":
            return
        # who, from where
        origin = origin_class(know, e)
        strange = self.base.novelty(f"login:{know.peers(user)}", f"{origin}>{service}")
        bits = self.base.bits(f"login:{know.peers(user)}", f"{origin}>{service}")
        if kind == "unknown":
            self.say("unlisted-account", "initial-access", .72, f"{user} logged in but belongs to nobody who works here", "T1078.002", value=.4, floor=.6)
        elif kind == "service" and strange > .15:
            self.say("service-account-misuse", "lateral-movement", .3 + .5 * strange, f"Service account {user} was used from {host or zone} for {service}", "T1078.002", bits=bits, mark=f"{user}{service}", value=.5)
        elif host in know.owner and not own and kind in ("employee", "admin", "contractor"):
            # Borrowing an absent colleague's desk happens, and IT visits people. Two others taking turns at one desk is something else.
            owner = know.owner[host]
            absent = not any(x[1] == source for x in self.memory.recent("place", f"user:{owner}", self.t, 8 * HOUR))
            borrowed = know.dept(user) == "it" or know.peers(user) == know.peers(owner) and absent
            self.say("wrong-desk", "lateral-movement", .25 if borrowed else .6 if kind != "contractor" else .5, f"{user} logged in at {host}, the desk of {know.owner[host]}", "T1078", mark=user, value=.3, floor=0 if borrowed or kind == "contractor" else .55, link=(f"user:{user}", f"host:{host}"))
        elif kind == "admin" and (zone in ("internet", "vpn") or strange > .5):
            approved = host == know.jump                        # the jump host is the way they are meant to come
            themselves = zone == "vpn" and f"user:{user.removeprefix('adm-')}" in self.actor.keys and e.get("dest_host") == know.jump
            self.say("admin-odd-route", "privilege-escalation", .12 if approved else .25 if themselves else .5, f"Administrator {user} logged in to {e.get('dest_host')} from {host or zone}", "T1078.002", bits=bits, value=.6)
        elif strange > .5:
            self.say("odd-login", "initial-access", .28 * strange, f"Unusual for {know.peers(user)}: {service} from {host or zone}", "T1078", bits=bits, mark=service)
        if zone == "internet" and service in ("vpnportal", "webmail"):
            self.say("remote-login", "initial-access", .1 if kind == "contractor" else .05, f"{user} logged in from the internet", "T1133")
        # in two places
        places = {x[1] for x in self.recall("place", source, HOUR, f"user:{user}") if not x[1].startswith("srv:")}
        if kind in ("employee", "contractor") and len(places) > 1:
            self.say("two-places", "initial-access", grade(len(places), (2, .1), (3, .4), (4, .7)), f"{user} was active from {len(places)} places within an hour", "T1078")
        # a password somebody else just set
        self.memory.add("entered", user, self.t, (source, host, zone), e["id"])
        for when, (helper, helper_key), number in self.memory.recent("reset", user, self.t, 4 * HOUR)[-1:]:
            self._after_reset(user, helper, helper_key, source, host, zone, self.t - when, number)
        # a password that was lying in a document
        if kind == "service" and host not in FRONTS:             # an application logging in as itself is not the visitor's doing
            for when, path, number in self.memory.recent("secret", source, self.t, DAY)[-1:]:
                self.say("found-password-used", "lateral-movement", .9, f"{user} was used shortly after '{path}', which holds its password, was opened from the same place", "T1552.001", events=[number], value=.8)

    def _after_reset(self, user, helper, helper_key, source, host, zone, waited, number) -> None:
        """Correlate a successful login with a recent reset by another account."""
        if helper_key == source or helper == self.know.owner.get(host or ""):
            self.say("reset-and-enter", "privilege-escalation", .9, f"{helper} reset the password of {user} and then logged in as {user}", "T1098", events=[number], link=(f"user:{helper}", f"user:{user}"), value=.6)
        elif zone == "internet":                                 # a caller who talked the helpdesk into it looks like this
            weight = .5 if waited < 600 else .3
            self.say("reset-then-remote", "initial-access", weight, f"{user} logged in from the internet {round(waited / 60)} minutes after a password reset by {helper}", "T1098", events=[number], link=(f"user:{helper}", f"user:{user}"), value=.5)

    def no_token(self, e, d) -> None:
        """Track requests for protected data without a valid credential."""
        if not e["is_primary"]:
            return
        tried = self.recall("token", d.get("url", ""), HOUR)
        self.say("no-credentials", "initial-access", grade(len(tried), (1, .5), (3, .62), (8, .88)), f"Protected data asked for without a valid login: {d.get('url')}" + (f", {len(tried)} times" if len(tried) > 1 else ""), "T1190", events=ids(tried), value=.3)

    def locked(self, e, d) -> None:
        """Track distinct accounts locked after failed authentication attempts."""
        if not e["is_primary"]:
            return
        everyone = self.recall("locked", e["user"], HOUR)
        self.say("lockouts", "impact", grade(distinct(everyone), (1, .1), (2, .6), (3, .88)), f"{distinct(everyone)} accounts locked by failed logins", "T1531", events=ids(everyone), success=True)

    def password_changed(self, e, d) -> None:
        """Track password changes and relate helpdesk resets to nearby logins."""
        subject, user = d.get("subject"), e.get("user")
        if e["outcome"] == "failure":
            tries = self.recall("change-failed", subject, HOUR)
            self.say("password-change-refused", "credential-access", grade(len(tries), (1, .05), (3, .4), (6, .8)), f"{len(tries)} refused password changes", "T1110", events=ids(tries))
        elif subject and subject != user:
            self.memory.add("reset", subject, self.t, (user, self.key), e["id"])
            # Two logs with whole seconds can put the login that followed just before the reset.
            for when, (source, host, zone), number in self.memory.recent("entered", subject, self.t, 1)[-1:]:
                self._after_reset(subject, user, self.key, source, host, zone, 0, number)
            done = self.recall("resets", subject, HOUR)
            self.say("password-reset", "persistence", grade(distinct(done), (1, .07), (3, .25), (5, .65), (8, .85)), f"{user} reset the password of {distinct(done)} account(s)", "T1098", events=ids(done), value=.4)
        elif e.get("src_zone") in ("internet", "vpn") or e.get("src_host") and not self.know.at_own_desk(user, e["src_host"]):
            self.say("password-changed-elsewhere", "persistence", .4, f"The password of {user} was changed from {e.get('src_host') or e.get('src_zone')}", "T1098", value=.4)

    def unlocked(self, e, d) -> None:
        """Track how many different accounts an actor has unlocked."""
        done = self.recall("unlocks", d.get("subject"), HOUR)
        self.say("unlock", "persistence", grade(distinct(done), (1, .03), (4, .3), (8, .6)), f"{distinct(done)} accounts unlocked by {e.get('user')}", "T1098", events=ids(done))

    # -- refusals ----------------------------------------------------------------------------
    def refused(self, e, d) -> None:
        """Compare denied actions with routine refusals and track repeated probing."""
        user, (place, what) = e.get("user") or "?", refusal(e)
        group = f"refused:{self.know.peers(user)}"
        usual = self.base.seen(group, f"{place}|{what}")
        routine = max(1 - usual / 6, .12)                               # colleagues run into this all the time
        action, resource = str(d.get("action") or ""), str(d.get("resource") or d.get("path") or e.get("reason") or "")
        level = self.know.share_level(resource) if "path" in d else .8 if re.search(r"hr\.|payment|payroll|account\.|audit|configure|sudo", action + resource) else .5
        if e.get("reason") == "separation of duties":
            self.say("own-approval", "policy-violation", .88, f"{user} tried to approve a payment they created themselves", "T1657", value=.8, floor=.6)
        self.say("refused", "policy-violation", (.5 + .12 * level) * routine, f"{user} was refused {action or 'access'} on {resource[:80] or e['host']}", "T1078", mark=f"{place}|{resource}", value=level)
        if routine > .5:
            tried = self.recall("refused", f"{place}|{resource}", DAY)
            self.say("many-refusals", "discovery", grade(distinct(tried), (2, .62), (3, .78), (5, .94)), f"{user} was refused {distinct(tried)} different things", "T1083", events=ids(tried), value=level)

    def sudo_refused(self, e, d) -> None:
        """Record denied elevated commands and inspect their logged text."""
        wrong = "password" in (e.get("reason") or "")
        tries = self.recall("sudo", d.get("command"), HOUR)
        self.say("sudo-refused", "privilege-escalation", (.2 if wrong else .55) if len(tries) < 3 else .75, f"{e.get('user')} may not run as root on {e['host']}: {d.get('command', '')[:80]}", "T1548.003", events=ids(tries), value=.5)
        self._text(d.get("command") or "", .7)

    def su(self, e, d) -> None:
        """Record a successful or refused account switch."""
        self.say("switch-user", "privilege-escalation", .35 if e["outcome"] == "failure" else .2, f"{e.get('user')} switched to {d.get('subject')} on {e['host']}" + (" (refused)" if e["outcome"] == "failure" else ""), "T1548")

    # -- network ---------------------------------------------------------------------------------
    def dropped(self, e, d) -> None:
        """Assess firewall denials against the baseline and recent connections."""
        if e.get("reason") == CONTAINED:                          # our own doing, not news about them
            return
        source = e.get("src_host") if e.get("src_host") in self.know.servers else e.get("src_zone") or "-"
        target, port = e.get("dest_host") or e.get("dest_ip") or "?", e.get("dest_port")
        label = target if target in self.know.servers else "workstation"
        routine = max(1 - self.base.seen(f"drop:{source}", f"{label}:{port}") / 6, .12)
        outside = e.get("src_zone") == "internet"
        self.say("blocked-connection", "discovery", (.55 if outside else .47) * routine, f"The firewall stopped {e.get('src_host') or e.get('src_ip')} from reaching {target}:{port}", "T1046", mark=f"{target}:{port}", value=self.know.criticality(target))
        seen = self.recall("dropped", f"{target}:{port}", DAY)
        self.say("port-scan", "discovery", grade(distinct(seen), (2, .6), (3, .78), (6, .95)) * routine, f"{distinct(seen)} closed doors tried from one place", "T1046", events=ids(seen))

    def connected(self, e, d) -> None:
        """Compare allowed connections with normal routes and recent traffic volume."""
        host = e.get("src_host")
        source, target = host if host in self.know.servers else e.get("src_zone") or "-", e.get("dest_host") or "?"
        value = f"{target if target in self.know.servers else 'workstation'}:{e.get('dest_port')}"
        strange = self.base.novelty(f"flow:{source}", value)
        if strange > .3 and source != "operator":
            self.say("new-route", "lateral-movement", (.12 if host == self.know.jump and self.actor.kind == "admin" else .3) * strange, f"{host or source} does not usually talk to {target}:{e.get('dest_port')}", "T1021", mark=value, bits=self.base.bits(f"flow:{source}", value), value=self.know.criticality(target))
        doors = self.recall("doors", f"{target}:{e.get('dest_port')}", 60)
        self.say("many-doors", "discovery", grade(distinct(doors), (9, .25), (12, .6), (20, .9)), f"{distinct(doors)} different services contacted within a minute", "T1046", events=ids(doors))
        rush = self.recall("rush", target, 60)
        self.say("flood", "impact", grade(len(rush), (150, .3), (400, .8)), f"{len(rush)} connections within a minute", "T1499", events=ids(rush))

    def tunnel(self, e, d) -> None:
        """Track repeated refused or failed connections over the VPN."""
        tries = self.recall("tunnel", e["event_type"], HOUR)
        self.say("tunnel-trouble", "initial-access", grade(len(tries), (1, .15), (3, .4), (6, .7)), f"{len(tries)} refused or failed connections through the VPN", "T1133", events=ids(tries))

    def vpn(self, e, d) -> None:
        """Record the opening of a VPN session as contextual evidence."""
        self.say("vpn-session", "initial-access", .1 if self.actor.kind == "contractor" else .04, f"{e.get('user')} opened a VPN session from {e.get('src_ip')}", "T1133")

    # -- web --------------------------------------------------------------------------------------
    def web(self, e, d) -> None:
        """Evaluate web request patterns, missing pages, and repeated errors."""
        url, status, host = d.get("url", ""), d.get("status", 0), e["host"]
        shape, item = web_shape(url)
        for trait in web_traits(url):
            self.say(f"web-{trait.name}", trait.tactic, trait.weight, f"{trait.title}: {url[:110]}", trait.technique, value=.5, success=status < 400)
        if SCANNERS.search(d.get("agent") or ""):
            self.say("attack-tool", "discovery", .6, f"The client calls itself {d['agent'][:50]}", "T1595.002")
        if SCRIPTS.search(url.split("?")[0]) and status == 200:
            self.say("script-in-uploads", "execution", .85 if "upload" in url else .3, f"A script on {host} was opened: {url[:90]}", "T1505.003", value=.7)
        if status in (404, 405, 400) and not web_traits(url):
            missing = self.recall("missing", url.split("?")[0], HOUR)
            odd = sum(bool(PROBE_PATHS.search(x[1])) for x in {m[1]: m for m in missing}.values())
            self.say("hidden-pages", "discovery", max(grade(distinct(missing), (4, .25), (6, .5), (12, .88)), grade(odd, (1, .25), (2, .5), (4, .8), (7, .93))), f"{distinct(missing)} pages that do not exist were asked for", "T1595.003", events=ids(missing))
        if item and item.isdigit() and status < 400:
            asked = self.recall("objects", int(item), HOUR, f"{self.key}{host}{shape}")
            numbers = sorted({x[1] for x in asked})
            run = best = 1
            for a, b in zip(numbers, numbers[1:]):
                run = run + 1 if b - a == 1 else 1
                best = max(best, run)
            steps = [b - a for a, b in zip(numbers, numbers[1:])]
            regular = max((steps.count(s) for s in set(steps)), default=0) / max(len(steps), 1) if len(steps) >= 5 else 0
            self.say("walking-numbers", "collection", max(grade(best, (3, .22), (4, .5), (5, .78), (10, .95)), grade(len(numbers), (18, .4), (28, .8)), .8 * (regular > .8)),
                     f"{len(numbers)} records fetched one after another by number from {host}", "T1213", events=ids(asked), value=.55)
        if status >= 500:
            broken = self.recall("broken", shape, HOUR)
            self.say("server-errors", "initial-access", grade(len(broken), (1, .06), (4, .35), (10, .6)), f"{len(broken)} requests made {host} fail", "T1190", events=ids(broken))
        if status == 403:
            self.say("page-refused", "policy-violation", .05, f"{host} refused {url[:80]}", "T1083", mark=shape)

    def diagnostics(self, e, d) -> None:
        """Flag suspicious command text in a logged diagnostics request."""
        command = d.get("command") or ""
        if METACHARACTERS.search(command):
            self.say("command-injection", "execution", .9, f"A web form on {e['host']} was made to run commands: {command[:110]}", "T1059.004", value=.8, floor=.6)

    def uploaded(self, e, d) -> None:
        """Assess uploaded files by type and recent upload activity."""
        name = d.get("path") or ""
        if SCRIPTS.search(name):
            self.say("script-upload", "persistence", .82, f"{e.get('user')} uploaded a program to the web server: {name[:60]}", "T1505.003", value=.6)
        else:
            count = self.recall("uploads", name, HOUR)
            packed = re.search(r"\.(zip|7z|rar|tar|gz|sql|db|bak)$", name, re.I)
            self.say("upload", "exfiltration", .22 if packed else grade(len(count), (1, .03), (10, .14), (30, .5)), f"{e.get('user')} uploaded {name[:60]}" + (f" and {len(count) - 1} more within the hour" if len(count) > 1 else ""), "T1567",
                     mark=name if packed else "")

    # -- files ------------------------------------------------------------------------------------
    def file(self, e, d) -> None:
        """Assess file access using sensitivity, ownership context, and recent operations."""
        verb, path, ftp = e["event_type"].split(".")[1], str(d.get("path") or "").replace("\\", "/").lstrip("/"), e.get("dest_service") == "ftp"
        if e["outcome"] == "failure":
            missing = self.recall("no-file", path, HOUR)
            self.say("guessing-files", "discovery", grade(distinct(missing), (3, .2), (6, .5), (12, .8)), f"{distinct(missing)} files asked for that do not exist", "T1083", events=ids(missing))
            return
        level, share = self.know.share_level(path), path.split("/")[0]
        if verb == "list":
            shares = self.recall("shares", share, HOUR)
            self.say("share-tour", "discovery", grade(distinct(shares), (3, .05), (4, .2), (6, .5)), f"{distinct(shares)} shares listed", "T1135", events=ids(shares))
            return
        if verb in ("read", "access"):
            self._file_read(path, level, e["id"])
        elif verb == "write":
            self._file_write(path, level)
        elif verb == "delete":
            self._file_delete(path, level)
        if ftp and e.get("user") in ("anonymous", "ftp"):
            self.say(f"anonymous-{verb}", "exfiltration" if verb == "write" else "collection", .45 if verb == "write" else .22, f"An anonymous visitor {'left' if verb == 'write' else 'took'} '{path}'", "T1048", mark=path)

    def _file_read(self, path: str, level: float, event_id: int) -> None:
        """Record reads of monitored files and flag broad collection activity."""
        # Recognize specifically monitored files before scoring the read volume.
        if self.know.is_decoy(path):
            self.say("decoy-opened", "collection", .95, f"The decoy file '{path}' was opened", "T1083", value=.6, floor=.8)
        if self.know.is_secret(path):
            self.memory.add("secret", self.key, self.t, path, event_id)
            self.say("secret-document", "credential-access", .24, f"'{path}', a document with a password or account in it, was opened", "T1552.001", value=.6)

        # Exclude files the actor created from the collection count.
        read = self.recall("read", path, 1800)
        made = self._made()
        read = [x for x in read if x[1] not in made]
        folders = {x[1].rsplit("/", 1)[0] for x in read}
        self.say("bulk-read", "collection", grade(distinct(read), (6, .12), (8, .35), (12, .62), (20, .85), (40, .95)), f"{distinct(read)} files from {len(folders)} folders read within half an hour", "T1039", events=ids(read), value=level)
        if level >= .5:
            self.memory.add("sensitive", self.key, self.t, path, event_id)
            self.say("sensitive-read", "collection", .03 + .05 * level, f"'{path}' was read", "T1039", mark=path, value=level)

    def _file_write(self, path: str, level: float) -> None:
        """Detect unusually broad writes and replacements of previously read files."""
        # Compare new writes with files the actor read but did not create.
        wrote = self.recall("write", path, 1800)
        ending = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
        before = {x[1] for x in self.memory.recent("read", self.key, self.t, 1800)}
        made = self._made()
        touched = (before - made) & {x[1].rsplit(".", 1)[0] if ending not in KNOWN_ENDINGS else x[1] for x in wrote}
        self.say("bulk-write", "impact", grade(distinct(wrote), (6, .15), (9, .45), (15, .75), (30, .92)) * (1 if touched else .5), f"{distinct(wrote)} files written within half an hour", "T1486", events=ids(wrote), value=level)

        # Classify suspicious names separately from the write volume.
        if ending and ending not in KNOWN_ENDINGS and not SCRIPTS.search(path):
            odd = [x for x in wrote if x[1].lower().endswith("." + ending)]
            self.say("odd-ending", "impact", grade(distinct(odd), (1, .15), (2, .5), (4, .88)), f"{distinct(odd)} files now end in .{ending}", "T1486", events=ids(odd), mark=ending, value=level)
        if RANSOM_NOTE.search(path):
            self.say("ransom-note", "impact", .6, f"A file that reads like a ransom note: '{path}'", "T1486", value=.6)
        if SCRIPTS.search(path):
            self.say("program-on-share", "lateral-movement", .5, f"A program was put on a share: '{path}'", "T1080", mark=path)
        self.say("read-then-replaced", "impact", grade(len(touched), (3, .4), (5, .75), (10, .93)), f"{len(touched)} files were read and then replaced", "T1486", events=ids(wrote), value=level)

    def _file_delete(self, path: str, level: float) -> None:
        """Assess deletion volume and whether the actor created the files."""
        gone = self.recall("delete", path, 1800)
        made = self._made()
        foreign = [x for x in gone if x[1] not in made]
        self.say("bulk-delete", "impact", max(grade(distinct(foreign), (1, .08), (3, .4), (5, .7), (10, .93)), grade(distinct(gone), (5, .1), (12, .3), (30, .6))), f"{distinct(gone)} files deleted, {distinct(foreign)} of them not their own", "T1485", events=ids(gone), value=max(level, .4))

    def _made(self) -> set[str]:
        """Files this actor made: written before they were ever read. Overwriting somebody's file does not make it theirs."""
        read, made = {}, set()
        for when, path, number in self.memory.recent("read", self.key, self.t, DAY):
            read.setdefault(path, (when, number))
        for when, path, number in self.memory.recent("write", self.key, self.t, DAY):
            if path not in read or (when, number) < read[path]:
                made.add(path)
        return made

    def printed(self, e, d) -> None:
        """Relate print activity to job volume and recent reads of sensitive files."""
        jobs = self.recall("print", d.get("job"), HOUR)
        self.say("print", "exfiltration", grade(len(jobs), (1, .04), (4, .3), (8, .6)) + (.15 if (d.get("bytes") or 0) > 40_000 else 0), f"{len(jobs)} print job(s) from {e.get('src_host') or e.get('src_ip')}", "T1052", events=ids(jobs))
        if taken := self.memory.recent("sensitive", self.key, self.t, 600):
            self.say("sensitive-print", "exfiltration", .1, f"Printed after reading '{taken[-1][1]}'", "T1052", events=ids(taken[-3:]), value=.5)

    # -- data ----------------------------------------------------------------------------------------
    def query(self, e, d) -> None:
        """Assess a logged statement using query traits, sensitivity, and normal workload."""
        user, statement, database = e.get("user") or "?", d.get("statement", ""), d.get("database", "")
        sql, kind, host, zone = read_sql(statement), self.know.kind(user), e.get("src_host"), e.get("src_zone") or ""
        group, shape = f"sql:{self.know.peers(user)}@{origin_class(self.know, e)}", sql_shape(statement)
        levels = [self.know.table_level(database, t) for t in sql.tables]
        level, bits, strange = max(levels, default=.1), self.base.bits(group, shape), self.base.novelty(group, shape)
        application = kind == "service" and host in FRONTS
        for trait in sql.traits:
            self.say(f"sql-{trait.name}", trait.tactic, trait.weight, f"{trait.title}: {statement[:110]}", trait.technique, value=level)
        if application and strange > .5:
            # A new page of the application also does this. Only a query that is odd in itself weighs more.
            self.say("application-off-script", "initial-access", .5 + .35 * strange if sql.traits else .08 + .2 * strange, f"{user} on {host} sent a query it never sends: {statement[:100]}", "T1190", bits=bits, mark=shape[:60], value=level)
        elif not application and strange > .5:
            self.say("unusual-query", "collection", .06 + .06 * level, f"New query for {self.know.peers(user)}: {statement[:100]}", "T1213", bits=bits, mark=shape[:60], value=level)
        if application:
            return
        human = kind != "service" or host not in self.know.servers
        if sql.catalog:
            self.say("listing-tables", "discovery", .36, f"{user} listed the tables of {database}", "T1087", mark=database, value=.4)
        if sql.whole and human:
            taken = self.recall("tables", f"{database}.{'+'.join(sql.tables)}", HOUR)
            self.say("whole-tables", "collection", grade(distinct(taken), (1, .16 + .22 * level), (2, .55), (3, .78), (5, .93)), f"{distinct(taken)} whole table(s) copied by {user}: {', '.join(sorted({x[1] for x in taken}))[:100]}", "T1213", events=ids(taken), value=level)
        if "integration_settings" in sql.tables:
            self.say("settings-read", "credential-access", .5, f"{user} read the integration settings, which name the backup key", "T1552", value=.8)
        if "portal_users" in sql.tables or "payroll" in sql.tables and self.know.peers(user) != "hr":
            self.say("secrets-table", "credential-access", .55, f"{user} read {' and '.join(sql.tables)}", "T1555", value=1.0)

    def db_error(self, e, d) -> None:
        """Track repeated database errors caused by application queries."""
        if e["host"] != "db01":
            wrong = self.recall("db-error", e.get("reason"), HOUR)
            self.say("broken-queries", "initial-access", grade(len(wrong), (1, .12), (2, .3), (3, .55), (6, .8)), f"{len(wrong)} malformed queries through {e['host']}: {(e.get('reason') or '')[:80]}", "T1190", events=ids(wrong), success=False)

    def cache(self, e, d) -> None:
        """Assess administrative cache commands and repeated session reads."""
        command, source = d.get("command", ""), e.get("src_host") or e.get("src_zone") or "-"
        strange = max(self.base.novelty(f"cache:{source}", command), .6 if source not in FRONTS else 0)
        stranger = source not in FRONTS
        if command in CACHE_ADMIN:
            self.say("cache-inspected", "impact" if command.startswith("FLUSH") else "credential-access", .8 if command in ("FLUSHALL", "FLUSHDB", "CONFIG", "KEYS", "SCAN", "MONITOR") else .62, f"{source} ran {command} on the session cache", "T1539", mark=command, value=.7)
        elif not self.base.totals.get(f"cache:{source}") or strange > .3:
            self.say("cache-stranger", "lateral-movement", .62 if stranger else .14, f"{source} used the session cache in a way it never does", "T1539", mark=command, value=.6)
        keys = [a for a in d.get("args", [])[:1]]
        if command in ("GET", "HGETALL", "LRANGE") and keys:
            asked = self.recall("cache-keys", keys[0], 300, f"{self.key}{source}")
            self.say("session-harvest", "credential-access", grade(distinct(asked), (10, .3), (25, .8)), f"{distinct(asked)} different sessions read", "T1539", events=ids(asked), value=.7)

    # -- command lines ---------------------------------------------------------------------------------
    def _text(self, command: str, factor: float = 1.0) -> None:
        """Turn matched shell command traits into weighted findings."""
        for trait in shell_traits(command):
            self.say(f"cmd-{trait.name}", trait.tactic, trait.weight * factor, f"{trait.title}: {command[:110]}", trait.technique, host=self.event["host"],
                     value=max(self.know.criticality(self.event["host"]), .3), floor=.6 if trait.weight >= .9 else 0)

    def command(self, e, d) -> None:
        """Assess process starts using command traits, origin, and baseline frequency."""
        command, user, kind = d.get("command") or "", e.get("user"), self.know.kind(e.get("user"))
        host, tool = e["host"], program(command)
        if user == "www-data":
            if not re.fullmatch(r"ping -c 3 [\w.:-]*", command):
                self.say("web-server-shell", "execution", .9, f"The web server on {host} ran: {command[:110]}", "T1505.003", value=.7, floor=.6)
        self._text(command)
        human = self.actor.user if kind_of_person(self.know, self.actor.user) else user
        group = f"run:{kind}"
        if tool in DISCOVERY and kind != "system":
            looked = self.recall("looked", tool, 600)
            admin = kind in ("admin",)
            self.say("looking-around", "discovery", grade(distinct(looked), (3, .1), (4, .25), (6, .6), (9, .85)) * (.35 if admin else 1), f"{distinct(looked)} different commands to learn about the system", "T1082", events=ids(looked), host=host)
        strange = self.base.novelty(group, tool)
        if strange > .4 and self.base.totals.get(group, 0) > 60:
            self.say("unusual-command", "execution", (.12 if kind == "admin" else .2) * strange, f"{human or user} ran {tool}, which accounts like this do not", "T1059", bits=self.base.bits(group, tool), mark=tool, host=host)

    def task(self, e, d) -> None:
        """Record creation of a scheduled task as persistence evidence."""
        self.say("job-created", "persistence", .42, f"{e.get('user')} created a {d.get('kind') or 'task'} on {e['host']}: {d.get('command') or d.get('name') or ''}"[:140], "T1053", value=.5)

    def service(self, e, d) -> None:
        """Track distinct services stopped by the actor."""
        if d.get("action") == "stop":
            stopped = self.recall("stopped", f"{e['host']}/{d.get('service')}", HOUR)
            self.say("service-stopped", "impact", grade(distinct(stopped), (1, .07), (2, .3), (3, .6), (5, .85)), f"{distinct(stopped)} service(s) stopped, last {d.get('service')} on {e['host']}", "T1489", events=ids(stopped), value=self.know.criticality(e["host"]))

    def log_touched(self, e, d) -> None:
        """Flag altered logs and attach the affected machine to the finding."""
        what = e["event_type"].split(".")[1]
        actor = self.actor
        for since, who, src, keys in reversed(self.actors.shells[e["host"]]):
            if self.t - since < 900:
                actor = Actor(keys, who, who, self.know.kind(who), "servers", e["host"])
                break
        self.say("log-altered", "defense-evasion", .92, f"A log on {e['host']} was {what}: {e.get('reason') or d.get('message') or ''}"[:140], "T1070", actor=actor, host=e["host"], success=True, value=max(self.know.criticality(e["host"]), .6), floor=.75)

    def device(self, e, d) -> None:
        """Assess network device commands and logged configuration changes."""
        text = d.get("command") or d.get("change") or ""
        user, words = e.get("user"), text.lower().split()
        if words[:1] in (["show"], ["exit"], ["write"], ["enable"], ["help"]):
            if self.know.kind(user) != "admin":
                self.say("device-look", "discovery", .3, f"{user} looked at the settings of {e['host']}", "T1016")
            return
        if danger := opens_the_firewall(text):
            self.say("firewall-change", "defense-evasion", danger[0], f"{user} changed the firewall: {danger[1]}", "T1562.004", mark=text[:60], value=.9, floor=.6 if danger[0] >= .85 else 0)
        elif words[:1] == ["shutdown"]:
            self.say("port-shut", "impact", .65, f"{user} cut a machine off at {e['host']}", "T1489", value=.8)
        else:
            self.say("device-configured", "persistence", .06, f"{user} configured {e['host']}: {text[:60]}", "T1601")

    # -- directory and names ---------------------------------------------------------------------------
    def directory(self, e, d) -> None:
        """Track directory enumeration and refused or malformed operations."""
        kind, user = e["event_type"], e.get("user") or "nobody"
        if kind == "directory.change_refused":
            self.say("directory-change", "privilege-escalation", .75, f"{user} tried to change the directory ({d.get('operation')})", "T1098", value=.9)
        elif kind == "directory.malformed":
            self.say("directory-garbage", "initial-access", .4, "The directory received a malformed message", "T1190")
        elif kind == "directory.bind":
            self.say("anonymous-bind", "discovery", .14, "The directory was opened without a login", "T1087.002")
        elif e["outcome"] == "denied":
            self.say("directory-refused", "discovery", .4, "The directory was searched without permission", "T1087.002")
        else:
            wide = [x for x in self.recall("harvest", d.get("entries") or 0, HOUR) if x[1] >= 15]
            total = sum(x[1] for x in wide)
            some = self.recall("listing", d.get("entries") or 0, HOUR)
            lists = [x for x in some if x[1] >= 3]              # looking up one person gives one entry; a list is a different question
            self.say("directory-lists", "discovery", grade(len(lists), (1, .18), (2, .4), (4, .65)), f"{user} asked the directory for {len(lists)} lists of accounts", "T1087.002", events=ids(lists), value=.3)
            self.say("directory-harvest", "discovery", max(grade(len(wide), (1, .3), (2, .58), (3, .8), (5, .92)), grade(total, (120, .45), (300, .75))), f"{total} directory entries pulled by {user} in {len(wide)} searches", "T1087.002", events=ids(wide), value=.4)

    def dns(self, e, d) -> None:
        """Assess unusual name lookups and repeated discovery activity."""
        name = str(d.get("query") or "").lower().rstrip(".")
        label = name.split(".")[0]
        if len(label) >= 20:
            counts = [label.count(c) / len(label) for c in set(label)]
            if -sum(p * math.log2(p) for p in counts) > 3.2:
                sent = self.recall("dns-data", label, HOUR)
                self.say("dns-tunnel", "exfiltration", grade(distinct(sent), (1, .25), (3, .6), (6, .9)), f"{distinct(sent)} long random names looked up, last {name[:60]}", "T1048.003", events=ids(sent), value=.5)
        asked = self.recall("names", name, 600)
        self.say("name-sweep", "discovery", grade(distinct(asked), (7, .2), (10, .6), (16, .88)), f"{distinct(asked)} different names looked up in ten minutes", "T1018", events=ids(asked))
        if e["outcome"] == "failure":
            unknown = self.recall("no-name", name, 600)
            self.say("unknown-names", "discovery", grade(distinct(unknown), (3, .25), (5, .6), (10, .85)), f"{distinct(unknown)} names that do not exist looked up", "T1018", events=ids(unknown))
        if d.get("type") in ("AXFR", "ANY", "IXFR"):
            self.say("zone-transfer", "discovery", .7, f"The whole name table was asked for ({d['type']})", "T1590.002")

    # -- mail and money ---------------------------------------------------------------------------------
    def mail(self, e, d) -> None:
        """Assess mail refusals, sender identity, volume, and outbound destinations."""
        kind, sender, to = e["event_type"], str(d.get("from") or "").lower(), d.get("to") or []
        domain = sender.rpartition("@")[2]
        if kind == "mail.rejected":
            tries = self.recall("rejected", ",".join(to), HOUR)
            relay = "relay" in (e.get("reason") or "").lower()
            self.say("mail-refused", "initial-access" if relay else "discovery", grade(len(tries), (1, .2), (2, .42), (4, .72), (8, .9)), f"{len(tries)} messages refused: {(e.get('reason') or '')[4:60]}", "T1598", events=ids(tries))
            return
        if kind == "mail.delivered" and e.get("src_zone") in ("internet", "vpn"):
            if domain == self.know.domain:
                self.say("forged-sender", "initial-access", .8, f"Mail from outside claims to come from {sender}", "T1566", value=.5)
            elif _alike(domain, self.know.domain):
                self.say("lookalike-sender", "initial-access", .72, f"Mail from a domain that imitates ours: {domain}", "T1566", value=.4)
        if e.get("src_host") == e["host"]:                       # the mail server passing on what somebody sent: `mail.sent` says who
            return
        for name in to:
            self.recall("mailed", name, HOUR)
        reached = self.memory.recent("mailed", self.key, self.t, HOUR)
        # A colleague's announcement: sent while logged in at a desk, to colleagues only.
        inside = e.get("src_zone") == "workstations" and all(str(x[1]).lower().endswith("@" + self.know.domain) for x in reached)
        self.say("mass-mail", "initial-access", grade(distinct(reached), (8, .3), (12, .62), (25, .88)) * (.4 if inside else 1), f"{distinct(reached)} people mailed within an hour", "T1566", events=ids(reached))
        outside = [n for n in to if "@" in n and not n.lower().endswith(self.know.domain)]
        if kind == "mail.sent" and outside:
            took = self.memory.recent("sensitive", self.key, self.t, HOUR)
            self.say("mail-outside", "exfiltration", .45 if took else .1, f"{e.get('user')} mailed {outside[0]}" + (f" after reading '{took[-1][1]}'" if took else ""), "T1048", events=ids(took[-3:]))

    def payment(self, e, d) -> None:
        """Compare payment size and frequency with normal transaction activity."""
        amount, user = d.get("amount") or 0, e.get("user")
        made = self.recall("payments", e["id"], HOUR, f"user:{user}")
        spread = self.base.deviation("payment", amount)
        self.say("payment", "impact", .03, f"{user} created a payment of £{amount:,}", "T1657", mark=str(e["id"]), value=.4)
        self.say("large-payment", "impact", grade(spread, (2, .15), (2.6, .5), (3.5, .85)), f"{user} created a payment of £{amount:,} to {d.get('supplier')}, far above the usual", "T1657", value=.9)
        self.say("many-payments", "impact", grade(len(made), (5, .2), (7, .55), (12, .85)), f"{user} created {len(made)} payments within an hour", "T1657", events=ids(made), value=.8)

    def approved(self, e, d) -> None:
        """Record a payment release as contextual evidence."""
        self.say("payment-released", "impact", .03, f"{e.get('user')} released payment {d.get('payment')}", "T1657", mark=str(d.get("payment")), value=.5)

    def record_changed(self, e, d) -> None:
        """Assess bulk changes to application records against normal values."""
        changed = self.recall("changed", (d.get("module"), d.get("record"), d.get("value")), 1800, f"user:{e.get('user')}")
        same = max((sum(1 for x in changed if x[1][0] == m) for m in {x[1][0] for x in changed}), default=0)
        # A count gives a different number each time, and orders are marked shipped every day; tampering sets many records to
        # something unusual. Invoices are money, so there a usual value is no excuse.
        varied = len({x[1][2] for x in changed}) > .5 * len(changed)
        usual = d.get("module") != "invoices" and self.base.seen(f"value:{d.get('module')}", str(d.get("value"))) >= 20
        self.say("mass-change", "impact", grade(same, (6, .12), (9, .45), (14, .72), (25, .9)) * (.4 if varied or usual else 1), f"{e.get('user')} changed {same} {d.get('module')} records within half an hour", "T1565.001", events=ids(changed), value=.6)

    def record_viewed(self, e, d) -> None:
        """Track access to distinct employee records by the same actor."""
        user, subject = e.get("user"), d.get("subject")
        if user == subject:
            return
        seen = self.recall("viewed", subject, HOUR, f"user:{user}")
        # Reading some of these is what HR is for; going through everybody is not.
        steps = [(8, .12), (12, .5), (16, .75), (25, .9)] if self.know.dept(user) == "hr" else [(1, .03), (6, .2), (8, .4), (11, .7), (20, .9)]
        self.say("personnel-records", "collection", grade(distinct(seen), *steps), f"{user} opened the records of {distinct(seen)} colleagues within an hour", "T1213", events=ids(seen), value=.9)

    def unparsed(self, e, d) -> None:
        """Flag an unexpected format in a native host log."""
        self.say("strange-log-line", "defense-evasion", .3, f"A line in {e.get('log_path')} on {e['host']} is not something the service writes", "T1070", host=e["host"])


def _alike(a: str, b: str) -> bool:
    """One or two letters away from our own name, whatever the ending."""
    a, b = a.split(".")[0], b.split(".")[0]
    if not a or abs(len(a) - len(b)) > 3:
        return False
    row = list(range(len(b) + 1))
    for i, x in enumerate(a, 1):
        last, row[0] = row[0], i
        for j, y in enumerate(b, 1):
            last, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, last + (x != y))
    return row[-1] <= 2 or b in a

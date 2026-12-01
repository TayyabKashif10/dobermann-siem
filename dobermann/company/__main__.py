"""Command line for Brackenfield Logistics, the company Dobermann protects.

  up        start the company and the operator console
  reset     delete all state and rebuild from the seed
  hosts     list hosts, addresses and services
  users     list or inspect accounts
  policy    show the policy documents, roles, or the compliance audit
  proxy     a local SOCKS proxy that appears to come from a chosen place
  vpn       log in to the VPN and open a tunnel, as a remote user would
  rdp       a remote desktop session in the terminal
  smb       browse or fetch from a file share
"""
from __future__ import annotations

import argparse
import asyncio
import signal
import sys

from rich.console import Console
from rich.table import Table

from .core.eventloop import CompanyLoop, quiet_disconnects
from .core.outside import Outside
from .core.settings import Settings
from .runtime import Company, wipe_state

out = Console()
err = Console(stderr=True, style="red")


def ask_password(prompt: str) -> str:
    """getpass at a real terminal, a piped line otherwise (so scripts and tests work)."""
    if sys.stdin is not None and sys.stdin.isatty():
        import getpass
        return getpass.getpass(prompt)
    line = sys.stdin.readline()
    if not line:
        raise SystemExit("no password supplied on stdin")
    return line.rstrip("\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m dobermann.company", description="Run and explore the company Dobermann protects.")
    parser.add_argument("--state", help="state folder (default: var)")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("up", help="start the company").add_argument("--quiet", action="store_true", help="no simulated staff activity")
    sub.add_parser("reset", help="delete all state and rebuild")
    sub.add_parser("hosts", help="list hosts and services")
    users = sub.add_parser("users", help="list or inspect accounts")
    users.add_argument("who", nargs="?", help="a user name to inspect")
    users.add_argument("--passwords", action="store_true", help="show seeded passwords (lab only)")
    policy = sub.add_parser("policy", help="documents, roles or the audit")
    policy.add_argument("topic", nargs="?", default="audit", choices=["audit", "docs", "roles"])
    proxy = sub.add_parser("proxy", help="a local SOCKS proxy from a chosen place")
    proxy.add_argument("--from", dest="place", default="internet", help="host name, 'internet' or 'operator'")
    proxy.add_argument("--port", type=int, default=1081)
    vpn = sub.add_parser("vpn", help="log in to the VPN and open a tunnel")
    vpn.add_argument("user")
    vpn.add_argument("--password")
    vpn.add_argument("--code", default="")
    vpn.add_argument("--port", type=int, default=1081)
    rdp = sub.add_parser("rdp", help="a remote desktop session in the terminal")
    rdp.add_argument("host")
    rdp.add_argument("user")
    rdp.add_argument("--from", dest="place", default="operator")
    smb = sub.add_parser("smb", help="browse or fetch from a file share")
    smb.add_argument("user")
    smb.add_argument("share", nargs="?")
    smb.add_argument("path", nargs="?", default="")
    smb.add_argument("--from", dest="place", default="operator")
    smb.add_argument("--get", action="store_true", help="print the file at path")

    args = parser.parse_args(argv)
    settings = Settings(state=args.state) if args.state else Settings()
    try:
        if args.command == "up":
            return run_up(settings, args.quiet)
        if args.command == "reset":
            wipe_state(settings.state)
            Company(settings)                       # rebuild from the seed
            out.print(f"[green]Rebuilt the company in {settings.state}.[/] Start it with: python -m dobermann.company up")
            return 0
        if args.command in ("hosts", "users", "policy"):
            return offline(settings, args)
        return online(settings, args)               # proxy, vpn, rdp, smb need a running company
    except KeyboardInterrupt:
        return 130


# -- up ----------------------------------------------------------------------------
def run_up(settings: Settings, quiet: bool) -> int:
    settings.activity = not quiet
    loop = CompanyLoop()
    loop.unexpected_errors = []
    loop.set_exception_handler(quiet_disconnects)
    asyncio.set_event_loop(loop)
    company = Company(settings)
    loop.run_until_complete(company.start())
    out.print(f"\n[bold cyan]🐕 Dobermann[/] — [bold]{company.name}[/] is running.")
    out.print(f"   Console:  [link]{company.console.url}[/]")
    out.print(f"   Hosts:    {len(company.hosts)}   Staff activity: {'off' if quiet else 'on'}")
    out.print(f"   Act as someone:  python -m dobermann.company proxy --from ws-fin-03")
    out.print("   Press Ctrl+C to stop.\n")
    stop = asyncio.Event()
    try:
        loop.add_signal_handler(signal.SIGINT, stop.set)
    except (NotImplementedError, RuntimeError):
        pass

    async def wait() -> None:
        try:
            await stop.wait()
        except asyncio.CancelledError:
            pass
    try:
        loop.run_until_complete(wait())
    except KeyboardInterrupt:
        pass
    out.print("\nStopping…")
    loop.run_until_complete(company.stop())
    return 0


# -- offline queries ------------------------------------------------------------------
def offline(settings: Settings, args) -> int:
    company = Company(settings)
    if args.command == "hosts":
        table = Table("Host", "Zone", "Address", "OS", "Services", "Role", box=None, header_style="bold cyan")
        for host in company.hosts.values():
            if host.name.startswith("ws-"):
                continue
            services = ", ".join(f"{n}:{company.fabric.ports_of[host.name]}" if False else n for n in host.services)
            table.add_row(host.name, host.zone, host.ip, host.os, " ".join(host.services), host.role)
        out.print(table)
        out.print(f"[dim]and {sum(h.startswith('ws-') for h in company.hosts)} workstations in {settings.prefix}.40.x[/]")
    elif args.command == "users":
        if args.who:
            user = company.directory.get(args.who)
            if not user:
                err.print(f"No such user: {args.who}")
                return 1
            for key, value in (("name", user.name), ("email", user.email), ("kind", user.kind), ("dept", user.dept), ("title", user.title),
                               ("manager", user.manager), ("workstation", user.workstation), ("roles", ", ".join(sorted(user.roles))),
                               ("active", user.active()), ("status", user.status)):
                out.print(f"  [cyan]{key:12}[/] {value}")
            if args.passwords and user.username in company.credentials:
                out.print(f"  [cyan]{'password':12}[/] {company.credentials[user.username]['password']}")
        else:
            table = Table("User", "Name", "Kind", "Dept", "Roles", box=None, header_style="bold cyan")
            for user in company.directory.users.values():
                table.add_row(user.username, user.name, user.kind, user.dept, ", ".join(sorted(user.roles)))
                if args.passwords and user.username in company.credentials:
                    table.add_row("", f"[dim]password: {company.credentials[user.username]['password']}[/]", "", "", "")
            out.print(table)
    elif args.command == "policy":
        if args.topic == "docs":
            for doc in company.policy.documents():
                out.print(f"\n[bold cyan]{doc['id']} {doc['title']}[/] [dim]({doc['kind']})[/]\n{doc['body']}")
        elif args.topic == "roles":
            table = Table("Role", "Title", "Clearance", "Grants", box=None, header_style="bold cyan")
            for name, spec in company.policy.roles.items():
                table.add_row(name, spec["title"], spec["clearance"], str(len(spec.get("allow", []))))
            out.print(table)
        else:
            findings = company.audit()
            table = Table("Check", "Subject", "Detail", "Policy", box=None, header_style="bold cyan")
            for finding in findings:
                style = "yellow" if finding.severity == "exception" else "red"
                table.add_row(f"[{style}]{finding.check}[/]", finding.subject, finding.detail, finding.policy)
            out.print(table)
            out.print(f"\n[dim]{len(findings)} findings. These are the gaps between the written policy and the running systems.[/]")
    return 0


# -- actions that need the running company ------------------------------------------------
def online(settings: Settings, args) -> int:
    net = Outside(settings.state)
    loop = CompanyLoop()
    loop.set_exception_handler(quiet_disconnects)
    asyncio.set_event_loop(loop)
    try:
        if args.command == "proxy":
            return loop.run_until_complete(run_proxy(net, args.place, args.port))
        if args.command == "vpn":
            return loop.run_until_complete(run_vpn(net, args))
        if args.command == "rdp":
            return loop.run_until_complete(run_rdp(net, args))
        if args.command == "smb":
            return loop.run_until_complete(run_smb(net, args))
    except KeyboardInterrupt:
        return 130
    return 0


async def run_proxy(net: Outside, place: str, port: int) -> int:
    from .core.outside import socks_server
    src = net.source(place)

    async def dial(host, dst_port):
        return await net.connect(src, host, dst_port)
    server = await socks_server(port, dial, lambda line: out.print(f"[dim]{line}[/]"))
    out.print(f"[green]SOCKS5 proxy on 127.0.0.1:{port}[/], appearing as [bold]{place}[/] ({src}).")
    out.print(f"Point a browser or tool at it, for example:\n  curl -k --socks5-hostname 127.0.0.1:{port} https://intra01.{net.book['domain']}/")
    out.print("Company names resolve through the proxy. Press Ctrl+C to stop.")
    try:
        await asyncio.Event().wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        server.close()
    return 0


async def run_vpn(net: Outside, args) -> int:
    from .core.outside import socks_server, vpn_dial, vpn_login
    password = args.password or ask_password("VPN password: ")
    src = net.source("internet")
    try:
        tunnel = await vpn_login(net, src, args.user, password, args.code)
    except Exception as problem:
        err.print(f"VPN login failed: {problem}")
        return 1
    out.print(f"[green]Connected.[/] Your address inside the company is [bold]{tunnel['pool_ip']}[/].")

    async def dial(host, port):
        return await vpn_dial(net, src, tunnel, host, port)
    server = await socks_server(args.port, dial, lambda line: out.print(f"[dim]{line}[/]"))
    out.print(f"SOCKS5 tunnel on 127.0.0.1:{args.port}. Example:\n  curl -k --socks5-hostname 127.0.0.1:{args.port} https://intra01.{net.book['domain']}/")
    out.print("Press Ctrl+C to disconnect.")
    try:
        await asyncio.Event().wait()
    except (asyncio.CancelledError, KeyboardInterrupt):
        pass
    finally:
        server.close()
    return 0


async def run_rdp(net: Outside, args) -> int:
    from .core import clients
    src = net.source(args.place)
    password = ask_password(f"Password for {args.user}: ")
    code = None
    try:
        link = await clients.rdp_connect(net, src, args.host, args.user, password, code)
    except clients.NetError as problem:
        if "code" in str(problem):
            try:
                link = await clients.rdp_connect(net, src, args.host, args.user, password, input("One-time code: ").strip())
            except clients.NetError as again:
                err.print(f"Could not connect: {again}")
                return 1
        else:
            err.print(f"Could not connect: {problem}")
            return 1
    out.print(f"[green]Connected to {args.host} as {args.user}.[/] Type commands, or 'exit'.")
    try:
        prompt = (await link.ask(op="run", command=""))["prompt"]
        while True:
            try:
                line = input(prompt)
            except EOFError:
                break
            if line.strip() in ("exit", "logoff"):
                break
            result = await link.ask(op="run", command=line)
            sys.stdout.write(result["out"])
            prompt = result["prompt"]
    except clients.NetError as problem:
        err.print(str(problem))
    finally:
        link.close()
    return 0


async def run_smb(net: Outside, args) -> int:
    import base64

    from .core import clients
    src = net.source(args.place)
    password = ask_password(f"Password for {args.user}: ")
    try:
        link = await clients.smb_connect(net, src, "files01", args.user, password)
    except clients.NetError as problem:
        err.print(f"Login failed: {problem}")
        return 1
    try:
        if not args.share:
            out.print("Shares you can see:")
            for name in (await link.ask(op="shares"))["shares"]:
                out.print(f"  {name}")
        elif args.get:
            data = base64.b64decode((await link.ask(op="read", share=args.share, path=args.path))["data"])
            sys.stdout.buffer.write(data)
        else:
            for entry in (await link.ask(op="list", share=args.share, path=args.path))["entries"]:
                out.print(f"  {'[dim]dir [/]' if entry['dir'] else '    '}{entry['name']}")
    except clients.NetError as problem:
        err.print(str(problem))
        return 1
    finally:
        link.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

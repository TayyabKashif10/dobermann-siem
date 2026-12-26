"""Command line for the collector, Dobermann's second layer.

  run       follow every host's logs and store them as events
  status    what has been collected, and what could not be understood
  search    look through the stored events
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import re
import sys
import time
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from ..company.core.settings import PROJECT
from .collect import AlreadyRunning, Collector, Lock
from .normalize import UTC, iso
from .store import Store

out = Console()
err = Console(stderr=True, style="red")
DATA = PROJECT / "siem-data"


def main(argv: list[str] | None = None) -> int:
    """Parse collector options and dispatch to the selected command."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    file = args.data / "events.db"
    if args.command == "run":
        return run_collector(args, file)
    if not file.exists():
        err.print(f"Nothing has been collected in {args.data} yet. Start with: python -m dobermann.collector run")
        return 1

    # Status and search can share the store with a running collector.
    store = Store(file, read_only=True)
    try:
        return show_status(store, file) if args.command == "status" else show_search(store, args)
    finally:
        store.close()


def build_parser() -> argparse.ArgumentParser:
    """Declare the options for running the collector and querying its store."""
    parser = argparse.ArgumentParser(prog="python -m dobermann.collector", description="Collect, normalise and search the company's logs.")
    parser.add_argument("--state", type=Path, default=PROJECT / "var", help="the company's state folder (default: var)")
    parser.add_argument("--data", type=Path, default=DATA, help="where events are stored (default: siem-data)")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="follow the logs until Ctrl+C")
    run.add_argument("--once", action="store_true", help="collect what is there now, then stop")
    run.add_argument("--interval", type=float, default=1.0, help="seconds between rounds (default: 1)")
    run.add_argument("--retention-days", type=float, help="how long to keep events (default: the logging policy, 90)")
    sub.add_parser("status", help="show what has been collected")
    search = sub.add_parser("search", help="look through the events")
    search.add_argument("text", nargs="?", default="", help="text in the original line")
    search.add_argument("--since", type=moment, help="30m, 2h, 7d, or a UTC time such as 2026-12-25T08:00")
    search.add_argument("--until", type=moment)
    search.add_argument("--type", default="", help="event type; * is a wildcard, as in 'auth.*'")
    search.add_argument("--user", default="")
    search.add_argument("--ip", default="", help="source, destination or VPN-assigned address")
    search.add_argument("--host", default="", help="a host that logged, sent or received")
    search.add_argument("--source", default="", help="log source, such as firewall or nginx")
    search.add_argument("--outcome", default="", choices=["", "success", "failure", "allowed", "denied"])
    search.add_argument("--primary", action="store_true", help="leave out second and third records of the same login")
    search.add_argument("--limit", type=int, default=50)
    search.add_argument("--raw", action="store_true", help="show the original lines")
    search.add_argument("--json", action="store_true", help="one complete event per line")
    return parser


def moment(text: str) -> str:
    """Convert a relative duration or ISO timestamp into a UTC query boundary."""
    if m := re.fullmatch(r"(\d+)([smhd])", text):
        ago = dt.timedelta(seconds=int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]])
        return iso(dt.datetime.now(UTC) - ago)
    try:
        when = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError("use 30m, 2h, 7d or a UTC time such as 2026-12-25T08:00") from None
    return iso(when if when.tzinfo else when.replace(tzinfo=UTC))


def run_collector(args, file: Path) -> int:
    """Run one collection pass or follow the logs until interrupted."""
    try:
        lock = Lock(args.data / "collector.lock")
    except AlreadyRunning as problem:
        err.print(f"Not started: {problem}.")
        return 1
    store = Store(file)
    collector = Collector(args.state, store, args.retention_days)
    total = 0
    try:
        # Record startup, apply retention, and collect the initial backlog.
        collector.started()
        purged = collector.purge()
        out.print(f"[bold cyan]🐕 Dobermann collector[/] — following {args.state}, storing in {file}")
        if purged:
            out.print(f"   Removed {purged} events older than {collector.retention_days:g} days.")
        total = collector.catch_up()
        out.print(f"   {total} events collected." + ("" if args.once else " Press Ctrl+C to stop."))
        if collector.inventory is None:
            out.print("   The company has not been started yet" + ("." if args.once else "; waiting for it."))
        cleaned = time.monotonic()
        # Keep following new records and reapply retention once an hour.
        while not args.once:
            time.sleep(args.interval)
            total += collector.catch_up()
            if time.monotonic() - cleaned > 3600:
                collector.purge()
                cleaned = time.monotonic()
    except KeyboardInterrupt:
        out.print(f"\nStopped. {total} events collected in this run.")
    finally:
        collector.stopped()
        store.close()
        lock.release()
    return 0


def show_status(store: Store, file: Path) -> int:
    """Print the store's collection totals and counts by source and event type."""
    row = store.db.execute("SELECT count(*) n, min(collected_at) first, max(collected_at) last, count(DISTINCT host) hosts FROM events").fetchone()
    size = sum(f.stat().st_size for f in file.parent.glob(file.name + "*"))
    out.print(f"[bold]{row['n']}[/] events from {row['hosts']} hosts, {size / 2 ** 20:.1f} MB. "
              f"Collector: {'running, or stopped without closing' if store.meta('running') == 'yes' else 'stopped'}.")
    out.print(f"First collected {row['first']}, last {row['last']} (UTC).")
    table = Table("Source", "Event type", "Events", box=None, header_style="bold cyan")
    for r in store.db.execute("SELECT source, event_type, count(*) n FROM events GROUP BY 1, 2 ORDER BY 1, 3 DESC"):
        table.add_row(r["source"], r["event_type"], str(r["n"]), style="yellow" if r["event_type"] == "unparsed" or r["event_type"].startswith("log.") else "")
    out.print(table)
    return 0


def show_search(store: Store, args) -> int:
    """Print matching events as structured JSON, raw lines, or a summary table."""
    found = store.search(since=args.since, until=args.until, type=args.type, user=args.user, ip=args.ip, host=args.host, source=args.source,
                         outcome=args.outcome, text=args.text, primary=args.primary, limit=args.limit)
    if args.json:
        for event in found:
            print(json.dumps(event))                            # ASCII only, so nothing in a log can drive the terminal
        return 0
    if args.raw:
        for event in found:
            out.print(Text(f"{event['host']}: {safe(event['raw'])}"), soft_wrap=True)
        return 0
    table = Table("Time (UTC)", "Host", "Event", "User", "Source", "Destination", "Detail", box=None, header_style="bold cyan")
    for column in table.columns:
        column.overflow = "fold"                                # wrap in a narrow window, never cut
    colours = {"failure": "red", "denied": "yellow"}
    for e in found:
        source = " ".join(filter(None, [e["src_host"] or e["src_zone"], e["src_ip"]]))
        target = (e["dest_host"] or e["dest_ip"] or "") + (f":{e['dest_port'] or e['dest_service']}" if e["dest_port"] or e["dest_service"] else "")
        detail = e["reason"] or next((str(e["details"][k]) for k in ("command", "statement", "url", "path", "query", "change") if e["details"].get(k)), "")
        if e["assigned_ip"]:
            detail = f"pool {e['assigned_ip']} {detail}"
        cells = [e["timestamp"][:19].replace("T", " "), e["host"], e["event_type"], e["user"] or "", source, target, detail[:90]]
        table.add_row(*(Text(safe(c)) for c in cells), style=colours.get(e["outcome"], ""))
    out.print(table)
    out.print(f"[dim]{len(found)} events{' (the latest; raise --limit for more)' if len(found) == args.limit else ''}[/]")
    return 0


def safe(text: str) -> str:
    """Log text can be written by an attacker: never let it send codes to the terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in text)


if __name__ == "__main__":
    sys.exit(main())

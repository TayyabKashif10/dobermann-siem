"""Command line for the SIEM, Dobermann's fourth layer.

  run         collect, detect and show incidents on a web page, until Ctrl+C
  incidents   what needs attention, most urgent first
  show        one incident: its story, the evidence, and what to do
  close       settle an incident; a false positive also teaches the SIEM
  status      how far it is, and how well it was measured to work
  evaluate    play the exercise catalogue in a private company and keep score
  train       record practice episodes and teach the SIEM what normal work looks like
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.text import Text

from ..collector.__main__ import DATA, moment, safe
from ..collector.collect import AlreadyRunning
from ..company.core.settings import PROJECT
from .incidents import PRIORITIES, Incidents
from .model import FOLDER

out = Console()
err = Console(stderr=True, style="red")
COLOURS = {1: "bold white on red", 2: "red", 3: "yellow", 4: "dim"}


def main(argv: list[str] | None = None) -> int:
    """Parse SIEM options and dispatch the requested command."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(prog="python -m dobermann.siem", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--state", type=Path, default=PROJECT / "var", help="the company's state folder (default: var)")
    parser.add_argument("--data", type=Path, default=DATA, help="where events and incidents are stored (default: siem-data)")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="collect, detect and show, until Ctrl+C")
    run.add_argument("--port", type=int, default=8901, help="web page on 127.0.0.1 (default: 8901; 0 for none)")
    run.add_argument("--once", action="store_true", help="work through what is there now, then stop")
    listing = sub.add_parser("incidents", help="what needs attention")
    listing.add_argument("--since", type=moment, help="30m, 2h, 7d, or a UTC time")
    listing.add_argument("--priority", type=int, choices=[1, 2, 3, 4], default=4, help="leave out anything less urgent")
    listing.add_argument("--all", action="store_true", help="closed ones too")
    listing.add_argument("--json", action="store_true", help="one complete incident per line")
    show = sub.add_parser("show", help="one incident in full")
    show.add_argument("id", type=int)
    show.add_argument("--raw", action="store_true", help="add the original log lines")
    close = sub.add_parser("close", help="settle an incident")
    close.add_argument("id", type=int)
    close.add_argument("--as", dest="status", choices=["resolved", "false-positive"], default="resolved")
    close.add_argument("--note", default="")
    sub.add_parser("status", help="progress and measured quality")
    test = sub.add_parser("evaluate", help="play the exercise catalogue and keep score")
    test.add_argument("--rounds", type=int, default=3)
    test.add_argument("--quiet-company", action="store_true", help="without the simulated staff")
    learn = sub.add_parser("train", help="learn normal work again; recorded attacks are only used to test")
    learn.add_argument("--record", action="store_true", help="play fresh episodes first (about 15 minutes)")
    learn.add_argument("--workers", type=int, default=6)
    args = parser.parse_args(argv)
    if args.command == "run":
        return start(args)
    if args.command == "evaluate":
        return test_run(args)
    if args.command == "train":
        return teach(args)
    if not (args.data / "siem.db").exists():
        err.print("The SIEM has not run yet. Start it with: python -m dobermann.siem run")
        return 1
    incidents = Incidents(args.data / "siem.db", read_only=args.command != "close")
    try:
        return {"incidents": show_list, "show": show_one, "close": settle, "status": show_status}[args.command](incidents, args)
    finally:
        incidents.close()


def report(message) -> None:
    """Print a service message or a short incident alert."""
    if isinstance(message, str):
        out.print(message)
        return
    p = message["priority"]
    out.print(Text.assemble((message["event_time"][11:19] + "  ", "dim"), (f"P{p} {PRIORITIES[p]:<8}", COLOURS[p]), f"  #{message['incident']} {message['what']}: {safe(message['title'])}"), soft_wrap=True)


def start(args) -> int:
    """Validate live service settings and run the SIEM."""
    from .engine import Engine
    from .service import Service
    if not (FOLDER / "model.json").exists():
        err.print("There is no trained model. Make one with: python -m dobermann.siem train --record")
        return 1
    if args.once:
        from ..collector.__main__ import main as collect
        if code := collect(["--state", str(args.state), "--data", str(args.data), "run", "--once"]):
            return code
        if not (args.state / "hosts.json").exists():
            err.print("The company has not been started yet.")
            return 1
        engine = Engine(args.state, args.data)
        try:
            before = engine.last_alert()
            count = engine.catch_up()
            for alert in reversed(engine.incidents.alerts(before, 1000)):
                report(alert)
            out.print(f"{count} events analysed.")
        finally:
            engine.close()
        return 0
    out.print(f"[bold cyan]🐕 Dobermann SIEM[/] following {escape(str(args.state))}" + (f", incidents on http://127.0.0.1:{args.port}" if args.port else "") + ". Press Ctrl+C to stop.")
    try:
        Service(args.state, args.data, args.port, say=report).run()
    except AlreadyRunning:
        err.print("Not started: another SIEM is already using this store.")
        return 1
    except OSError as problem:
        err.print(f"Stopped: {problem}")
        return 1
    return 0


def show_list(incidents: Incidents, args) -> int:
    """Print the incidents matching the requested filters."""
    found = [i for i in incidents.list(since=args.since or "", most=args.priority, limit=500) if args.all or i["status"] in ("open", "investigating")]
    if args.json:
        for incident in found:
            print(json.dumps(incident))
        return 0
    table = Table("#", "Priority", "Last seen (UTC)", "What", "Who", "Risk", "Status", box=None, header_style="bold cyan")
    for i in found:
        table.add_row(str(i["id"]), Text(f"P{i['priority']} {PRIORITIES[i['priority']]}", COLOURS[i["priority"]]), i["last_seen"][:19].replace("T", " "), Text(safe(i["title"])), Text(safe(i["who"])), f"{i['risk']:.0%}", i["status"])
    out.print(table if found else "Nothing needs attention.")
    return 0


def show_one(incidents: Incidents, args) -> int:
    """Print one incident and its findings and response advice."""
    i = incidents.get(args.id)
    if not i:
        err.print(f"There is no incident {args.id}.")
        return 1
    out.print(Text.assemble((f"P{i['priority']} {PRIORITIES[i['priority']]}", COLOURS[i["priority"]]), f"  #{i['id']}  {safe(i['title'])}"))
    out.print(Text(safe(f"{i['who']}; {i['first_seen'][:19]} to {i['last_seen'][:19]} UTC; risk {i['risk']:.0%}; {i['status']}. {i['note']}")))
    out.print("\n[bold cyan]What to do first[/]")
    for tip in i["advice"]:
        out.print(Text(f"  - {safe(tip)}"))
    out.print("\n[bold cyan]The story[/]")
    table = Table("Time", "What happened", "Stage", "ATT&CK", "Weight", "Times", box=None, header_style="bold")
    for s in i["story"]:
        table.add_row(s["time"][11:19], Text(safe(s["title"])), s["tactic"], s["technique"], f"{s['weight']:.2f}", str(s["count"]))
    out.print(table)
    if args.raw and (args.data / "events.db").exists():
        from ..collector.store import Store
        store = Store(args.data / "events.db", read_only=True)
        out.print("\n[bold cyan]Original log lines[/]")
        for number in i["events"][-300:]:
            if row := store.db.execute("SELECT host, raw FROM events WHERE id = ?", (number,)).fetchone():
                out.print(Text(f"{row['host']}: {safe(row['raw'])}"), soft_wrap=True)
        store.close()
    return 0


def settle(incidents: Incidents, args) -> int:
    """Apply the analyst's selected status and optional note."""
    if not incidents.set_status(args.id, args.status, args.note):
        err.print(f"There is no incident {args.id}.")
        return 1
    out.print(f"Incident {args.id} is now {args.status}." + (" The SIEM learns from it." if args.status == "false-positive" else ""))
    return 0


def show_status(incidents: Incidents, args) -> int:
    """Print the SIEM's store statistics and incident summary."""
    found = [i for i in incidents.list(limit=5000) if i["status"] in ("open", "investigating")]
    out.print(f"Last active {incidents.meta('last_run') or 'never'} (UTC), events analysed up to number {incidents.meta('cursor') or 0}.")
    out.print("Open incidents: " + ", ".join(f"P{p} {sum(i['priority'] == p for i in found)}" for p in PRIORITIES))
    held = json.loads((FOLDER / "model.json").read_text("utf-8")).get("measured")
    if held:
        runs = held["with_floors"]
        out.print(f"Learned from normal work only. Tested on recordings: {runs['missed']:.1%} of attacks missed, {runs['false_alarms']:.1%} of new sessions of known work reported, "
                  f"{held['false_alarms_blind'] or held['false_alarms_on_unknown_work']:.0%} of sessions of a kind of work it was never shown.")
    return 0


def test_run(args) -> int:
    from .evaluate import evaluate

    def say(r: dict) -> None:
        if "problem" in r:
            out.print(f"  [yellow]not played[/] {r['scenario']}: {escape(r['problem'])}")
            return
        right = r["raised"] == r["expected"]
        out.print(Text.assemble(("  right  " if right else "  WRONG  ", "green" if right else "red"), f"{r['scenario']:<20} {'raised' if r['raised'] else 'quiet ':<7} risk {r['score']:.2f}  {safe(r['what'])}"))
    result = evaluate(args.rounds, not args.quiet_company, say=say)
    out.print(f"\nDetected {result['detected']} of {result['attacks']}; false alarms on {result['false_alarms']} of {result['controls']} controls; equal error rate {result['equal_error_rate']:.1%}.")
    out.print(f"{result['staff_events']} events in all, {result['incidents']} incidents.")
    return 0 if result["detected"] == result["attacks"] and not result["false_alarms"] else 1


def teach(args) -> int:
    """Train the detector from recorded episodes and save the result."""
    from .train import RANGE, train
    if args.record:
        from .lab.record import record
        record(RANGE, 44, 56, workers=args.workers, staff_seconds=300, say=lambda text: out.print(escape(text), highlight=False))
    if not list(RANGE.glob("episodes-*.jsonl.gz")):
        err.print("There are no recorded episodes. Add --record to make them.")
        return 1
    train(RANGE, workers=args.workers, say=lambda text: out.print(escape(text), highlight=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

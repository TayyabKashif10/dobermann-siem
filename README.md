# Dobermann

A SIEM MVP, built layer by layer.

- **Layer 1: the company we protect** — a small freight firm, *Brackenfield
  Logistics*, that you can run on your own machine and interact with over real
  protocols.
- **Layer 2: collection and normalization** — gathers every host's logs and stores
  them as one kind of event.
- **Layer 3: detection exercises** — runs live security checks and normal controls
  through the company interfaces so future rules have repeatable test cases.
- **Layer 4: the SIEM** — links events from all hosts into cases, scores them with rules
  and machine learning, and raises incidents by priority.
- **Layer 5: the dashboard** — live logs, incident analysis and printable reports.

Everything stays inside this folder, and every listener binds only to `127.x.x.x`,
so nothing here is reachable from your network.

## What is in the company

- **136 hosts** on their own `127.10.x.x` addresses: a DMZ (website, API, mail,
  VPN), a server zone (directory/DNS, databases, file shares, intranet, ERP,
  cache, backups, remote-desktop gateway), a management zone (jump host, firewall,
  switch), and **120 employee workstations**.
- **Real interfaces:** SSH, Telnet, HTTP/HTTPS with a company CA, a REST API, the
  PostgreSQL and Redis wire protocols, LDAP, DNS, FTP, SMTP, raw printing, a VPN
  that hands out a SOCKS tunnel, and file-share and remote-desktop protocols.
- **Real behaviour:** logins, queries, mail and file changes all take effect, and
  each host writes its own native logs to its own virtual disk, where layer 2
  finds them.
- **RBAC and security policy** that the running systems enforce: every login and
  sensitive action goes through one policy engine, and the written policies are
  generated from the same rules (see [docs/policies](docs/policies/README.md)).
- **Simulated staff** who use the interfaces all day, so the company is never
  silent. Turn them off with `up --quiet`.
- **Documented weaknesses** ([docs/WEAKNESSES.md](docs/WEAKNESSES.md)) — gaps
  between the policy and practice, so later layers have something to find.

## Running it

```
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt      # Linux/macOS: .venv/bin/pip
.venv/Scripts/python -m dobermann.company up
```

Then open the **operator console** at <http://127.0.0.1:8900>: a live map of the
company, host start/stop and network isolation, connections and sessions, firewall
decisions, per-host logs, and the policy audit.

### Acting as someone

Connections you make directly arrive as `127.0.0.1` and are treated as the
operator (allowed everywhere). To interact *as a place inside or outside the
company* — so the firewall and the logs see the right source — open a proxy:

```
python -m dobermann.company proxy --from internet       # an outsider
python -m dobermann.company proxy --from ws-fin-03       # a finance workstation
```

Point a browser or tool at the printed `127.0.0.1` SOCKS port; company names like
`intra01.brackenfield.local` resolve through it. For example:

```
curl -k --socks5-hostname 127.0.0.1:1081 https://intra01.brackenfield.local/
```

Other commands: `vpn`, `rdp`, `smb`, `hosts`, `users`, `policy`. Run any with
`-h`, and see the simulated company's passwords with `users --passwords`.

## Commands

| Command | What it does |
|---------|--------------|
| `up [--quiet]` | Start the company and the console |
| `reset` | Delete all state and rebuild from the fixed seed |
| `hosts` | List hosts, addresses and services |
| `users [who] [--passwords]` | List or inspect accounts |
| `policy [audit\|docs\|roles]` | Show the audit, the documents, or the roles |
| `proxy --from <place>` | A local SOCKS proxy that appears to come from `<place>` |
| `vpn <user>` | Log in to the VPN and open a tunnel, as a remote user |
| `rdp <host> <user>` | A remote-desktop session in the terminal |
| `smb <user> [share] [path] [--get]` | Browse or fetch from a file share |

## Collecting the logs

In a second terminal, beside the running company:

```
.venv/Scripts/python -m dobermann.collector run
```

It follows every log on every host and stores each line as an event with the same
fields, whatever its original format: UTC time, user, source, destination, event type
and outcome, plus the original line. [docs/EVENTS.md](docs/EVENTS.md) lists the fields
and event types, with example queries.

| Command | What it does |
|---------|--------------|
| `run [--once] [--retention-days N]` | Follow the logs until Ctrl+C, or collect once and stop |
| `status` | Events per source and type, and anything not understood |
| `search [text] [filters]` | Look through the events; see `search -h` |

```
python -m dobermann.collector search --type "auth.*" --outcome failure --since 1h --primary
python -m dobermann.collector search --ip 127.10.90.10 --raw
```

- Events live in `siem-data/`, outside the company's own `var/`. Wiping a log on a
  host, or running `reset`, removes nothing there. A log that is cut short, rewritten
  or deleted is itself recorded as an event.
- Stop and start the collector whenever you like; it carries on where it left off.
  Reset the company while the collector was off, though, and lines it had not read
  are gone.
- Events are kept for 90 days, as the logging policy says, unless you choose otherwise.
- `siem-data/` contains whatever the logs contain, including passwords typed on
  command lines and session tokens. To start afresh, stop the collector and delete it.

## Running detection exercises

Start the company with `up --quiet` and run the collector in a second terminal.
Open the operator console at <http://127.0.0.1:8900> and choose a case under
**Detection exercises**, or choose an individual operation under **Freestyle**.
Quiet mode makes it easier to find each run in the collected events.

The catalog contains nine expected detections and two normal controls. The
console shows the expected evidence and the result of each live step. Look for
the native events using `dobermann.collector search` by time, source, destination,
or event type. Expected detection outcomes live in the exercise catalog. The
company logs and collector events use their existing formats.

The file tests provision a harmless office relocation draft in the public share
on first use. The printing cases leave a job in the simulated printer's spool,
and the finance case leaves one pending £1 payment in the company's ERP.

## Running the SIEM

With the company running, in a second terminal:

```
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m dobermann.siem run
```

Open the **dashboard** at <http://127.0.0.1:8901>. This also runs the collector, unless one is running already.

| Page | What it is for |
|---|---|
| Overview | How many incidents need attention and how severe, the machines and accounts affected, log activity and the latest detections |
| Incidents | One incident in full: what is affected, what to do first, why it has its severity, each step with its log lines, and the history. Close it here, or add a note |
| Report | "Open report" on an incident gives a page to print or save as PDF. Original log lines are left out unless you tick them, since they may contain passwords |
| Live logs | Every log line as it arrives, in plain words, with filters. Click a line for all its fields and the original. Lines that belong to an incident link to it |

The dashboard has no login. It answers only on this PC, to whoever is using it.

| Command | What it does |
|---|---|
| `run` | collect, detect and show; `--once` works through what is there and stops |
| `incidents` | what needs attention (`--priority 2`, `--since 2h`, `--all`, `--json`) |
| `show 3 --raw` | one incident with its story and original log lines |
| `close 3 --as false-positive` | settle it; the SIEM learns from false positives |
| `evaluate` | play the exercise catalogue in a private company and keep score |
| `train --record` | record new practice episodes and train again |

A trained model is included. How it works, and how well: [docs/DETECTION.md](docs/DETECTION.md).

## Notes and limits

- **Your PC's own services show through.** Windows RPC (135), SMB (445) and any
  local MySQL (3306) listen on every `127.x` address, so a port scan of a company
  host will also see those. The company itself never connects to them: pivots, the
  VPN and the proxy only dial ports that are in the inventory.
- **Remote desktop** uses a genuine RDP handshake (so scanners recognise it) and
  then our own session protocol, reached through the browser desktop on `rdgw01`
  or the `rdp` command. The Windows `mstsc` client will not drive it. File shares
  use port 4450, since Windows owns 445.
- Virtual-disk file contents are stored lightly scrambled on disk so your
  machine's antivirus never sees a signature in simulated company content (such as an uploaded
  web shell). The company's own tools read them back in the clear.

## Tests

```
.venv/Scripts/python -m pytest          # parallel, four suites at a time
```

Each test file runs its own company on a separate address range and state folder,
and drives the services with independent clients (the system `ssh`, `curl`,
`ftplib`, `smtplib`, `psycopg2`/`psycopg`, `ldap3`, `dnslib`). See the plan in the
commit history for the full verification matrix.

## Layout

```
dobermann/company/
  company.yaml      hosts, zones, services, firewall rules
  policies.yaml     roles, permissions, policy rules, exceptions
  seed.py           people, accounts, databases, documents (one fixed seed)
  core/             network fabric, hosts, virtual disk, directory, policy engine
  shell/            simulated Linux, Windows and network-device command lines
  services/         ssh, telnet, dns, postgres, redis, ldap, ftp, smb, smtp, …
  webapps/          website, portal, API, intranet, ERP, webmail, VPN, firewall, …
  console/          the operator console
dobermann/collector/
  collect.py        follows the log files, notices tampering
  parsers.py        one small parser per native format
  normalize.py      common fields, UTC time, host and zone names
  store.py          the event store
dobermann/siem/
  engine.py         runs the detection; docs/DETECTION.md explains the rest
  web.py, views.py  the dashboard's server and what it shows
  page/             the dashboard itself, plain JavaScript without a build step
tests/              one suite per area
docs/               WEAKNESSES.md, EVENTS.md and the generated policy documents
```

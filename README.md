# Dobermann

A SIEM MVP, built layer by layer.

- **Layer 1: the company we protect** — a small freight firm, *Brackenfield
  Logistics*, that you can run on your own machine and interact with over real
  protocols.
- **Layer 2: collection and normalization** — gathers every host's logs and stores
  them as one kind of event.
- **Layer 3: attacks** — a dashboard that runs complete break-ins against the company,
  step by step, over its real interfaces.
- **Layer 4: the SIEM** — links events from all hosts into cases, scores them with rules
  and anomaly detection that learns only from normal work, raises incidents by priority, and cuts the attacker off.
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

This also serves the **attack dashboard** at <http://127.0.0.1:8900>.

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
| `up [--quiet]` | Start the company and the attack dashboard |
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

## Running attacks

Start the company and, in a second terminal, the SIEM (below). Keep two pages open:

- **Attacks**, <http://127.0.0.1:8900>: choose an attack, read its steps and press **Run attack**. What the SIEM does appears between the steps.
- **SIEM**, <http://127.0.0.1:8901>: the incident appears here while the attack is still running.

There are nine: a stolen VPN account, password guessing, SQL injection on the website, ransomware,
a web shell, payment fraud, a helpdesk takeover, a rogue administrator and data theft. Each one
does its damage if nothing stops it. Every run has another attacker, so each becomes an incident of its own.

When the SIEM raises an incident it disables the attacker's account, ends their sessions, and blocks
their workstation or internet address. **Restore access** on the incident, or **Restore access** on the
attack dashboard, undoes that. Closing an incident as a false positive does so too. To have the SIEM only
report, so that attacks run to the end, set `cut_off: false` under `response` in `dobermann/siem/siem.yaml`.

## Running the SIEM

With the company running, in a second terminal:

```
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m dobermann.siem run
```

Open the **dashboard** at <http://127.0.0.1:8901>. This also runs the collector, unless one is running already.
**Reset** at the top right deletes all log lines and incidents, lets everybody back in, and forgets what was learned since training.

| Page | What it is for |
|---|---|
| Overview | How many incidents are open and how severe, log lines per minute with a pin where each incident began, and the most urgent incidents |
| Incidents | One incident in full: what happened with its log lines, who was blocked, what to do, what is affected, why it has its severity, and the history. Weak findings are folded away. Restores access. Close it here, or add a note |
| Report | **Report** on an incident gives a page to print or save as PDF. Original log lines are left out unless you tick them, since they may contain passwords |
| Logs | Every log line as it arrives, in plain words, with filters. Click a line for its details and the original. Lines that belong to an incident link to it. Each line is severe (evidence in a critical or high incident), suspicious (medium or low), unusual (something stood out, but not enough for an incident) or normal; the buttons at the top count them and show one kind |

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
  attacks.py        the attacks; places.py is how they reach the company
  containment.py    cutting someone off, and letting them back in
  console/          the attack dashboard
dobermann/collector/
  collect.py        follows the log files, notices tampering
  parsers.py        one small parser per native format
  normalize.py      common fields, UTC time, host and zone names
  store.py          the event store
dobermann/siem/
  engine.py         runs the detection; docs/DETECTION.md explains the rest
  respond.py        tells the company whom to cut off
  web.py, views.py  the dashboard's server and what it shows
  page/             the dashboard itself, plain JavaScript without a build step
tests/              one suite per area
docs/               WEAKNESSES.md, EVENTS.md and the generated policy documents
```

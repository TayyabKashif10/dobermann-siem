# Deliberate weaknesses

Brackenfield Logistics is built to be attacked, so later layers of Dobermann have
something to detect. Each weakness below is a gap between the written policy (on
the intranet, under **Policies**) and what the running systems actually do — the
same kind of gap a real company accumulates. Every one is confined to this lab:
the virtual disks and the databases cannot touch your real machine.

Each entry names the policy it breaks, where it lives, how to reach it, and the
log that records the activity. `tests/test_weaknesses.py` exercises all of them,
including one full chain from the public internet to the backups.

| # | Weakness | Breaks | Where | Log that sees it |
|---|----------|--------|-------|------------------|
| W-01 | Shipment tracking builds its SQL by string concatenation (SQL injection) | IS-01 | `web01` `/track?ref=` | `web01:/var/log/nginx/access.log` |
| W-02 | The API returns any shipment by number, with no ownership check (IDOR) | IS-01 | `api01` `GET /v1/shipments/{id}` | `api01:/var/log/nginx/access.log` |
| W-03 | ERP "carrier link check" passes its input to a shell command (command injection) | IS-01 | `erp01` `/diagnostics` | `erp01:/var/log/erp.log` |
| W-04 | The intranet stores any uploaded file in the web root and runs PHP (web shell) | IS-07 | `intra01` `/documents`, then `/uploads/<name>` | `intra01:/var/log/intranet.log`, `nginx/access.log` |
| W-05 | Four old staff accounts have weak, reused passwords set before the policy, exempt from expiry | IS-03 | directory | `dc01:/var/log/directory.log` |
| W-06 | The contractor group is exempt from the VPN one-time code and from lockout, past the exception's end date | IS-03 | `vpn01`, directory | `vpn01:/var/log/vpn.log`, `dc01:/var/log/directory.log` |
| W-07 | A leaver (`rpemberton`) was never disabled | IS-02 | directory | `dc01:/var/log/directory.log` |
| W-08 | One user kept a finance role after moving to sales (role creep) | IS-02 | directory | `dc01:/var/log/directory.log` |
| W-09 | Anonymous FTP is enabled on the file server | IS-01 | `files01:21` (from inside or VPN) | `files01:/var/log/vsftpd.log` |
| W-10 | Redis has no password | IS-01 | `cache01:6379` | `cache01:/var/log/redis/redis.log` |
| W-11 | A live database password sits in a shared project document | IS-07 | `files01` share `projects/TMS migration/deploy notes.txt` | `files01:/var/log/samba/audit.log` |
| W-12 | The core switch still has its factory `admin`/`admin` login | IS-05 | `sw01:23` | `sw01:/var/log/device.log` |
| W-13 | `svc_backup` on `backup01` may run `cat`/`ls`/`tar` as root with no password (over-broad sudo) | IS-04 | `backup01` | `backup01:/var/log/auth.log` |
| W-14 | A private SSH key that opens `backup01` is world-readable on the jump host | IS-04 | `jump01:/opt/scripts/backup/id_backup` | `backup01:/var/log/auth.log` |

## The full chain

One path ties several of these together, and `test_the_whole_path_works_end_to_end`
walks it over real sockets:

1. A contractor (`ext-dmercer`) reused one password on the public portal and on
   their company account (W-05 habit, W-02 surface).
2. That password opens the VPN, because the contractor group skips the one-time
   code (W-06). The tunnel gives the attacker a VPN-pool address.
3. Through the tunnel they read the `projects` share and lift the `svc_report`
   database login from a document left in it (W-11).
4. They use it on `db01`. Every host logs the **VPN-pool** address, not the
   attacker's own — the pivot the SIEM has to reconstruct.

The audit (`policy audit`, or the console's audit panel) lists W-05 to W-14
directly, because those are account- and configuration-level gaps. W-01 to W-04
are code-level and show up only as traffic in the host logs — which is the point:
the next layer has to notice them.

## Run them

```
.venv/Scripts/python -m pytest tests/test_weaknesses.py -n 0
```

# Events

The collector (`dobermann/collector`) turns every line in every host's log into one
row of the `events` table in `siem-data/events.db` (SQLite). This page is the
contract between it and whatever analyses the events next.

## Fields

| Field | Meaning |
|-------|---------|
| `id` | Order of storage |
| `timestamp` | When it happened, UTC, always `2026-12-25T08:32:28.000Z`, so text order is time order |
| `collected_at` | When the collector stored it, UTC |
| `host` | The host whose log it came from |
| `source` | The kind of log: `firewall`, `directory`, `nginx`, `auth`, `audit`, `windows`, `postgres`, … |
| `event_type` | What happened, see below |
| `outcome` | `success`, `failure`, `allowed`, `denied`, or empty if the log does not say |
| `user` | Who did it, in one spelling: `BRACKENFIELD\JDoe` and `jdoe@brackenfield.local` are `jdoe` |
| `src_ip`, `src_port`, `src_host`, `src_zone` | Where from. The zone is `internet`, `vpn`, `workstations`, `operator`, … |
| `dest_ip`, `dest_host`, `dest_port`, `dest_service` | What was reached |
| `assigned_ip` | On VPN events, the pool address the user was given |
| `reason` | Why, in the words of the log |
| `is_primary` | 0 if the line repeats a decision logged elsewhere, see below |
| `details` | JSON with everything else: `command`, `statement`, `url`, `status`, `path`, `subject` (the account acted upon), … |
| `log_path`, `file_id` | The file it came from |
| `raw` | The original line, always |

Empty means the log did not say. Nothing is guessed.

## Event types

| Group | Types |
|-------|-------|
| Logins | `auth.login.success`, `auth.login.failure`, `auth.mfa.required`, `auth.token.failure` |
| Sessions | `session.start`, `session.end`, `vpn.session.start`, `vpn.session.end` |
| Accounts | `account.locked`, `account.unlocked`, `account.password_changed`, `account.access_revoked` |
| Refusals and privilege | `access.denied`, `privilege.sudo`, `privilege.su`, `privilege.denied` |
| Network | `network.connection.allowed`, `network.connection.denied`, `vpn.connect`, `vpn.failed`, `vpn.closed`, `vpn.refused`, `dns.query` |
| Hosts | `process.start`, `process.end`, `service.changed`, `task.created`, `device.command`, `config.changed` |
| Files | `file.list`, `file.read`, `file.write`, `file.delete`, `file.access`, `file.other` |
| Data | `db.query`, `db.error`, `cache.command`, `directory.search`, `directory.bind`, `directory.change_refused`, `directory.malformed` |
| Applications | `web.request`, `app.*`, `mail.sent`, `mail.delivered`, `mail.rejected`, `print.job` |
| Logs themselves | `log.truncated`, `log.modified`, `log.deleted`, `log.cleared` |
| The collector | `collector.started`, `collector.stopped`, `collector.company_reset` |
| Not understood | `unparsed` (the line is in `raw`), `windows.other` |

## Things to know when writing a rule

- **Count logins with `is_primary = 1`.** One failed ERP login is written by the
  directory, by nginx and by the ERP. All three are `auth.login.failure`, but only
  the directory's is primary. Where the directory is not asked (switch local
  accounts, portal customers, anonymous FTP, SSH keys) the service's own record is
  primary.
- **`auth.mfa.required` is not a failure.** It is the normal pause between password
  and one-time code. nginx answers 401 at that moment and cannot tell the
  difference, so its non-primary record does say `auth.login.failure`.
- **Each host logs the address it saw.** Behind the VPN that is a pool address, and
  pool addresses are reused. Join through `vpn.session.start` and its time span.
- **Some times are to the second.** Syslog, nginx and Postgres write no fractions, so
  events in the same second may be out of order.
- **`device.command` is what was typed**, not proof that it worked. Rule changes in
  the firewall's web page are `config.changed`; those typed on the command line are
  `device.command`.
- **`db.query` has no outcome.** A failure follows as `db.error` or `access.denied`
  with the same `details.session`.
- **`details.after_tampering`** marks lines read again from a log that had been
  rewritten. They come from a file somebody changed.
- **An edit that keeps a log's length and its last 256 bytes is not noticed.** The
  original line is in the store all the same. Lines written and wiped within
  about a second, before the collector reads them, are lost; the wipe itself is
  reported if the file had been read before.
- **The store holds secrets.** Commands, SQL and cache traffic are kept as logged,
  including any password or session token in them.

## Example: follow an intruder through the VPN

Everything done from the pool addresses that one internet address was given:

```sql
SELECT vpn.src_ip AS attacker, vpn.user AS vpn_user, later.host, later.event_type, later.user, later.timestamp
FROM events AS vpn
JOIN events AS later ON later.src_ip = vpn.assigned_ip AND later.timestamp >= vpn.timestamp
 AND later.timestamp <= coalesce((SELECT min(e.timestamp) FROM events AS e WHERE e.event_type = 'vpn.session.end'
                                  AND e.assigned_ip = vpn.assigned_ip AND e.timestamp >= vpn.timestamp), '9999')
WHERE vpn.event_type = 'vpn.session.start' AND vpn.src_ip = '127.66.0.201'
ORDER BY later.timestamp;
```

## Example: repeated failed logins

```sql
SELECT src_ip, count(*) AS failures, count(DISTINCT user) AS users
FROM events
WHERE event_type = 'auth.login.failure' AND is_primary = 1 AND timestamp > strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-15 minutes')
GROUP BY src_ip HAVING failures >= 5;
```

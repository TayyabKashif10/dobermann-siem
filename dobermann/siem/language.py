"""Reads what people type: URLs, SQL and commands. Turns text into named traits, each
with the tactic it serves and how much suspicion it carries on its own (0 to 1)."""
from __future__ import annotations

import re
from functools import lru_cache
from typing import NamedTuple
from urllib.parse import unquote_plus


class Trait(NamedTuple):
    name: str
    tactic: str
    weight: float
    title: str
    technique: str


def _table(rows) -> list[tuple[re.Pattern, Trait]]:
    """Compile a set of detection patterns and pair each with its signal metadata."""
    return [(re.compile(pattern, re.I | re.S), Trait(*rest)) for pattern, *rest in rows]


# -- web requests ------------------------------------------------------------------------------
WEB = _table([
    (r"union(\s|/\*.*?\*/)+(all\s+)?select", "sqli", "initial-access", .92, "SQL injection in a web request", "T1190"),
    (r"['\"]\s*(\)|;|--|#|/\*|\|\|)|['\"]\s*(or|and|having|group by|order by|like|between|union)\b", "sqli", "initial-access", .82, "SQL injection in a web request", "T1190"),
    (r"\b(or|and)\b\s+['\"(]*\w+['\")]*\s*(=|<|>|like)\s*['\"(]*\w+", "sqli", "initial-access", .75, "SQL injection in a web request", "T1190"),
    (r"information_schema|sqlite_master|pg_catalog|pg_sleep|sleep\(\d|benchmark\(|load_extension|;\s*(select|drop|insert|update|delete|attach)\b|order\s+by\s+\d+", "sqli", "initial-access", .85, "SQL injection in a web request", "T1190"),
    (r"(\.\./|\.\.\\|%2e%2e|\.\.;/)|/etc/(passwd|shadow|hosts)|/proc/self|win\.ini|boot\.ini", "traversal", "initial-access", .8, "Attempt to reach files outside the web site", "T1190"),
    (r"<\s*(script|img|svg|iframe|body)\b|javascript:|on(error|load|click)\s*=", "script", "initial-access", .7, "Script injection in a web request", "T1059.007"),
    (r"\$\{\s*(jndi|env|sys|lower|upper)|\{\{.*\}\}|<%.*%>|#\{.*\}|\(\)\s*\{\s*:", "template", "initial-access", .85, "Exploit string in a web request", "T1190"),
    (r"(php|file|gopher|expect|data|dict|phar)://", "wrapper", "initial-access", .75, "Attempt to make the server open another resource", "T1190"),
    (r"[;|&`]\s*(cat|id|ls|whoami|uname|wget|curl|nc|bash|sh|ping|sleep|dir|type)\b|\$\((.*?)\)|`[^`]+`", "injection", "execution", .82, "Command injection in a web request", "T1059"),
])
PROBE_PATHS = re.compile(r"/(\.(git|env|svn|htaccess|aws|ssh|ds_store)|wp-|wordpress|phpmyadmin|phpinfo|admin(istrator)?\b|backup|config\b|config\.|console|cgi-bin|server-status|actuator|debug|dump|shell|setup|install"
                         r"|manager|solr|jenkins|graphql|swagger|v2/api-docs|db\b|db\.|database|test\.|old\b|private|\w+\.(sql|bak|old|zip|tar|gz|tgz|php\d?|asp|aspx|jsp|cgi|inc|swp|key|pem|ini|log))", re.I)
SCANNERS = re.compile(r"sqlmap|nikto|gobuster|dirb|dirbuster|nmap|masscan|nuclei|wpscan|hydra|ffuf|feroxbuster|burp|zgrab|acunetix|nessus|openvas|metasploit|havij|w3af|arachni|wfuzz|zaproxy", re.I)
SCRIPTS = re.compile(r"\.(php\d?|phtml|phar|jspx?|aspx?|ashx|cgi|pl|py|sh|bash|exe|dll|bat|cmd|ps1|vbs|js|hta|scr|jar|elf|war)\b", re.I)


@lru_cache(maxsize=20000)
def web_traits(url: str) -> tuple[Trait, ...]:
    """Find suspicious patterns in request URLs and their decoded forms."""
    text = url
    for _ in range(3):                                          # attackers encode more than once
        decoded = unquote_plus(text)
        if decoded == text:
            break
        text = decoded
    found: dict[str, Trait] = {}
    for pattern, trait in WEB:
        if (trait.name not in found or found[trait.name].weight < trait.weight) and pattern.search(text):
            found[trait.name] = trait
    if "?" in text and "sqli" not in found and re.search(r"['\"`]", text.split("?", 1)[1]):
        found["quote"] = Trait("quote", "initial-access", .1, "Quotation mark in a web form", "T1190")
    return tuple(found.values())


def web_shape(url: str) -> tuple[str, str | None]:
    """'/v1/shipments/57' -> ('/v1/shipments/#', '57'). The second value is the object asked for."""
    path = url.split("?", 1)[0]
    parts, item = path.strip("/").split("/"), None
    if len(parts) > 1 and (parts[-1].isdigit() or parts[0] in ("hr", "desktop", "uploads", "m") and parts[0] != "m"):
        item, parts[-1] = parts[-1], "#"
    return "/" + "/".join(parts), item


# -- SQL ------------------------------------------------------------------------------------------
@lru_cache(maxsize=20000)
def sql_shape(statement: str) -> str:
    """The statement without its values, so that the same query always looks the same."""
    text = statement.split(" parameters: ")[0]
    text = re.sub(r"'(?:[^']|'')*'", "?", text)
    text = re.sub(r"\b\d+(\.\d+)?\b", "?", text)
    text = re.sub(r"\(\s*\?(\s*,\s*\?)*\s*\)", "(?)", text)
    return re.sub(r"\s+", " ", text).strip().lower()[:300]


class Sql(NamedTuple):
    verb: str
    tables: tuple[str, ...]
    whole: bool                 # reads every row and column
    catalog: bool               # asks what tables exist
    traits: tuple[Trait, ...]


@lru_cache(maxsize=20000)
def read_sql(statement: str) -> Sql:
    """Extract table names, scope, and suspicious traits from a logged SQL statement."""
    text = re.sub(r"\s+", " ", statement.split(" parameters: ")[0]).strip().lower()
    bare = re.sub(r"'(?:[^']|'')*'", "?", text)
    verb = bare.split(" ", 1)[0]
    tables = tuple(sorted({t.split(".")[-1].strip('"') for t in re.findall(r"\b(?:from|join|into|update|table(?: if exists)?)\s+([\w.\"]+)", bare)}))
    catalog = bool(re.search(r"information_schema|pg_tables|pg_database|pg_catalog|pg_shadow|pg_user|sqlite_master|pragma", bare))
    filtered = re.search(r"\bwhere\b|\blimit \d{1,2}\b|\bcount\s*\(|\bsum\s*\(|\bgroup by\b", bare)
    whole = verb in ("select", "with", "copy", "table") and not filtered and bool(tables) and not catalog
    traits = []
    if re.search(r"^(drop|truncate)\b|;\s*(drop|truncate)\b", bare):
        traits.append(Trait("drop", "impact", .75, "Tables were dropped or emptied", "T1485"))
    if re.search(r"^(delete from|update)\b", bare) and " where " not in bare:
        traits.append(Trait("no-filter", "impact", .6, "Every row of a table was changed or deleted", "T1565.001"))
    if re.search(r"\bunion\b.*\bselect\b|(\bor\b|\band\b) \(?(\?|\d+) ?= ?(\?|\d+)|\?\?|-- ?$", bare):
        traits.append(Trait("sqli", "initial-access", .85, "Injected SQL reached the database", "T1190"))
    if re.search(r"\b(grant|create user|alter user|create role|alter role)\b", bare):
        traits.append(Trait("grant", "privilege-escalation", .6, "Database rights were changed", "T1098"))
    if re.search(r"load_extension|attach database|copy .* (to|from) program|pg_read_file|lo_import", bare):
        traits.append(Trait("escape", "execution", .8, "Attempt to break out of the database", "T1059"))
    return Sql(verb, tables, whole, catalog, tuple(traits))


# -- commands ----------------------------------------------------------------------------------------
SHELL = _table([
    # stealing credentials
    (r"/etc/(shadow|gshadow)|\bsam\b.*\bsave\b|ntds\.dit|lsass|mimikatz|/etc/sudoers", "credentials", "credential-access", .72, "Password hashes or sudo rules were opened", "T1003"),
    (r"\b(cat|less|more|head|tail|cp|base64|strings|xxd|type|tar|scp|curl)\b.*(id_rsa|id_ed25519|id_backup|id_dsa|\.pem\b|\.ppk\b|\.key\b)", "private-key", "credential-access", .75, "A private key was read or copied", "T1552.004"),
    (r"\bssh\b.*\s-i\s", "ssh-key", "lateral-movement", .16, "A key file was used to log in elsewhere", "T1021.004"),
    (r"(config\.ini|\.env\b|credentials|\.pgpass|\.my\.cnf|local-users\.json|web\.config|secrets?\b|\.htpasswd)", "config-secrets", "credential-access", .5, "A file that holds passwords was opened", "T1552.001"),
    (r"(grep|findstr|find|select-string)\b.*(passw|secret|token|api.?key|credential|pwd)|(grep|findstr).*-?r.*(key|pass)", "password-search", "credential-access", .65, "Files were searched for passwords", "T1552.001"),
    (r"\.bash_history|\.zsh_history|consolehost_history", "history-read", "credential-access", .4, "Another shell's history was read", "T1552.003"),
    (r"\bPGPASSWORD=|\bsshpass\b|psql\b.*\bsvc_|\bpsql\b.*-U", "database-client", "lateral-movement", .3, "A database was opened from a command line", "T1021"),
    # staying
    (r"authorized_keys", "ssh-backdoor", "persistence", .82, "Login keys on a server were touched", "T1098.004"),
    (r"\bcrontab\b(?!\s+-l)|/etc/cron|/var/spool/cron", "cron", "persistence", .5, "A scheduled job was changed", "T1053.003"),
    (r"schtasks\b.*/create|register-scheduledtask|\bat\s+\d\d:\d\d|currentversion\\\\?run\b|startup\\", "scheduled-task", "persistence", .6, "A scheduled task was created", "T1053.005"),
    (r"\b(useradd|adduser|usermod|net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+\S+\s+\S+\s+/add|dsadd)\b", "new-account", "persistence", .75, "An account was added on a host", "T1136"),
    (r"(>>|>|\btee\b|\bcp\b|\bmv\b|\bsed\s+-i\b|\becho\b).*(/etc/(passwd|shadow|sudoers|ssh|rc\.local|profile|ld\.so|systemd)|/root/\.)", "system-file", "persistence", .75, "A system file was changed", "T1546"),
    (r"\bchmod\b.*(\+s|[2467][0-7]{3}\b|u\+s)", "setuid", "privilege-escalation", .75, "A program was given root rights", "T1548.001"),
    # covering tracks
    (r"\b(rm|shred|unlink|truncate|sed\s+-i|dd|mv|cp|del|erase|tee|touch)\b[^|;&]*(/var/log|winevt|inetpub.logs|\.log\b)|>\s*/var/log|\bcat\s+/dev/null\s*>", "log-tampering", "defense-evasion", .9, "A log file was altered from the command line", "T1070.002"),
    (r"\bhistory\s+-[cw]|unset\s+histfile|histsize=0|rm\b.*_history", "history-clear", "defense-evasion", .75, "Command history was wiped", "T1070.003"),
    (r"wevtutil\s+(cl|clear)|clear-eventlog", "event-log-clear", "defense-evasion", .92, "The Windows event log was cleared", "T1070.001"),
    (r"powershell.*\s-(e|en|enc|enco\w*|ec)\s+\S{8,}|frombase64string", "encoded-command", "defense-evasion", .8, "A command was hidden by encoding it", "T1027"),
    (r"powershell.*(-w\w*\s+hid|-nop|-ep?\s+bypass|executionpolicy\s+bypass)|\biex\b|downloadstring", "stealthy-powershell", "defense-evasion", .65, "PowerShell was started so as not to be seen", "T1059.001"),
    (r"base64\s+(-d|--decode)|certutil.*-decode", "decode", "defense-evasion", .45, "An encoded payload was decoded", "T1140"),
    (r"\bauditctl\b|setenforce\s+0|systemctl\s+(stop|disable|mask)\s+(auditd|rsyslog|syslog)|\biptables\s+-F|firewall.*\boff\b", "defences-off", "defense-evasion", .8, "Protection was switched off", "T1562.001"),
    # bringing tools, running them
    (r"\b(curl|wget|certutil|bitsadmin|invoke-webrequest|iwr)\b.*(\|\s*(ba|z)?sh\b|\|\s*python)", "download-run", "execution", .88, "A script was downloaded and run at once", "T1059.004"),
    (r"\b(curl|wget|certutil|bitsadmin|invoke-webrequest|iwr)\b.*(\s-[a-z]*o\b|-urlcache|/tmp|\\public\\|\\temp\\|https?://)", "download", "command-and-control", .38, "A file or page was fetched from a command line", "T1105"),
    (r"(^|\s)(/tmp|/dev/shm|/var/tmp|c:\\users\\public|%temp%)[/\\][\w.\-]+", "temp-tool", "execution", .3, "A file in a public folder was used", "T1059"),
    (r"\bchmod\b.*(\+x|7[0-7]{2}\b)", "make-runnable", "execution", .35, "A file was made executable", "T1222"),
    (r"/dev/tcp/|\bnc\b.*\s-\w*e|\bncat\b|\bsocat\b|bash\s+-i|mkfifo|python\d?\s+-c.*(socket|pty)", "reverse-shell", "command-and-control", .92, "A remote shell was opened back to someone", "T1059.004"),
    # taking
    (r"curl\b.*(-d\s*@|--data\S*\s*@|-T\s|-F\s.*@)|\bscp\b|\brsync\b|\bftp\b\s+\S+", "send-file", "exfiltration", .55, "A file was sent somewhere from a command line", "T1048"),
    (r"(cat|cp|tar|less|head|tail|grep|zcat|base64)\b.*(/backup\b|\.sql\b|\.db\b|/var/lib/postgresql)", "backup-read", "collection", .62, "A backup or database file was read directly", "T1005"),
    (r"\b(tar|zip|7z|rar|gzip)\b.*(-?\w*c\w*|a)\b.*(/srv|/home|/etc|/var/www|/backup|documents)", "archive", "collection", .5, "Data was packed into an archive", "T1560"),
    # breaking
    (r"\brm\s+(-\w*r\w*f|-\w*f\w*r)\w*\s|\b(rmdir|rd|del)\b.*/s|\bmkfs\b|\bdd\b.*of=/dev|format\s+c:|vssadmin.*delete|\bshred\b", "mass-delete", "impact", .5, "Files were deleted wholesale", "T1485"),
    (r"\bsystemctl\s+(stop|disable|mask|kill)\b|\bservice\s+\S+\s+stop\b|\b(net|sc)\s+stop\b|\bpkill\b|\bkillall\b|taskkill|\bshutdown\b|\breboot\b|\bhalt\b|\bpoweroff\b", "service-stop", "impact", .48, "A service was stopped", "T1489"),
    (r"\bkill\b", "kill", "impact", .15, "A process was killed", "T1489"),
    (r"\b(openssl\s+enc|gpg\s+(-c|--symmetric))|\.locked\b|\.encrypted\b", "encrypt", "impact", .6, "Files were encrypted from a command line", "T1486"),
    # moving
    (r"\bnc\b.*-\w*z|\bnmap\b|\bmasscan\b|for\s+\w+\s+in\b.*\b(ping|nc)\b", "scan-tool", "discovery", .6, "The network was scanned from a host", "T1046"),
    (r"\bredis-cli\b", "cache-client", "lateral-movement", .4, "The session cache was opened by hand", "T1021"),
    (r"\bssh\b\s", "ssh-hop", "lateral-movement", .1, "Logged in from one server to another", "T1021.004"),
    (r"find\b.*(-perm|suid|id_\*|\*\.(ini|key|pem|conf|kdbx|sql|env)|passw|secret)", "hunt-files", "discovery", .55, "The disk was searched for keys and settings", "T1083"),
    (r"net\s+(user|group|localgroup|accounts|view)\b|nltest|dsquery|whoami\s+/(all|priv|groups)|getent\s+passwd|/etc/passwd", "account-list", "discovery", .28, "Accounts and groups were listed", "T1087"),
])
DISCOVERY = {"id", "whoami", "uname", "hostname", "ps", "ss", "netstat", "who", "w", "last", "ip", "ifconfig", "ipconfig", "env", "groups", "find", "systeminfo", "tasklist", "net", "ver", "arp", "route",
             "set", "nslookup", "dig", "host", "crontab", "history", "df", "free", "ping"}
METACHARACTERS = re.compile(r"[;|&`<>\n]|\$\(|\$\{|\\n")


@lru_cache(maxsize=20000)
def shell_traits(command: str) -> tuple[Trait, ...]:
    """Return matching traits for a logged command line."""
    found: dict[str, Trait] = {}
    for pattern, trait in SHELL:
        if trait.name not in found and pattern.search(command):
            found[trait.name] = trait
    if "ssh-key" in found or "download-run" in found:
        found.pop("ssh-hop", None)
        if "download-run" in found:
            found.pop("download", None)
    return tuple(found.values())


def program(command: str) -> str:
    """The program that does the work, without sudo and paths."""
    words = [w for w in command.split() if not re.match(r"^[A-Z_]+=", w)]
    while words and words[0].rsplit("/", 1)[-1] in ("sudo", "nohup", "env", "time", "cmd", "cmd.exe") and len(words) > 1:
        words = [w for i, w in enumerate(words[1:]) if not (w.startswith("-") and i < 2)] or words[1:]
    return re.sub(r"\.exe$", "", words[0].replace("\\", "/").rsplit("/", 1)[-1].lower()) if words else ""


def opens_the_firewall(change: str) -> tuple[float, str] | None:
    """How dangerous a rule is: 'permit internet db01 5432', as typed or as the web page logs it."""
    words = change.lower().removeprefix("added ").split()
    if len(words) >= 4 and words[0] == "permit":
        source, target, ports = words[1:4]
        wide = (source in ("any", "internet")) * .5 + (source in ("vpn", "workstations", "dmz")) * .15
        wide += (target in ("any", "servers", "management") or target in ("db01", "dc01", "backup01", "jump01", "fw01", "sw01", "cache01", "files01")) * .3 + (ports == "any") * .25
        return min(.15 + wide, .95), f"{source} may now reach {target} on {ports}"
    if words[:2] == ["no", "rule"] or words[:2] == ["removed", "rule"]:
        return .4, "a firewall rule was removed"
    return None

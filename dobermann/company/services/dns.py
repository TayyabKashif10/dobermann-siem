"""DNS for the company domain, answering real queries over UDP."""
from __future__ import annotations

import threading

from dnslib import A, DNSRecord, MX, NS, PTR, QTYPE, RCODE, RR, SRV, TXT, DNSError

from ..core.fabric import reuse_free_udp
from ..core.host import Service


class DnsService(Service):
    """Runs in its own thread with a plain socket: on Windows an asyncio UDP
    endpoint stops working after a client closes its port too early."""
    name, program, run_as = "dns", "/usr/sbin/named -f", "bind"

    async def open(self) -> None:
        sock = reuse_free_udp(self.host.ip, self.port)
        self.servers = [sock]
        threading.Thread(target=self.serve, args=(sock,), daemon=True, name="dns").start()

    def serve(self, sock) -> None:
        while True:
            try:
                data, (src, sport) = sock.recvfrom(4096)
            except ConnectionResetError:
                continue
            except OSError:
                return
            if not self.company.fabric.decide(src, self.host.name, self.port, "udp", quiet=True):
                continue
            try:
                query = DNSRecord.parse(data)
                sock.sendto(self.answer(query, src, sport).pack(), (src, sport))
            except (DNSError, OSError, ValueError, IndexError):
                continue

    def answer(self, query: DNSRecord, src: str, sport: int) -> DNSRecord:
        reply = query.reply()
        name, kind = str(query.q.qname).rstrip(".").lower(), QTYPE[query.q.qtype]
        fabric, domain = self.company.fabric, self.company.domain
        records: list = []
        if name.endswith(".in-addr.arpa"):
            ip = ".".join(reversed(name.removesuffix(".in-addr.arpa").split(".")))
            if ip in fabric.name_of:
                records.append(("PTR", PTR(f"{fabric.name_of[ip]}.{domain}")))
        elif name == domain:
            records += [("MX", MX(f"mail01.{domain}", 10)), ("NS", NS(f"dc01.{domain}")), ("TXT", TXT(f"v=spf1 ip4:{fabric.ip_of['mail01']} ~all")),
                        ("A", A(fabric.ip_of["web01"]))]
        elif name == f"_ldap._tcp.{domain}":
            records.append(("SRV", SRV(0, 100, 389, f"dc01.{domain}")))
        elif name.endswith("." + domain):
            short = {"www": "web01", "api": "api01", "vpn": "vpn01", "mail": "mail01", "intranet": "intra01", "erp": "erp01"}
            label = name.removesuffix("." + domain)
            ip = fabric.ip_of.get(short.get(label, label))
            if ip:
                records.append(("A", A(ip)))
        if not records:
            reply.header.rcode = RCODE.NXDOMAIN if name.endswith((domain, ".in-addr.arpa")) else RCODE.REFUSED
        for record_kind, data in records:
            if kind in (record_kind, "ANY"):
                reply.add_answer(RR(query.q.qname, getattr(QTYPE, record_kind), rdata=data, ttl=300))
        self.host.log.syslog("named/queries.log", "named", f"client {src}#{sport}: query: {name} IN {kind} -> {RCODE[reply.header.rcode]}")
        return reply

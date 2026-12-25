"""LDAP directory: real binds and searches over the company's accounts."""
from __future__ import annotations

import asyncio

from ldap3.protocol import rfc4511 as asn
from pyasn1.codec.ber import decoder, encoder
from pyasn1.error import PyAsn1Error

from ..core.host import Service

def tlv(data: bytes, at: int = 0) -> tuple[int, bytes, int]:
    """One BER element: (tag, contents, position after it)."""
    tag, size, at = data[at], data[at + 1], at + 2
    if size & 0x80:
        count = size & 0x7F
        size, at = int.from_bytes(data[at:at + count], "big"), at + count
    if at + size > len(data):
        raise ValueError("truncated")
    return tag, data[at:at + size], at + size


def parts(data: bytes) -> list[tuple[int, bytes]]:
    found, at = [], 0
    while at < len(data):
        tag, body, at = tlv(data, at)
        found.append((tag, body))
    return found


def text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace")


def parse_search(message: bytes) -> tuple[int, dict]:
    """Search requests are read here because ldap3 cannot decode negated filters."""
    fields = parts(tlv(message)[1])
    base, scope, _, limit, _, _, (tag, body), (_, attributes) = parts(fields[1][1])
    return int.from_bytes(fields[0][1], "big"), {"base": text(base[1]).lower(), "scope": scope[1][0], "limit": int.from_bytes(limit[1], "big"),
                                                 "filter": (tag, body), "attributes": [text(b).lower() for _, b in parts(attributes)]}


SUCCESS, OPERATIONS, INVALID, DENIED, UNWILLING = 0, 1, 49, 50, 53


class LdapService(Service):
    name, program, run_as = "ldap", "/usr/sbin/slapd -h ldap:///", "openldap"

    async def open(self) -> None:
        self.base = ",".join(f"dc={part}" for part in self.company.domain.split("."))
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, user = writer.get_extra_info("peername")[0], None
        log = lambda line: self.host.log.syslog("directory.log", "slapd", f"src={src} {line}")
        while True:
            head = await reader.readexactly(2)
            size = head[1]
            if size & 0x80:
                extra = await reader.readexactly(size & 0x7F)
                head, size = head + extra, int.from_bytes(extra, "big")
            if size > 2 ** 20:
                return
            raw = head + await reader.readexactly(size)
            try:
                if parts(tlv(raw)[1])[1][0] == 0x63:
                    kind, (number, request) = "searchRequest", parse_search(raw)
                else:
                    message = decoder.decode(raw, asn1Spec=asn.LDAPMessage())[0]
                    number, operation = int(message["messageID"]), message["protocolOp"]
                    kind, request = operation.getName(), operation.getComponent()
            except (PyAsn1Error, ValueError, IndexError) as problem:
                log(f"malformed message: {problem}")
                return
            if kind == "unbindRequest":
                return
            if kind == "bindRequest":
                dn = str(request["name"])
                password = bytes(request["authentication"].getComponent()).decode("utf-8", "replace") if request["authentication"].getName() == "simple" else ""
                if not dn and not password:
                    user, code, note = None, SUCCESS, ""
                elif not password:
                    user, code, note = None, UNWILLING, "empty password"
                else:
                    name = dn.split(",")[0].split("=")[-1] if "=" in dn else dn
                    result = self.company.directory.authenticate(name, password, "ldap", self.host.name, src)
                    user = result.user if result.ok else None
                    code, note = (SUCCESS, "") if result.ok else (INVALID, result.reason)
                log(f"BIND dn=\"{dn}\" result={code}")
                self.reply(writer, number, "bindResponse", asn.BindResponse(), code, note)
            elif kind == "searchRequest":
                base, scope, wanted = request["base"], request["scope"], request["attributes"]
                if not base and scope == 0:
                    self.entry(writer, number, "", {"namingContexts": [self.base], "supportedLDAPVersion": ["3"], "vendorName": [self.company.name]}, wanted)
                    code, note, count = SUCCESS, "", 1
                elif not self.company.policy.authorize(user, "directory.read", "people", quiet=True):
                    code, note, count = DENIED, "log in first", 0
                else:
                    code, note, count = SUCCESS, "", 0
                    limit = request["limit"] or 10000
                    for dn, attributes in self.entries():
                        low = dn.lower()
                        inside = low == base if scope == 0 else (low == base or low.endswith("," + base)) if scope == 2 else low.split(",", 1)[-1] == base
                        if inside and self.matches(request["filter"], attributes):
                            if count >= limit:
                                code = 4
                                break
                            self.entry(writer, number, dn, attributes, wanted)
                            count += 1
                log(f"SEARCH user={user.username if user else '-'} base=\"{base}\" scope={scope} result={code} entries={count}")
                self.reply(writer, number, "searchResDone", asn.SearchResultDone(), code, note)
            elif kind == "abandonRequest":
                continue
            else:
                names = {"modifyRequest": ("modifyResponse", asn.ModifyResponse), "addRequest": ("addResponse", asn.AddResponse),
                         "delRequest": ("delResponse", asn.DelResponse), "extendedReq": ("extendedResp", asn.ExtendedResponse)}
                if kind not in names:
                    return
                log(f"{kind} user={user.username if user else '-'} refused")
                self.reply(writer, number, names[kind][0], names[kind][1](), UNWILLING, "read-only directory")
            await writer.drain()

    # -- replies -----------------------------------------------------------------
    @staticmethod
    def send(writer, number: int, name: str, component) -> None:
        message = asn.LDAPMessage()
        message["messageID"] = asn.MessageID(number)
        message["protocolOp"] = asn.ProtocolOp().setComponentByName(name, component)
        writer.write(encoder.encode(message))

    def reply(self, writer, number, name, response, code, text) -> None:
        response["resultCode"] = asn.ResultCode(code)
        response["matchedDN"] = asn.LDAPDN("")
        response["diagnosticMessage"] = asn.LDAPString(text)
        self.send(writer, number, name, response)

    def entry(self, writer, number, dn: str, attributes: dict, wanted: list[str]) -> None:
        result = asn.SearchResultEntry()
        result["object"] = asn.LDAPDN(dn)
        listed = asn.PartialAttributeList()
        chosen = [(k, v) for k, v in attributes.items() if not wanted or "*" in wanted or k.lower() in wanted]
        for position, (key, values) in enumerate(chosen):
            item, held = asn.PartialAttribute(), asn.Vals()
            item["type"] = asn.AttributeDescription(key)
            for i, value in enumerate(values):
                held[i] = asn.AttributeValue(str(value).encode())
            item["vals"] = held
            listed[position] = item
        if not chosen:
            listed.clear()
        result["attributes"] = listed
        self.send(writer, number, "searchResEntry", result)

    # -- content -------------------------------------------------------------------
    def entries(self):
        people, groups = f"ou=People,{self.base}", f"ou=Groups,{self.base}"
        yield self.base, {"objectClass": ["domain"], "o": [self.company.name]}
        for unit in ("People", "Groups", "Computers"):
            yield f"ou={unit},{self.base}", {"objectClass": ["organizationalUnit"], "ou": [unit]}
        for u in self.company.directory.users.values():
            first, _, last = u.name.partition(" ")
            values = {"objectClass": ["person", "inetOrgPerson", "posixAccount"], "uid": [u.username], "cn": [u.name], "givenName": [first], "sn": [last or first],
                      "mail": [u.email], "title": [u.title], "departmentNumber": [u.dept], "telephoneNumber": [u.phone], "uidNumber": [u.uid],
                      "employeeType": [u.kind], "accountStatus": ["active" if u.active() else "disabled"],
                      "memberOf": [f"cn={r},{groups}" for r in sorted(u.roles)]}
            yield f"uid={u.username},{people}", {k: v for k, v in values.items() if v and v != [""]}
        for role, spec in self.company.policy.roles.items():
            members = [f"uid={u.username},{people}" for u in self.company.directory.users.values() if role in u.roles]
            yield f"cn={role},{groups}", {"objectClass": ["groupOfNames"], "cn": [role], "description": [spec["title"]], **({"member": members} if members else {})}
        for host in self.company.hosts.values():
            yield f"cn={host.name},ou=Computers,{self.base}", {"objectClass": ["device"], "cn": [host.name], "ipHostNumber": [host.ip], "description": [host.role]}

    def matches(self, node: tuple[int, bytes], attributes: dict, depth: int = 0) -> bool:
        """Evaluate an RFC 4511 filter. Tags: A0 and, A1 or, A2 not, A3 equal, A4 substring,
        A5 at least, A6 at most, 87 present, A8 approximately."""
        tag, body = node
        if depth > 20:
            return False
        if tag == 0xA0:
            return all(self.matches(child, attributes, depth + 1) for child in parts(body))
        if tag == 0xA1:
            return any(self.matches(child, attributes, depth + 1) for child in parts(body))
        if tag == 0xA2:
            return not self.matches(parts(body)[0], attributes, depth + 1)
        held = {k.lower(): [str(v).lower() for v in vs] for k, vs in attributes.items()}
        if tag == 0x87:
            return text(body).lower() in held
        if tag not in (0xA3, 0xA4, 0xA5, 0xA6, 0xA8):
            return False
        (_, name), (_, value) = parts(body)[:2]
        values, target = held.get(text(name).lower(), []), text(value).lower()
        if tag == 0xA4:
            kinds = {0x80: "initial", 0x81: "any", 0x82: "final"}
            pieces = [(kinds.get(t, "any"), text(b).lower()) for t, b in parts(value)]
            return any(self._substring(v, pieces) for v in values)
        compare = {0xA5: lambda v: v >= target, 0xA6: lambda v: v <= target}.get(tag, lambda v: v == target)
        return any(compare(v) for v in values)

    @staticmethod
    def _substring(value: str, pieces: list[tuple[str, str]]) -> bool:
        at = 0
        for kind, piece in pieces:
            if kind == "initial":
                if not value.startswith(piece):
                    return False
                at = len(piece)
            elif kind == "final":
                return value.endswith(piece) and len(value) - len(piece) >= at
            else:
                found = value.find(piece, at)
                if found < 0:
                    return False
                at = found + len(piece)
        return True

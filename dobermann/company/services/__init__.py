"""Every service a host can run, by the name used in company.yaml."""
from __future__ import annotations

from ..webapps.api import ApiService
from ..webapps.erp import ErpService
from ..webapps.firewall import FirewallAdminService
from ..webapps.intranet import IntranetService
from ..webapps.printer import PrinterWebService
from ..webapps.rdweb import RdWebService
from ..webapps.site import SiteService
from ..webapps.vpn import VpnPortalService
from ..webapps.webmail import WebmailService
from .dns import DnsService
from .ftp import FtpService
from .ldap import LdapService
from .postgres import PostgresService
from .printer import PrinterService
from .rdp import RdpService
from .redis import RedisService
from .smb import SmbService
from .smtp import SmtpService
from .socks import SocksService
from .ssh import SshService
from .telnet import TelnetService

SERVICES = {
    "ssh": SshService, "telnet": TelnetService, "rdp": RdpService, "smb": SmbService, "ftp": FtpService,
    "ldap": LdapService, "dns": DnsService, "postgres": PostgresService, "redis": RedisService,
    "smtp": SmtpService, "printer": PrinterService, "socks": SocksService,
    "www": SiteService, "api": ApiService, "intranet": IntranetService, "erp": ErpService,
    "webmail": WebmailService, "vpnportal": VpnPortalService, "fwadmin": FirewallAdminService,
    "rdweb": RdWebService, "printerweb": PrinterWebService,
}

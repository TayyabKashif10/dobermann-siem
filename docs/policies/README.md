# Information security policy

Brackenfield Logistics. These documents are generated from `policies.yaml`, the
same file the running systems read, so the policy and the behaviour cannot drift apart.

Documents marked *enforced* are checked by the software; *written* ones are organisational.


## IS-01 Information security policy

*enforced*

Information is protected according to its value. Access is denied unless a role grants it.
Every member of staff, contractor and system is covered by this policy and the ones below it.
Data carries one of these labels: public, internal, confidential, restricted. A person needs both a role that
grants access and clearance at or above the label.


## IS-02 Access control and RBAC

*enforced*

Permissions belong to roles and people are given roles. Nobody is granted a permission directly.
Roles follow the job: when someone joins, moves or leaves, their roles change the same day and open sessions end.
These roles may never be held together:
- finance and finance-approver
- sysadmin and security-analyst
- helpdesk and sysadmin
Nobody may approve a payment they created.


## IS-03 Authentication

*enforced*

- Passwords have at least 12 characters from 3 of: lower case, upper case, digits, symbols.
- The last 5 passwords cannot be reused, and passwords expire after 90 days.
- 5 failures within 15 minutes lock the account for 15 minutes.
- Idle sessions end after 15 minutes.
- A one-time code is required for VPN and on every administrator account.


## IS-04 Privileged access

*enforced*

Administrators use a separate account starting with "adm-" for administration and nothing else.
Servers are administered only through jump01. Roles limited to these accounts: sysadmin, netadmin, dba.


## IS-05 Network security

*enforced*

The network is split into zones. Traffic between zones is dropped unless a firewall rule permits it.
Only network administrators change firewall or switch settings. Default device passwords must be changed before use.


## IS-06 Logging and monitoring

*enforced*

Every system records logins, refusals and administrative actions in its own log. Logs are kept for 90 days.
Security analysts may read logs. Nobody may alter them.


## IS-07 Acceptable use

*written*

Company systems are for company work. Do not share passwords, store them in documents, or install unapproved software.


## IS-08 Incident response

*written*

Report anything suspicious to helpdesk@brackenfield.local at once. The security analyst triages within one hour,
contains the affected accounts and hosts, and records what happened. The IT manager informs directors and customers.


## IS-09 Backup and recovery

*written*

Databases and shares are backed up every night to backup01 and restores are tested each quarter.
Backups carry the same data label as the original.


## IS-10 Vendor and contractor access

*written*

Vendor access is requested by a manager, limited to named systems, and has an end date. Vendors follow all company policies.

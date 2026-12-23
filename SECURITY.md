# Security policy

## Authorized use

SNAKE is a defensive inventory utility. Use it only on systems and networks you own or are explicitly authorized to assess. The scanner enforces RFC1918 private IPv4 and loopback scope. Do not modify or bypass that boundary to scan public or third-party systems.

TCP connection attempts can be recorded by endpoints, firewalls and monitoring systems. Coordinate scan windows and port scope with the network owner.

## Scope and limitations

SNAKE performs bounded TCP connect checks only. It does not perform exploitation, credential testing, password guessing, stealth scanning, packet crafting, UDP discovery or vulnerability verification. Service names and severity labels are based on port numbers and are review hints only.

An open port does not establish that a service is vulnerable. A failed connection does not establish that a host is offline.

## Report data handling

JSON reports may contain private IP addresses, host inventory and exposed service information. Treat them as internal operational data:

- Store reports in access-controlled locations.
- Share them only with authorized recipients.
- Remove or redact host details before publishing examples or attaching reports to public issues.
- Review generated reports before committing them. The documented default report filenames are ignored by Git, but other filenames may not be.

## Reporting a security issue

Do not publish exploit details, credentials, private scan reports or sensitive network information in a public issue. Use GitHub's private vulnerability reporting feature for this repository when it is available. If private reporting is not enabled, contact the repository maintainer through the repository owner's GitHub profile and provide only the minimum information needed to reproduce the issue safely.

No response-time commitment is made by this project.

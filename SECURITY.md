# Security policy

## Reporting a vulnerability

Please report security problems privately through GitHub:
[Report a vulnerability](https://github.com/declan-wade/easy-nms/security/advisories/new).
Do not open a public issue for them.

Include the easy-nms version (`easy-nms version`, or the image tag), what you found and how to
reproduce it. You should get a reply within a week.

## Supported versions

Only the latest release gets security fixes.

## Deployment notes

- Put easy-nms behind a reverse proxy with TLS if it is reachable from anything other than a
  trusted network, and set `EASYNMS_TRUSTED_PROXIES`.
- Create the admin account straight after first start: until an account exists, anyone who can
  reach the web UI can create it.
- Set `EASYNMS_TRAP_COMMUNITIES` if UDP 162 is reachable from untrusted hosts.
- Keep `enc_key.txt` out of the database backups' location and out of version control.

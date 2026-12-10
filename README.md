# easy-nms

A lightweight, docker-native SNMP monitoring tool. Point it at a few devices or a subnet, give it
SNMP v2c communities or v3 credentials, and see device health, interface traffic and alerts in a
web UI. Setup is one compose file and one key.

Status: early MVP. Built for small networks (the v1 target is under 50 devices polled every 60 s).

## What it does

- Polls SNMP v2c and v3 (authPriv with SHA-2 and AES, plus legacy MD5/DES).
- Adds devices by IP/hostname or by scanning CIDR ranges, trying credential sets in order.
- Collects system info, interfaces (traffic, errors, discards, status, speed), CPU, memory,
  storage, load, temperatures, uptime and ICMP latency, from built-in device profiles. No MIB work.
- Vendor profiles in this release: generic MIB-II/HOST-RESOURCES, Linux net-snmp,
  Ubiquiti UniFi (gateways, switches, access points) and TrueNAS SCALE. See
  [docs/profiles.md](docs/profiles.md).
- Alerts: device unreachable, interface down, reboot, SNMPv3 engine ID change, threshold rules on
  any polled metric, and SNMP trap rules. Notifications through
  [Shoutrrr](https://containrrr.dev/shoutrrr/) (ntfy, Discord, Slack, Telegram, Gotify, Pushover,
  email, webhooks and more).
- SNMP trap receiver (v2c and v3) on UDP 162; every trap is stored as an event.
- Syslog receiver (UDP and TCP 514, RFC 5424 and RFC 3164) with a log explorer filtered by time
  range, severity, device and text. Logs are stored in VictoriaLogs. See
  [docs/syslog.md](docs/syslog.md), including setup for UniFi and TrueNAS.
- Graphs from 1 hour to 1 year, stored in VictoriaMetrics. Grafana can read the same data.
- Local accounts (admin/viewer), optional TOTP, API tokens, audit log.
- Configuration export and import as YAML, and an optional `config.yaml` seed for config as code.

## Quick start

```sh
mkdir easy-nms && cd easy-nms
curl -fsSLO https://raw.githubusercontent.com/declan-wade/easy-nms/main/compose.yaml
openssl rand -base64 32 > enc_key.txt
docker compose up -d
```

Open http://localhost:8080 and create the admin account. Then:

1. Settings > SNMP credentials: add a v2c community or v3 user. Use the Test box to check it
   against a device.
2. Devices > Add device (or Discovery to scan a range).
3. Settings > Notifications: add a Shoutrrr URL, press Send test, then tick it on the alert rules
   you want.

Images are published to `ghcr.io/declan-wade/easy-nms` by CI: `edge` tracks `main`, and `latest`
plus version tags are published from release tags. Until the first release is tagged, set the
image in `compose.yaml` to `ghcr.io/declan-wade/easy-nms:edge` or build it yourself with
`docker build -t ghcr.io/declan-wade/easy-nms:0.1 .`.

Keep `enc_key.txt` safe and backed up. SNMP credentials, notification URLs and TOTP secrets are
encrypted with it; without it they cannot be recovered.

## Configuration

All settings are environment variables. Most people only need the key.

| Variable | Default | Purpose |
|---|---|---|
| `ENCRYPTION_KEY` / `ENCRYPTION_KEY_FILE` | required | Key that encrypts secrets. The file form works with Docker secrets. |
| `EASYNMS_VM_URL` | `http://victoriametrics:8428` | VictoriaMetrics address. |
| `EASYNMS_POLL_INTERVAL` | `60s` | Default poll interval (each device can override it). |
| `EASYNMS_INVENTORY_INTERVAL` | `6h` | How often to re-read device identity and interface lists. |
| `EASYNMS_POLL_WORKERS` | `256` | Concurrent polls. |
| `EASYNMS_LISTEN` | `:8080` | HTTP listen address. |
| `EASYNMS_TRAP_LISTEN` | `:162` | Trap listen address. Empty disables the receiver. |
| `EASYNMS_TRAP_COMMUNITIES` | empty | Comma-separated v1/v2c communities to accept. Empty accepts any community. v3 traps are checked against the v3 credential sets. |
| `EASYNMS_TRAP_DROP_UNKNOWN` | `false` | Drop traps from addresses that are not a known device instead of storing them as events. |
| `EASYNMS_TRAP_RATE` | `120` | Traps accepted per source address per minute. `0` turns the limit off. |
| `EASYNMS_VL_URL` | `http://victorialogs:9428` | VictoriaLogs address (syslog storage). Empty turns syslog and the Logs page off. |
| `EASYNMS_SYSLOG_LISTEN` | `:1514` | Syslog UDP and TCP listen address inside the container (published as 514). Empty disables the receiver. |
| `EASYNMS_SYSLOG_ALLOW` | empty | Comma-separated networks or addresses allowed to send syslog. Empty accepts any source. |
| `EASYNMS_SYSLOG_DROP_UNKNOWN` | `false` | Drop syslog from addresses that are not a known device. |
| `EASYNMS_SYSLOG_RATE` | `6000` | Syslog messages accepted per source address per minute. `0` turns the limit off. |
| `EASYNMS_SYSLOG_BUFFER_MB` | `32` | Memory for syslog messages waiting to be written to VictoriaLogs. |
| `EASYNMS_PING` | `true` | ICMP latency checks. |
| `EASYNMS_TRUSTED_PROXIES` | empty | Comma-separated CIDRs whose `X-Forwarded-For`/`-Proto` are trusted. |
| `EASYNMS_SECURE_COOKIES` | `false` | Force the Secure cookie flag (set automatically when a trusted proxy reports HTTPS). |
| `EASYNMS_DATA_DIR` | `/data` | Database, user profiles and the optional `config.yaml`. |
| `EASYNMS_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error`. |
| `EASYNMS_LOG_FORMAT` | `text` | `text` or `json`. |
| `EASYNMS_BACKUP_INTERVAL` | `24h` | How often to write a database backup to `/data/backups`. `0` turns scheduled backups off. |
| `EASYNMS_BACKUP_KEEP` | `7` | Scheduled backups to keep. |
| `EASYNMS_EVENT_RETENTION_DAYS` | `90` | Days to keep events (including traps). |
| `EASYNMS_ALERT_RETENTION_DAYS` | `365` | Days to keep resolved alerts. |
| `EASYNMS_AUDIT_RETENTION_DAYS` | `365` | Days to keep audit log entries. |

Metrics retention is set on the VictoriaMetrics container (`-retentionPeriod=1y` in the compose
file).

Syslog retention is set on the VictoriaLogs container (`-retentionPeriod=30d` and
`-retention.maxDiskSpaceUsageBytes=10GiB` in the compose file).

### Networking notes

- Polling uses outbound UDP 161 and works from the default bridge network.
- ICMP: easy-nms tries unprivileged ICMP first. Docker 20.10 and later allow this inside
  containers by default (`net.ipv4.ping_group_range`), so no `NET_RAW` capability is needed. This
  was checked on Docker 29 during development; if ping shows `-` for every device on your host,
  add `cap_add: [NET_RAW]` and say so in an issue.
- Traps: publish `162:162/udp`. A trap is matched to a device by its source IP, so the trap must
  arrive from the same address you added the device with. Docker's userland proxy or some NAT
  setups rewrite the source address; if traps show up as from an unknown device, use host
  networking for easy-nms or point the device at the host's address.
- Syslog: publish `514:1514/udp` and `514:1514/tcp` (the compose file does). The receiver
  listens on 1514 inside the container and matches messages to devices by source IP, with the
  same NAT caveat as traps. Setup for UniFi and TrueNAS is in [docs/syslog.md](docs/syslog.md).
- The container runs as a non-root user (65532) and binds port 162 inside the container. Docker
  allows unprivileged low ports in containers by default (`net.ipv4.ip_unprivileged_port_start=0`).
- Named volumes are used in the compose file. If you switch to bind mounts, make the data
  directory writable by UID 65532 (`chown 65532:65532 ./data`).

### Behind a reverse proxy

TLS is left to your proxy (Caddy, Traefik, Nginx). Set `EASYNMS_TRUSTED_PROXIES` to the proxy's
address or network so client IPs and HTTPS detection are correct. Server-sent events are used for
live updates; Nginx needs `proxy_buffering off;` for `/api/events/stream`.

### Grafana

Create an API token (Settings > API tokens, scope read) and add a Prometheus data source with URL
`http://<easy-nms>:8080/prometheus` and a custom header `Authorization: Bearer <token>`. Metric
names start with `easynms_`, for example `easynms_if_in_bps`, `easynms_cpu_percent`,
`easynms_up`. Alternatively expose VictoriaMetrics' port 8428 and point Grafana at it directly.

### Config as code

Settings > Import / export downloads everything as YAML (secrets omitted, or encrypted with a
passphrase you choose). A file mounted at `/data/config.yaml` is applied at every start; values
may use `${ENV_VAR}` so secrets can come from the environment:

```yaml
version: 1
credentials:
  - name: lab-v3
    version: v3
    v3_user: monitor
    sec_level: authPriv
    auth_proto: SHA256
    auth_pass: ${SNMP_AUTH}
    priv_proto: AES
    priv_pass: ${SNMP_PRIV}
devices:
  - host: 192.168.1.1
    name: gateway
    credential: lab-v3
    tags: [core]
channels:
  - name: ntfy
    url: ntfy://ntfy.sh/my-easy-nms-topic
    enabled: true
rules:
  - name: CPU high
    kind: threshold
    metric: cpu_percent
    op: ">"
    value: 90
    for_s: 300
    severity: warning
    channels: [ntfy]
    enabled: true
```

Import adds or updates by name (devices by host) and never deletes.

## Commands

```
easy-nms [serve]                          run the server (default)
easy-nms profile-check --walk FILE        show which profile matches a recorded walk and what it collects
easy-nms profile-check --host H --community C
easy-nms backup --out FILE                consistent SQLite snapshot (safe while running)
easy-nms rotate-key --new-key-file FILE   re-encrypt all secrets with a new key (stop the server first)
easy-nms reset-password --user NAME [--reset-totp]
                                          set a new random password for a user and sign them out
easy-nms healthcheck
```

In Docker: `docker compose exec easy-nms /easy-nms backup --out /data/backup.db`.

Locked out: `docker compose exec easy-nms /easy-nms reset-password --user admin` prints a new
password. Add `--reset-totp` if the authenticator is lost too.

## Backups and upgrades

Back up the `easy-nms-data` volume (or run `backup`) and `enc_key.txt`. Metrics live in the
`vm-data` volume. Upgrades are a tag bump: database migrations run at start.

easy-nms writes a database backup to `/data/backups` once a day and keeps the newest seven
(`EASYNMS_BACKUP_INTERVAL`, `EASYNMS_BACKUP_KEEP`). Before applying a new database migration it
also writes `pre-migration-<version>-<time>.db` there; these are never removed automatically.
The backups live in the same volume as the database, so copy `/data/backups` somewhere else as
part of your normal backups.

Restore (the image has no shell, so the copy runs in a busybox container with the volume
mounted; the volume is named `<folder>_easy-nms-data`, check with `docker volume ls`):

```sh
docker compose stop easy-nms
docker compose cp easy-nms:/data/backups/easy-nms-20260101-030000.db ./restore.db   # or use your own copy
docker run --rm -v easy-nms_easy-nms-data:/data -v "$PWD/restore.db:/restore.db:ro" busybox \
  sh -c 'cp /restore.db /data/easy-nms.db && rm -f /data/easy-nms.db-wal /data/easy-nms.db-shm && chown 65532:65532 /data/easy-nms.db'
docker compose start easy-nms
```

The restored database must be used with the same `enc_key.txt` it was created with.

Metrics: VictoriaMetrics can take an instant snapshot while running
(`curl http://victoriametrics:8428/snapshot/create` from a container on the same network, or
expose port 8428). Snapshots are written under `/storage/snapshots` in the `vm-data` volume; see
the [VictoriaMetrics backup docs](https://docs.victoriametrics.com/single-server-victoriametrics/#backups)
for `vmbackup`. Losing metrics loses graph history only; inventory, alerts and settings are in
the easy-nms database.

Syslog: messages live in the `vl-data` volume. Losing it loses log history only. To back it up,
stop the `victorialogs` service and copy the volume, or see the
[VictoriaLogs backup docs](https://docs.victoriametrics.com/victorialogs/#backup-and-restore).

Rotating the encryption key (the server must be stopped):

```sh
openssl rand -base64 32 > enc_key.new
docker compose stop easy-nms
docker compose run --rm -v "$PWD/enc_key.new:/run/secrets/enc_key_new:ro" easy-nms \
  rotate-key --new-key-file /run/secrets/enc_key_new
mv enc_key.txt enc_key.old && mv enc_key.new enc_key.txt
docker compose up -d
```

## Development

```sh
docker run -d -p 8428:8428 victoriametrics/victoria-metrics   # metrics store
docker run -d -p 9428:9428 victoriametrics/victoria-logs        # log store (syslog on :1514)
make dev                                                         # Go server on :8080 (traps on :1162)
cd web && npm install && npm run dev                             # UI with hot reload on :5173
make test
```

Releases: push a `vX.Y.Z` tag on `main`. CI tests it, publishes the image as `X.Y.Z`, `X.Y` and
`latest` (amd64 and arm64, with SBOM and provenance), and creates a GitHub release with notes
generated from the merged pull requests. Bump the image tag in `compose.yaml` when the minor
version changes.

Layout: `cmd/easy-nms` (entry point), `internal/` (snmpc, profile, poller, alert, trap, discovery,
api, store, ...), `internal/profile/builtin/*.yaml` (device profiles), `web/` (React UI, embedded
into the binary at build time).

## Licence

MIT. Device profiles are written from the published MIBs; no definitions are copied from GPL
projects.

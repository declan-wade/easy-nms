# Syslog

easy-nms receives syslog from your devices and stores it in VictoriaLogs (the `victorialogs`
service in `compose.yaml`). The Logs page lets you filter by time range, severity, device and
text, and shows a histogram of message volume by severity.

SNMP itself has no practical way to read device logs (the SYSLOG-MSG-MIB exists but almost
nothing implements it), so devices push their logs to easy-nms over syslog instead.

## How it works

- Listens on UDP and TCP port 1514 inside the container. The compose file publishes it as the
  standard port 514 on the host (`514:1514/udp` and `514:1514/tcp`). A high port is used inside
  the container so the receiver works as a non-root user on any container runtime, including
  ones that do not allow unprivileged low ports.
- Parses RFC 5424 and RFC 3164 (BSD) messages, including the common variations (no hostname,
  RFC 3339 timestamps in BSD messages, Cisco-style years). A message it cannot parse is kept as
  text with severity `notice`.
- TCP accepts both framings from RFC 6587: octet counting (`LEN SP MSG`, used by rsyslog and
  syslog-ng's `syslog()` driver) and newline (or NUL) terminated messages. Each frame is
  detected separately, so a sender can mix them.
- UniFi sends its system events in CEF format; the CEF header is split into `cef_name`,
  `cef_severity`, `cef_vendor`, `cef_product` and `cef_id` fields.
- The source IP address is matched to a device. Devices added by hostname are resolved to their
  addresses. Messages from other addresses are kept and shown as "Unknown sources", unless
  `EASYNMS_SYSLOG_DROP_UNKNOWN=true`.
- Each message is stored with the time easy-nms received it. The timestamp the device wrote is
  kept in the `device_time` field: BSD syslog timestamps have no year or time zone, so they
  cannot be trusted for ordering.

### Bursts and outages

- UDP datagrams are copied off the socket by one reader and parsed by a pool of workers, with a
  16 MiB queue between them, so a burst does not overflow the kernel's socket buffer.
- Parsed messages go into a write buffer (`EASYNMS_SYSLOG_BUFFER_MB`, default 32 MiB) and are
  written to VictoriaLogs in batches of up to 2000 every second.
- If VictoriaLogs is down or slow, messages stay in the buffer and the write is retried with
  backoff (1 s up to 30 s). Nothing is lost until the buffer is full.
- When the buffer is full, UDP messages are dropped (UDP has no flow control). TCP connections
  wait for room instead, so a TCP sender is slowed down and queues on its side rather than
  losing messages. Use TCP if you cannot afford to lose messages during an outage.
- Drops are counted and logged once a minute; see "Checking it works" below.
- Messages longer than 64 KiB are truncated.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `EASYNMS_SYSLOG_LISTEN` | `:1514` | UDP and TCP listen address inside the container. Empty turns the receiver off. |
| `EASYNMS_VL_URL` | `http://victorialogs:9428` | VictoriaLogs address. Empty turns the receiver and the Logs page off. |
| `EASYNMS_SYSLOG_ALLOW` | empty | Comma-separated networks or addresses to accept, e.g. `192.168.1.0/24,10.0.0.5`. Empty accepts any source. Syslog has no authentication, so set this if easy-nms is reachable from networks you do not trust. |
| `EASYNMS_SYSLOG_DROP_UNKNOWN` | `false` | Drop messages from addresses that are not a known device. |
| `EASYNMS_SYSLOG_RATE` | `6000` | Messages accepted per source address per minute (100 per second). `0` turns the limit off. |
| `EASYNMS_SYSLOG_BUFFER_MB` | `32` | Memory for messages waiting to be written to VictoriaLogs. |

Retention is set on the `victorialogs` service in `compose.yaml`:

- `-retentionPeriod=30d` deletes messages older than 30 days.
- `-retention.maxDiskSpaceUsageBytes=10GiB` drops the oldest days first if the data grows past
  10 GiB, whichever limit is reached first.

To turn syslog off, remove the two `514:1514` port lines from `compose.yaml`. To remove it
completely, also remove the `victorialogs` service, its `depends_on` entry and the
`EASYNMS_VL_URL` line.

### Source addresses and Docker

A message is matched to a device by its source IP, so it must arrive from the address you added
the device with. For traffic from other hosts, Docker's port publishing keeps the source
address. Docker's userland proxy (used for traffic from the Docker host itself, and on some
setups for all traffic) rewrites it to the Docker gateway address, and so does NAT between the
device and easy-nms. If messages show up under "Unknown sources" with an address like
`172.17.0.1`, run easy-nms with `network_mode: host` or send to the host's LAN address from a
device that is not the Docker host. The same applies to SNMP traps.

## UniFi (Cloud Gateway, switches, access points)

UniFi forwards logs from the UniFi Network application. Where the setting lives has moved
between Network versions; the steps below are from Ubiquiti's help centre and third-party
integration guides for Network 9.x and have not yet been checked against the test hardware
(UCG-Max with UAP-U6+ and USW-Flex-2.5G-5). Please report what your version shows.

1. In UniFi Network, open **Settings > Control Plane > Integrations** (on some versions
   **Settings > CyberSecure > Traffic Logging**, or **Settings > System > Advanced** on older
   versions as "Remote Syslog Server").
2. Find **Activity Logging (Syslog)** and choose **SIEM Server**.
3. Enter the IP address of the Docker host running easy-nms and port `514`.
4. Pick which categories to send, if your version offers a choice, and apply.

To also log traffic matched by firewall rules, enable **Syslog Logging** on those rules under
**Settings > Policy Engine** (or the firewall rules page on older versions).

UniFi system events arrive as CEF messages, so the useful text is in `cef_name` (shown in the
expanded entry) and the message itself starts with `CEF:0|Ubiquiti|...`. Their syslog severity
is set by UniFi and is usually `info`; `cef_severity` carries UniFi's own 0-10 rating. Messages
sent by the gateway come from the gateway's address. If you added access points and switches
as separate devices and they send their own syslog (for example with debug logging enabled),
those messages are matched to them by their own addresses.

## TrueNAS SCALE

From the TrueNAS 27 documentation (System > Advanced Settings):

1. Go to **System > Advanced Settings**, find the **Syslog** card and click **Configure**.
2. **Syslog Level**: the lowest severity to send, for example `Info` or `Notice`.
3. **Host**: the Docker host's address. The default port is 514; for another port write
   `host:port`, for example `192.168.1.10:514`.
4. **Transport**: `UDP` or `TCP` (TCP recommended, see "Bursts and outages"). `TLS` is not
   supported by easy-nms.
5. Optional: **Include Audit Logs** to also send TrueNAS audit events.
6. **Save**.

TrueNAS sends from its management address, so add the NAS in easy-nms with that address (or a
hostname that resolves to it).

## Other devices

Anything that can send syslog works. Examples:

- rsyslog: `*.* @@easy-nms-host:514` (TCP) or `*.* @easy-nms-host:514` (UDP).
- syslog-ng: `destination d_nms { syslog("easy-nms-host" transport("tcp") port(514)); };`
- From a shell, to test: `logger -n easy-nms-host -P 514 -d "hello from $(hostname)"` (UDP) or
  `logger -n easy-nms-host -P 514 -T "hello"` (TCP).

## Checking it works

Send a test message with `logger` (above) and open the Logs page with "Last 15 minutes".

`GET /api/logs/status` (signed in, or with an API token) shows the receiver's counters since
start: messages received and accepted, and how many were dropped by the rate limit, the
allow-list, the unknown-source setting or a full buffer, plus the write buffer's state and the
last VictoriaLogs error. `/healthz` reports `"logs": "ok"` when VictoriaLogs answers.

## Querying VictoriaLogs directly

Uncomment the `ports` section of the `victorialogs` service to use its built-in web UI at
`http://<host>:9428/select/vmui/` or Grafana's VictoriaLogs data source. Stored fields:

| Field | Content |
|---|---|
| `_msg` | Message text |
| `_time` | Time easy-nms received the message |
| `host` | Source IP address |
| `device_id`, `device` | Matched device (absent for unknown sources) |
| `severity`, `level` | Syslog severity as a keyword (`emerg` .. `debug`) and number (0-7) |
| `facility` | Syslog facility keyword |
| `hostname`, `app`, `procid`, `msgid` | Header fields as sent |
| `sd` | RFC 5424 structured data, as sent |
| `device_time` | Timestamp the device wrote |
| `format`, `proto` | `rfc5424`, `rfc3164` or `raw`; `udp` or `tcp` |
| `cef_*` | CEF header fields (UniFi) |

Streams are grouped by `host` and `device_id`. Example LogsQL: `device_id:="3" level:<=3`
(errors and worse from device 3).

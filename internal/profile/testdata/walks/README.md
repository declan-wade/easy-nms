# Real device walks

Put real snmpwalk captures here. Each `NAME.walk` needs a sidecar `NAME.expect.yaml`:

```yaml
profile: ubiquiti-unifi-ap      # profile that must be selected
require:                        # metrics that must produce at least one sample
  - cpu_percent
  - wifi_clients_total
```

Capture with numeric OIDs so no MIBs are needed:

```sh
snmpbulkwalk -v2c -c COMMUNITY -On -Oe -Ot -OU HOST .1 > NAME.walk
# or v3
snmpbulkwalk -v3 -l authPriv -u USER -a SHA-256 -A AUTHPASS -x AES -X PRIVPASS -On -Oe -Ot -OU HOST .1 > NAME.walk
```

Scrub anything private (sysContact, sysLocation, SSIDs, IPs, MACs) before committing.
`go test ./internal/profile/` runs every walk in this folder.

To inspect a walk by hand:

```sh
go run ./cmd/easy-nms profile-check --walk internal/profile/testdata/walks/NAME.walk
```

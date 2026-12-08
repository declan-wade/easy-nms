# Device profiles

The poller never parses MIBs at runtime. It runs device profiles: YAML files that map numeric
OIDs to named metrics. Built-in profiles live in `internal/profile/builtin/` and are compiled into
the binary. Files in `/data/profiles/` add new profiles or replace a built-in of the same name
(restart to load).

## How a profile is chosen

At inventory time (first poll, every 6 hours, and on Rediscover) easy-nms reads `sysObjectID` and
`sysDescr` and picks the matching profile with the highest `priority`. A profile matches on:

- `sys_object_id`: OID prefixes, any of which may match.
- `sys_descr`: regular expressions, any of which may match.
- `probe_oid`: the profile matches only if a walk of this OID returns something. Used where the
  vendor reports a generic sysObjectID (UniFi APs and TrueNAS SCALE both report net-snmp's Linux
  OID `1.3.6.1.4.1.8072.3.2.10`).

Profiles inherit through `extends` (default `generic`). A child entry with the same name replaces
the parent's; `disable: [name]` removes an inherited entry.

## Built-in profiles

| Profile | Extends | Matches | Adds |
|---|---|---|---|
| generic | - | everything | interfaces, HOST-RESOURCES CPU and storage, ENTITY serial/model, ENTITY-SENSOR |
| net-snmp | generic | sysObjectID 8072.3.2.10 | UCD memory, swap, load, CPU ticks, LM-SENSORS temperatures |
| ubiquiti-unifi | net-snmp | sysObjectID 41112, or UniFi-looking sysDescr | nothing extra yet |
| ubiquiti-unifi-ap | ubiquiti-unifi | probe of UBNT-UniFi-MIB (41112.1.6) | model, firmware, clients per SSID/radio, channel, channel utilisation |
| truenas-scale | net-snmp | probe of TrueNAS pool table (50536.1.1.1) | pool size/used/health/IO, datasets, disk temperatures |

## Verification status

The UniFi and TrueNAS profiles were written from the published MIB layouts (UBNT-UniFi-MIB,
FREENAS-MIB/TRUENAS-MIB) and have not yet been checked against walks from real hardware. Entries
not yet checked carry `unverified: true`. Targets:

- Ubiquiti UAP-U6+, UCG-Max, USW-Flex-2.5G-5
- TrueNAS SCALE 27.0 on x86 Intel

Specific guesses to confirm:

- Which sysObjectID and sysDescr each UniFi device reports (the match rules are guesses).
- Whether the UCG-Max and USW-Flex-2.5G-5 expose any UBNT enterprise OIDs at all.
- Whether TrueNAS SCALE 27.0 still exposes the pool size/used/available columns at
  `50536.1.1.1.1.3-6` and the dataset and disk temperature tables.

## Validating against a real walk

Capture with numeric OIDs:

```sh
snmpbulkwalk -v2c -c COMMUNITY -On -Oe -Ot -OU HOST .1 > device.walk
```

Then:

```sh
easy-nms profile-check --walk device.walk
# or from a checkout
go run ./cmd/easy-nms profile-check --walk device.walk
```

It prints the selected profile, what was found, what was missing and every sample it would
store. To turn a walk into a regression test, scrub private values and add it to
`internal/profile/testdata/walks/` with an `.expect.yaml` (see the README in that folder);
`go test ./internal/profile/` runs it.

## Writing a profile

```yaml
name: my-vendor
description: My Vendor switches
extends: generic
priority: 50
match:
  sys_object_id: [1.3.6.1.4.1.99999]
info:
  - name: firmware
    oid: 1.3.6.1.4.1.99999.1.2.0
scalars:
  - name: cpu_percent
    oid: 1.3.6.1.4.1.99999.1.3.0
    unit: percent
tables:
  - name: psu
    oid: 1.3.6.1.4.1.99999.2.1.1        # table entry OID
    labels:
      - name: psu
        column: "2"                      # entry OID + ".2"
    metrics:
      - name: psu_status
        column: "3"
        map: {1: 1, 2: 0}                # enum to number
      - name: psu_power_watts
        column: "4"
        scale: 0.1
```

Metric fields: `type` (`gauge` or `counter`; counters are turned into `<name>_per_sec` rates),
`unit`, `scale`, `multiply_by_column`, `map`. Table fields: `labels` (`column`, `oid` of another
table with the same index, `index`, `hidden`), `filters` (`label`, `regex`, `exclude`),
`aggregates` (`avg`, `sum`, `max`, `min` into a single metric) and `drop_rows`.

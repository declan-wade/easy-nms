import { useMemo, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, RefreshCw, ScanSearch, ScrollText, Trash2 } from "lucide-react";
import { api, deviceName, type Alert, type Device, type Event, type Iface, type Latest, type Series } from "@/lib/api";
import { useIsAdmin } from "@/lib/auth";
import { ago, bps, bytes, dateTime, duration, ifOper, num, speed } from "@/lib/format";
import { Badge, Button, Card, CardBody, CardHeader, Empty, PageHeader, Stat, StatusDot, Table, Tabs, THead, TR, severityTone } from "@/components/ui";
import { Chart, RangePicker } from "@/components/Chart";
import { DeviceDialog } from "./Devices";
import { EventList } from "./Dashboard";

interface DeviceDetail {
  device: Device;
  interfaces: Iface[];
  latest: Latest[];
  alerts: Alert[];
  events: Event[];
  credential_name: string;
}

function latestVal(l: Latest[], metric: string): Latest | undefined {
  return l.find((x) => x.metric === metric && x.labels === "");
}

export function DevicePage() {
  const { id } = useParams();
  const isAdmin = useIsAdmin();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [tab, setTab] = useState("interfaces");
  const [editing, setEditing] = useState(false);
  const { data, error } = useQuery({ queryKey: ["device", id], queryFn: () => api<DeviceDetail>(`/devices/${id}`), refetchInterval: 30_000 });
  if (error) return <Empty>Device not found.</Empty>;
  if (!data) return null;
  const d = data.device;
  const l = data.latest;
  const cpu = latestVal(l, "cpu_percent");
  const mem = latestVal(l, "mem_used_percent");
  const clients = latestVal(l, "wifi_clients_total");
  const info = l.filter((x) => x.metric.startsWith("info_"));

  return (
    <>
      <PageHeader
        title={
          <span className="flex items-center gap-2">
            <StatusDot status={d.disabled ? "unknown" : d.status} /> {deviceName(d)}
          </span>
        }
        subtitle={
          <span>
            <span className="font-mono">{d.host}</span>
            {d.profile && <> · profile {d.profile}</>}
            {d.tags.length > 0 && <> · {d.tags.join(", ")}</>}
          </span>
        }
        actions={
          <>
            <Link to={`/logs?device=${d.id}`}>
              <Button variant="outline" size="sm" title="Syslog messages from this device">
                <ScrollText size={14} /> Logs
              </Button>
            </Link>
            {isAdmin && (
            <>
              <Button variant="outline" size="sm" onClick={() => api(`/devices/${d.id}/poll`, { method: "POST" })}>
                <RefreshCw size={14} /> Poll now
              </Button>
              <Button variant="outline" size="sm" onClick={() => api(`/devices/${d.id}/rediscover`, { method: "POST" })} title="Re-read identity, profile and interface list">
                <ScanSearch size={14} /> Rediscover
              </Button>
              <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                <Pencil size={14} /> Edit
              </Button>
              <Button
                variant="destructive"
                size="sm"
                onClick={async () => {
                  if (!confirm(`Delete ${deviceName(d)}? Its alerts and events are removed; metrics history stays in VictoriaMetrics until retention expires.`)) return;
                  await api(`/devices/${d.id}`, { method: "DELETE" });
                  qc.invalidateQueries({ queryKey: ["devices"] });
                  navigate("/devices");
                }}
              >
                <Trash2 size={14} />
              </Button>
            </>
            )}
          </>
        }
      />
      {d.last_error && <div className="mb-4 rounded-md bg-red-50 px-3 py-2 text-sm text-red-700 dark:bg-red-950/50 dark:text-red-300">Last poll failed: {d.last_error}</div>}
      {!d.credential_id && <div className="mb-4 rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">No credential set assigned, so this device is not polled. Edit it to choose one.</div>}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Stat label="Status" value={d.disabled ? "disabled" : d.status} tone={d.status === "down" ? "red" : d.status === "up" ? "green" : undefined} sub={`polled ${ago(d.last_poll_at)}`} />
        <Stat label="Uptime" value={duration(d.uptime_s)} />
        <Stat label="CPU" value={cpu ? num(cpu.value, "percent") : "-"} />
        <Stat label="Memory" value={mem ? num(mem.value, "percent") : "-"} />
        {clients ? <Stat label="Wi-Fi clients" value={clients.value} /> : <Stat label="Ping" value={d.ping_ms >= 0 ? `${d.ping_ms.toFixed(1)} ms` : "-"} />}
      </div>

      <Card className="mt-5">
        <div className="px-4 pt-2">
          <Tabs
            value={tab}
            onChange={setTab}
            tabs={[
              { id: "interfaces", label: `Interfaces (${data.interfaces.filter((i) => !i.removed).length})` },
              { id: "graphs", label: "Graphs" },
              { id: "health", label: "Health" },
              { id: "alerts", label: `Alerts (${data.alerts.length})` },
              { id: "events", label: "Events" },
              { id: "info", label: "Info" },
            ]}
          />
        </div>
        {tab === "interfaces" && <Interfaces ifs={data.interfaces} />}
        {tab === "graphs" && <DeviceGraphs device={d} latest={l} />}
        {tab === "health" && <Health latest={l} />}
        {tab === "alerts" && <AlertTable alerts={data.alerts} />}
        {tab === "events" && <EventList events={data.events} />}
        {tab === "info" && (
          <CardBody>
            <dl className="grid grid-cols-[10rem_1fr] gap-x-4 gap-y-2 text-sm">
              <Info k="sysName" v={d.sys_name} />
              <Info k="sysDescr" v={d.sys_descr} />
              <Info k="sysObjectID" v={d.sys_object_id} mono />
              <Info k="Location" v={d.sys_location} />
              <Info k="Contact" v={d.sys_contact} />
              <Info k="Serial" v={d.serial} />
              {info.map((x) => (
                <Info key={x.metric} k={x.metric.replace("info_", "")} v={x.labels} />
              ))}
              <Info k="Profile" v={d.profile} />
              <Info k="Credential set" v={data.credential_name} />
              <Info k="SNMP port" v={String(d.port)} />
              <Info k="v3 engine ID" v={d.engine_id} mono />
              <Info k="Last poll" v={`${dateTime(d.last_poll_at)} (${d.last_poll_ms} ms)`} />
              <Info k="Last inventory" v={dateTime(d.last_inventory_at)} />
            </dl>
          </CardBody>
        )}
      </Card>
      <DeviceDialog open={editing} onClose={() => setEditing(false)} device={d} />
    </>
  );
}

function Info({ k, v, mono }: { k: string; v: string; mono?: boolean }) {
  return (
    <>
      <dt className="text-zinc-500">{k}</dt>
      <dd className={`break-words ${mono ? "font-mono text-xs" : ""}`}>{v || "-"}</dd>
    </>
  );
}

function Interfaces({ ifs }: { ifs: Iface[] }) {
  const [showAll, setShowAll] = useState(false);
  const list = ifs.filter((i) => !i.removed && (showAll || i.if_type !== 24));
  if (!ifs.length) return <Empty>No interfaces found.</Empty>;
  return (
    <>
      <Table>
        <THead>
          <tr>
            <th>Name</th>
            <th className="hidden md:table-cell">Alias</th>
            <th>Status</th>
            <th className="hidden md:table-cell">Speed</th>
            <th className="text-right">In</th>
            <th className="text-right">Out</th>
            <th className="hidden text-right lg:table-cell">Errors/s</th>
          </tr>
        </THead>
        <tbody>
          {list.map((i) => (
            <TR key={i.id}>
              <td>
                <Link to={`/interfaces/${i.id}`} className="font-medium hover:underline">
                  {i.name}
                </Link>
              </td>
              <td className="hidden text-zinc-500 md:table-cell">{i.alias}</td>
              <td>
                {i.admin_status === 2 ? (
                  <Badge>admin down</Badge>
                ) : (
                  <Badge tone={i.oper_status === 1 ? "green" : i.oper_status === 2 || i.oper_status === 7 ? "red" : "zinc"}>{ifOper[i.oper_status] ?? i.oper_status}</Badge>
                )}
              </td>
              <td className="hidden md:table-cell">{speed(i.speed_bps)}</td>
              <td className="text-right tabular-nums">{bps(i.in_bps)}</td>
              <td className="text-right tabular-nums">{bps(i.out_bps)}</td>
              <td className="hidden text-right tabular-nums lg:table-cell">{(i.in_errors_ps + i.out_errors_ps).toFixed(2)}</td>
            </TR>
          ))}
        </tbody>
      </Table>
      <div className="px-4 py-2">
        <button className="cursor-pointer text-xs text-zinc-500 underline" onClick={() => setShowAll(!showAll)}>
          {showAll ? "Hide loopback" : "Show loopback"}
        </button>
      </div>
    </>
  );
}

function groupLatest(latest: Latest[]) {
  const groups = new Map<string, Latest[]>();
  for (const x of latest) {
    if (x.metric.startsWith("info_")) continue;
    const g = groups.get(x.metric) ?? [];
    g.push(x);
    groups.set(x.metric, g);
  }
  return [...groups.entries()].sort(([a], [b]) => a.localeCompare(b));
}

function Health({ latest }: { latest: Latest[] }) {
  const groups = groupLatest(latest);
  if (!groups.length) return <Empty>No health data yet.</Empty>;
  return (
    <Table>
      <THead>
        <tr>
          <th>Metric</th>
          <th>Labels</th>
          <th className="text-right">Value</th>
        </tr>
      </THead>
      <tbody>
        {groups.flatMap(([metric, rows]) =>
          rows.map((r) => (
            <TR key={metric + r.labels}>
              <td className="font-mono text-xs">{metric}</td>
              <td className="text-xs text-zinc-500">{r.labels}</td>
              <td className="text-right tabular-nums">{num(r.value, r.unit)}</td>
            </TR>
          )),
        )}
      </tbody>
    </Table>
  );
}

function fmtFor(metric: string, unit: string): (v: number) => string {
  if (unit === "bytes" || metric.endsWith("_bytes")) return bytes;
  if (metric.endsWith("_bps")) return bps;
  if (unit === "percent" || metric.endsWith("_percent")) return (v) => `${v.toFixed(0)}%`;
  if (metric === "ping_ms") return (v) => `${v.toFixed(1)} ms`;
  if (unit === "celsius") return (v) => `${v.toFixed(0)} °C`;
  return (v) => (Math.abs(v) >= 100 ? v.toFixed(0) : v.toFixed(2));
}

function DeviceGraphs({ device, latest }: { device: Device; latest: Latest[] }) {
  const [range, setRange] = useState("24h");
  const metrics = useMemo(() => {
    const preferred = ["cpu_percent", "mem_used_percent", "load1", "ping_ms", "wifi_clients_total", "wifi_clients", "storage_used_percent", "zpool_used_percent", "temperature_celsius", "disk_temperature_celsius", "wifi_channel_util_percent"];
    const have = new Map<string, string>();
    latest.forEach((l) => !l.metric.startsWith("info_") && have.set(l.metric, l.unit));
    const list = preferred.filter((m) => have.has(m) || m === "ping_ms");
    return list.map((m) => ({ metric: m, unit: have.get(m) ?? "" }));
  }, [latest]);
  return (
    <CardBody>
      <div className="mb-3 flex justify-end">
        <RangePicker value={range} onChange={setRange} />
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        {metrics.map((m) => (
          <MetricGraph key={m.metric} deviceId={device.id} metric={m.metric} unit={m.unit} range={range} />
        ))}
      </div>
    </CardBody>
  );
}

function MetricGraph({ deviceId, metric, unit, range }: { deviceId: number; metric: string; unit: string; range: string }) {
  const { data, error } = useQuery({
    queryKey: ["graph", deviceId, metric, range],
    queryFn: () => api<{ series: Series[]; start: number; end: number }>(`/devices/${deviceId}/graph?metric=${metric}&range=${range}`),
    refetchInterval: 60_000,
  });
  const fmt = useMemo(() => fmtFor(metric, unit), [metric, unit]);
  const series = useMemo(
    () =>
      (data?.series ?? []).map((s) => ({
        label: ["ifName", "storage", "sensor", "pool", "dataset", "disk", "ssid", "radio"].map((k) => s.labels[k]).filter(Boolean).join(" ") || metric,
        series: s,
      })),
    [data, metric],
  );
  return (
    <div className="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
      <div className="mb-1 font-mono text-xs text-zinc-500">{metric}</div>
      {error ? <p className="text-xs text-red-600">{(error as Error).message}</p> : <Chart data={series} format={fmt} height={180} from={data?.start} to={data?.end} />}
    </div>
  );
}

export function AlertTable({ alerts, showDevice }: { alerts: Alert[]; showDevice?: boolean }) {
  const isAdmin = useIsAdmin();
  const qc = useQueryClient();
  if (!alerts.length) return <Empty>No alerts.</Empty>;
  const act = async (id: number, what: string) => {
    await api(`/alerts/${id}/${what}`, { method: "POST" });
    qc.invalidateQueries({ queryKey: ["alerts"] });
    qc.invalidateQueries({ queryKey: ["device"] });
    qc.invalidateQueries({ queryKey: ["dashboard"] });
  };
  return (
    <Table>
      <THead>
        <tr>
          <th>Severity</th>
          {showDevice && <th>Device</th>}
          <th>Alert</th>
          <th>State</th>
          <th>Since</th>
          {isAdmin && <th />}
        </tr>
      </THead>
      <tbody>
        {alerts.map((a) => (
          <TR key={a.id}>
            <td>
              <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>
            </td>
            {showDevice && (
              <td>
                <Link to={`/devices/${a.device_id}`} className="font-medium hover:underline">
                  {a.device_name}
                </Link>
              </td>
            )}
            <td>
              <div className="font-medium">{a.rule_name}</div>
              <div className="text-xs text-zinc-500">{a.message}</div>
            </td>
            <td>
              <Badge tone={a.state === "firing" ? "red" : a.state === "acknowledged" ? "amber" : "green"}>{a.state}</Badge>
              {a.acked_by && <div className="text-xs text-zinc-500">by {a.acked_by}</div>}
            </td>
            <td className="whitespace-nowrap text-xs text-zinc-500" title={dateTime(a.started_at)}>
              {ago(a.started_at)}
              {a.resolved_at > 0 && <div>resolved {ago(a.resolved_at)}</div>}
            </td>
            {isAdmin && (
              <td className="whitespace-nowrap text-right">
                {a.state === "firing" && (
                  <Button size="sm" variant="outline" onClick={() => act(a.id, "ack")}>
                    Acknowledge
                  </Button>
                )}{" "}
                {a.state !== "resolved" && (
                  <Button size="sm" variant="ghost" onClick={() => act(a.id, "resolve")}>
                    Resolve
                  </Button>
                )}
              </td>
            )}
          </TR>
        ))}
      </tbody>
    </Table>
  );
}

export { CardHeader };

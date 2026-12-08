import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, type Alert, type Event } from "@/lib/api";
import { ago, bps } from "@/lib/format";
import { Badge, Card, CardHeader, Empty, PageHeader, Stat, Table, THead, TR, severityTone } from "@/components/ui";

export function Dashboard() {
  const { data } = useQuery({ queryKey: ["dashboard"], queryFn: () => api<any>("/dashboard"), refetchInterval: 30_000 });
  if (!data) return null;
  const c = data.counts;
  return (
    <>
      <PageHeader title="Dashboard" />
      {data.total === 0 && (
        <Card className="mb-5 p-5 text-sm">
          <p className="font-medium">No devices yet.</p>
          <p className="mt-1 text-zinc-500">
            Add an SNMP <Link to="/settings/credentials" className="text-brand-600 underline">credential set</Link>, then{" "}
            <Link to="/devices?add=1" className="text-brand-600 underline">add a device</Link> or{" "}
            <Link to="/discovery" className="text-brand-600 underline">scan a network</Link>.
          </p>
        </Card>
      )}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Devices up" value={c.up} tone="green" sub={`of ${data.total}`} />
        <Stat label="Devices down" value={c.down} tone={c.down > 0 ? "red" : undefined} />
        <Stat label="Unknown" value={c.unknown} sub={c.disabled ? `${c.disabled} disabled` : undefined} />
        <Stat label="Active alerts" value={data.alerts.length} tone={data.alerts.length > 0 ? "red" : undefined} />
      </div>
      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader title="Active alerts" actions={<Link to="/alerts" className="text-xs text-brand-600">All alerts</Link>} />
          {data.alerts.length === 0 ? (
            <Empty>Nothing firing.</Empty>
          ) : (
            <Table>
              <tbody>
                {data.alerts.slice(0, 10).map((a: Alert) => (
                  <TR key={a.id}>
                    <td className="w-20">
                      <Badge tone={severityTone(a.severity)}>{a.severity}</Badge>
                    </td>
                    <td>
                      <Link to={`/devices/${a.device_id}`} className="font-medium hover:underline">
                        {a.device_name}
                      </Link>
                      <div className="text-xs text-zinc-500">{a.message}</div>
                    </td>
                    <td className="whitespace-nowrap text-right text-xs text-zinc-500">{ago(a.started_at)}</td>
                  </TR>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        <Card>
          <CardHeader title="Top talkers" />
          {data.top_talkers.length === 0 ? (
            <Empty>No traffic data yet. Rates appear after the second poll.</Empty>
          ) : (
            <Table>
              <THead>
                <tr>
                  <th>Interface</th>
                  <th className="text-right">In</th>
                  <th className="text-right">Out</th>
                </tr>
              </THead>
              <tbody>
                {data.top_talkers.map((i: any) => (
                  <TR key={i.id}>
                    <td>
                      <Link to={`/interfaces/${i.id}`} className="font-medium hover:underline">
                        {i.name}
                      </Link>
                      <span className="ml-1.5 text-xs text-zinc-500">{i.device_name}</span>
                    </td>
                    <td className="text-right tabular-nums">{bps(i.in_bps)}</td>
                    <td className="text-right tabular-nums">{bps(i.out_bps)}</td>
                  </TR>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
      </div>
      <Card className="mt-5">
        <CardHeader title="Recent events" actions={<Link to="/events" className="text-xs text-brand-600">All events</Link>} />
        <EventList events={data.events} />
      </Card>
    </>
  );
}

export function EventList({ events }: { events: Event[] }) {
  if (!events?.length) return <Empty>No events.</Empty>;
  return (
    <Table>
      <tbody>
        {events.map((e) => (
          <TR key={e.id}>
            <td className="w-36 whitespace-nowrap text-xs text-zinc-500" title={new Date(e.ts * 1000).toLocaleString()}>
              {ago(e.ts)}
            </td>
            <td className="w-24">
              <Badge tone={e.kind === "trap" ? "blue" : e.severity === "critical" ? "red" : e.severity === "warning" ? "amber" : "zinc"}>{e.kind}</Badge>
            </td>
            <td>
              {e.device_id ? (
                <Link to={`/devices/${e.device_id}`} className="hover:underline">
                  {e.message}
                </Link>
              ) : (
                e.message
              )}
            </td>
          </TR>
        ))}
      </tbody>
    </Table>
  );
}

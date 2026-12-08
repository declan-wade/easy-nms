import { useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, deviceName, type Device, type Iface, type Series } from "@/lib/api";
import { bps, ifAdmin, ifOper, speed } from "@/lib/format";
import { Card, CardBody, CardHeader, Empty, PageHeader, Stat } from "@/components/ui";
import { Chart, RangePicker } from "@/components/Chart";

export function InterfacePage() {
  const { id } = useParams();
  const [range, setRange] = useState("24h");
  const { data, error } = useQuery({ queryKey: ["interface", id], queryFn: () => api<{ interface: Iface; device: Device }>(`/interfaces/${id}`), refetchInterval: 30_000 });
  const { data: g, error: gErr } = useQuery({
    queryKey: ["ifgraph", id, range],
    queryFn: () => api<{ series: Record<string, Series[]>; start: number; end: number }>(`/interfaces/${id}/graph?range=${range}`),
    refetchInterval: 60_000,
  });
  const first = (k: string): Series => g?.series[k]?.[0] ?? { labels: {}, points: [] };
  const traffic = useMemo(() => (g ? [{ label: "In", series: first("if_in_bps") }, { label: "Out", series: first("if_out_bps"), negate: true }] : []), [g]);
  const errs = useMemo(
    () =>
      g
        ? [
            { label: "In errors", series: first("if_in_errors_per_sec") },
            { label: "Out errors", series: first("if_out_errors_per_sec") },
            { label: "In discards", series: first("if_in_discards_per_sec") },
            { label: "Out discards", series: first("if_out_discards_per_sec") },
          ]
        : [],
    [g],
  );
  if (error) return <Empty>Interface not found.</Empty>;
  if (!data) return null;
  const i = data.interface;
  return (
    <>
      <PageHeader
        title={i.name}
        subtitle={
          <>
            <Link to={`/devices/${data.device.id}`} className="hover:underline">
              {deviceName(data.device)}
            </Link>
            {i.alias && <> · {i.alias}</>} · ifIndex {i.if_index}
            {i.mac && <> · {i.mac}</>}
          </>
        }
        actions={<RangePicker value={range} onChange={setRange} />}
      />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Stat label="Status" value={ifOper[i.oper_status] ?? i.oper_status} sub={`admin ${ifAdmin[i.admin_status] ?? i.admin_status}`} tone={i.oper_status === 1 ? "green" : i.admin_status === 1 ? "red" : undefined} />
        <Stat label="Speed" value={speed(i.speed_bps)} />
        <Stat label="In" value={bps(i.in_bps)} sub={i.speed_bps ? `${((i.in_bps / i.speed_bps) * 100).toFixed(1)}% of link` : undefined} />
        <Stat label="Out" value={bps(i.out_bps)} sub={i.speed_bps ? `${((i.out_bps / i.speed_bps) * 100).toFixed(1)}% of link` : undefined} />
      </div>
      <Card className="mt-5">
        <CardHeader title="Traffic" actions={<span className="text-xs text-zinc-500">in above the axis, out below</span>} />
        <CardBody>{gErr ? <p className="text-sm text-red-600">{(gErr as Error).message}</p> : <Chart data={traffic} format={bps} height={260} from={g?.start} to={g?.end} />}</CardBody>
      </Card>
      <Card className="mt-5">
        <CardHeader title="Errors and discards per second" />
        <CardBody>
          <Chart data={errs} format={(v) => v.toFixed(2)} height={200} from={g?.start} to={g?.end} />
        </CardBody>
      </Card>
    </>
  );
}

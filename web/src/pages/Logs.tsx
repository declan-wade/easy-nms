import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { ChevronDown, ChevronRight, RefreshCw } from "lucide-react";
import { api, deviceName, type Device, type LogEntry, type LogHits, type LogPage, type LogStatus } from "@/lib/api";
import { Badge, Button, Card, Checkbox, Empty, ErrorText, Input, PageHeader, Select } from "@/components/ui";
import { cn } from "@/lib/utils";

const severities = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"];

const severityColor: Record<string, string> = {
  emerg: "#991b1b",
  alert: "#b91c1c",
  crit: "#dc2626",
  err: "#f97316",
  warning: "#f59e0b",
  notice: "#0ea5e9",
  info: "#14b8a6",
  debug: "#a1a1aa",
};

function SeverityBadge({ s }: { s: string }) {
  const lvl = severities.indexOf(s);
  const tone = lvl >= 0 && lvl <= 3 ? "red" : s === "warning" ? "amber" : s === "notice" ? "blue" : "zinc";
  return <Badge tone={tone}>{s || "?"}</Badge>;
}

// Relative ranges in seconds; "custom" uses the from/to parameters.
const ranges: [string, string, number][] = [
  ["15m", "Last 15 minutes", 900],
  ["1h", "Last hour", 3600],
  ["6h", "Last 6 hours", 6 * 3600],
  ["24h", "Last 24 hours", 86400],
  ["7d", "Last 7 days", 7 * 86400],
  ["30d", "Last 30 days", 30 * 86400],
];

function toLocalInput(ts: number) {
  const d = new Date(ts * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

function fromLocalInput(s: string) {
  const t = new Date(s).getTime();
  return isFinite(t) ? Math.floor(t / 1000) : 0;
}

export function Logs() {
  const [params, setParams] = useSearchParams();
  const range = params.get("range") ?? "1h";
  const level = params.get("level") ?? "";
  const device = params.get("device") ?? "";
  const q = params.get("q") ?? "";
  const from = Number(params.get("from") ?? 0);
  const to = Number(params.get("to") ?? 0);
  const [text, setText] = useState(q);
  const [live, setLive] = useState(false);
  // "now" is fixed per fetch so the list and the histogram cover the same window.
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
  useEffect(() => setText(q), [q]);

  const set = (patch: Record<string, string>) => {
    const p = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) p.set(k, v);
      else p.delete(k);
    }
    setParams(p, { replace: true });
    setNow(Math.floor(Date.now() / 1000));
  };

  const custom = range === "custom" && from > 0 && to > from;
  const rel = ranges.find((r) => r[0] === range)?.[2] ?? 3600;
  const start = custom ? from : now - rel;
  const end = custom ? to : now;

  useEffect(() => {
    if (!live || custom) return;
    const t = setInterval(() => setNow(Math.floor(Date.now() / 1000)), 10_000);
    return () => clearInterval(t);
  }, [live, custom]);

  const filterQS = useMemo(() => {
    const p = new URLSearchParams();
    if (level) p.set("level", level);
    if (device) p.set("device", device);
    if (q) p.set("q", q);
    return p;
  }, [level, device, q]);

  const { data: devices } = useQuery({ queryKey: ["devices"], queryFn: () => api<Device[]>("/devices") });
  const { data: status } = useQuery({ queryKey: ["logs", "status"], queryFn: () => api<LogStatus>("/logs/status"), refetchInterval: 30_000 });

  const hits = useQuery({
    queryKey: ["logs", "hits", start, end, filterQS.toString()],
    queryFn: () => {
      const p = new URLSearchParams(filterQS);
      p.set("start", String(start));
      p.set("end", String(end));
      return api<LogHits>(`/logs/hits?${p}`);
    },
    placeholderData: (prev) => prev,
  });

  // Pages go backwards in time.
  const list = useInfiniteQuery({
    queryKey: ["logs", "list", start, end, filterQS.toString()],
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams(filterQS);
      p.set("start", String(start));
      p.set("end", String(end));
      if (pageParam) p.set("before", pageParam);
      return api<LogPage>(`/logs?${p}`);
    },
    // The next page ends just before the oldest entry shown so far.
    getNextPageParam: (last) => (last.more && last.entries.length > 0 ? last.entries[last.entries.length - 1].time : undefined),
    placeholderData: (prev) => prev,
  });
  const entries = list.data?.pages.flatMap((p) => p.entries) ?? [];

  const total = hits.data?.series.reduce((a, s) => a + s.total, 0);

  return (
    <>
      <PageHeader
        title="Logs"
        subtitle={
          status && !status.enabled ? (
            "The syslog receiver is turned off (EASYNMS_SYSLOG_LISTEN is empty)."
          ) : (
            <span>
              Syslog from your devices{total !== undefined && <> · {total.toLocaleString()} messages in range</>}
            </span>
          )
        }
        actions={
          <>
            <Checkbox label="Live" checked={live && !custom} onChange={setLive} />
            <Button variant="outline" size="sm" onClick={() => setNow(Math.floor(Date.now() / 1000))} title="Refresh">
              <RefreshCw size={14} />
            </Button>
          </>
        }
      />
      {status && status.store_ok === false && (
        <div className="mb-4 rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">
          Log store (VictoriaLogs) unreachable. Incoming messages are held in memory ({status.store?.buffered ?? 0} waiting) and written when it is back.
        </div>
      )}
      <Card className="mb-4 p-3">
        <form
          className="flex flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            set({ q: text.trim() });
          }}
        >
          <Select
            className="w-44"
            value={range}
            onChange={(e) => {
              const v = e.target.value;
              if (v === "custom") set({ range: v, from: String(start), to: String(end) });
              else set({ range: v, from: "", to: "" });
            }}
          >
            {ranges.map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
            <option value="custom">Custom range</option>
          </Select>
          {range === "custom" && (
            <>
              <Input type="datetime-local" className="w-52" value={from ? toLocalInput(from) : ""} onChange={(e) => set({ from: String(fromLocalInput(e.target.value)) })} />
              <span className="text-sm text-zinc-500">to</span>
              <Input type="datetime-local" className="w-52" value={to ? toLocalInput(to) : ""} onChange={(e) => set({ to: String(fromLocalInput(e.target.value)) })} />
            </>
          )}
          <Select className="w-44" value={level} onChange={(e) => set({ level: e.target.value })} title="Show this severity and anything more severe">
            <option value="">All severities</option>
            {severities.slice(0, 7).map((s, i) => (
              <option key={s} value={i}>
                {i === 0 ? s : `${s} and above`}
              </option>
            ))}
          </Select>
          <Select className="w-52" value={device} onChange={(e) => set({ device: e.target.value })}>
            <option value="">All sources</option>
            {(devices ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {deviceName(d)}
              </option>
            ))}
            <option value="unknown">Unknown sources</option>
          </Select>
          <Input className="min-w-48 flex-1" placeholder="Search text (message, app, hostname, source IP)" value={text} onChange={(e) => setText(e.target.value)} />
          <Button type="submit" size="sm">
            Search
          </Button>
        </form>
        {custom === false && range === "custom" && <p className="mt-2 text-xs text-red-600">Choose a start before the end.</p>}
      </Card>

      <Card className="mb-4 p-3">
        <Histogram
          data={hits.data}
          start={start}
          end={end}
          onSelect={(a, b) => set({ range: "custom", from: String(a), to: String(b) })}
        />
      </Card>

      <ErrorText error={list.error || hits.error} />
      <Card>
        {list.isLoading ? (
          <Empty>Loading...</Empty>
        ) : entries.length === 0 ? (
          <Empty>No messages match. {status?.receiver?.received === 0 && "Nothing has been received yet; see the README for pointing devices at easy-nms."}</Empty>
        ) : (
          <div className="divide-y divide-zinc-100 font-mono text-xs dark:divide-zinc-800/60">
            {entries.map((e, i) => (
              <LogRow key={`${e.time}-${i}`} e={e} />
            ))}
          </div>
        )}
        {list.hasNextPage && (
          <div className="border-t border-zinc-200 p-3 text-center dark:border-zinc-800">
            <Button variant="outline" size="sm" disabled={list.isFetchingNextPage} onClick={() => list.fetchNextPage()}>
              {list.isFetchingNextPage ? "Loading..." : "Load older"}
            </Button>
          </div>
        )}
      </Card>
    </>
  );
}

function LogRow({ e }: { e: LogEntry }) {
  const [open, setOpen] = useState(false);
  const t = new Date(e.time);
  const source = e.device_id ? e.device : e.hostname || e.host;
  return (
    <div className="px-3 py-1.5">
      <div className="flex cursor-pointer items-start gap-2" onClick={() => setOpen(!open)}>
        <span className="mt-0.5 text-zinc-400">{open ? <ChevronDown size={12} /> : <ChevronRight size={12} />}</span>
        <span className="shrink-0 whitespace-nowrap text-zinc-500" title={t.toLocaleString()}>
          {t.toLocaleDateString(undefined, { month: "short", day: "numeric" })} {t.toLocaleTimeString(undefined, { hour12: false })}
        </span>
        <span className="w-16 shrink-0">
          <SeverityBadge s={e.severity} />
        </span>
        <span className={cn("w-36 shrink-0 truncate", !e.device_id && "text-zinc-500")} title={e.host}>
          {source}
        </span>
        <span className="w-28 shrink-0 truncate text-zinc-500" title={e.app}>
          {e.app}
        </span>
        <span className={cn("min-w-0 flex-1", open ? "whitespace-pre-wrap break-all" : "truncate")}>{e.msg}</span>
      </div>
      {open && (
        <table className="mt-2 mb-1 ml-5 text-xs">
          <tbody>
            <Field k="time" v={e.time} />
            <Field k="source address" v={e.host} />
            {e.device_id > 0 && (
              <tr>
                <td className="pr-4 align-top text-zinc-500">device</td>
                <td>
                  <Link to={`/devices/${e.device_id}`} className="text-brand-600 hover:underline">
                    {e.device}
                  </Link>
                </td>
              </tr>
            )}
            <Field k="severity" v={`${e.severity} (${e.level})`} />
            <Field k="hostname" v={e.hostname} />
            <Field k="app" v={e.app} />
            {Object.entries(e.fields)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, v]) => (
                <Field key={k} k={k} v={v} />
              ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Field({ k, v }: { k: string; v: string }) {
  if (!v) return null;
  return (
    <tr>
      <td className="pr-4 align-top text-zinc-500">{k}</td>
      <td className="break-all whitespace-pre-wrap">{v}</td>
    </tr>
  );
}

// Histogram shows message counts per time bucket, stacked by severity. Clicking a bar narrows
// the range to that bucket.
function Histogram({ data, start, end, onSelect }: { data?: LogHits; start: number; end: number; onSelect: (from: number, to: number) => void }) {
  const buckets = useMemo(() => {
    const m = new Map<number, Record<string, number>>();
    for (const s of data?.series ?? []) {
      for (const [ts, n] of s.points) {
        if (!n) continue;
        const b = m.get(ts) ?? {};
        b[s.value] = (b[s.value] ?? 0) + n;
        m.set(ts, b);
      }
    }
    return m;
  }, [data]);
  if (!data) return <div className="h-24" />;
  const step = data.step || 60;
  const maxTotal = Math.max(1, ...[...buckets.values()].map((b) => Object.values(b).reduce((a, n) => a + n, 0)));
  const W = 1000;
  const H = 80;
  const span = Math.max(1, end - start);
  const x = (ts: number) => ((ts - start) / span) * W;
  const bw = Math.max(1, (step / span) * W - 1);
  const present = severities.filter((s) => data.series.some((x) => x.value === s && x.total > 0));
  return (
    <div>
      <svg viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" className="h-24 w-full">
        {[...buckets.entries()].map(([ts, b]) => {
          let y = H;
          const total = Object.values(b).reduce((a, n) => a + n, 0);
          return (
            <g key={ts} className="cursor-pointer" onClick={() => onSelect(ts, ts + step)}>
              <title>{`${new Date(ts * 1000).toLocaleString()}: ${total} messages`}</title>
              <rect x={x(ts)} y={0} width={bw} height={H} fill="transparent" />
              {severities.map((s) => {
                const n = b[s] ?? 0;
                if (!n) return null;
                const h = (n / maxTotal) * H;
                y -= h;
                return <rect key={s} x={x(ts)} y={y} width={bw} height={h} fill={severityColor[s]} />;
              })}
            </g>
          );
        })}
      </svg>
      <div className="mt-1 flex flex-wrap items-center justify-between gap-2 text-xs text-zinc-500">
        <span>{new Date(start * 1000).toLocaleString()}</span>
        <span className="flex flex-wrap gap-3">
          {present.map((s) => (
            <span key={s} className="flex items-center gap-1">
              <span className="inline-block h-2 w-2 rounded-sm" style={{ background: severityColor[s] }} />
              {s}
            </span>
          ))}
        </span>
        <span>{new Date(end * 1000).toLocaleString()}</span>
      </div>
    </div>
  );
}

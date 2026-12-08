import { useEffect, useRef } from "react";
import uPlot from "uplot";
import type { Series } from "@/lib/api";

const palette = ["#0d9488", "#6366f1", "#f59e0b", "#ef4444", "#8b5cf6", "#10b981", "#ec4899", "#0ea5e9"];

export interface ChartSeries {
  label: string;
  series: Series;
  negate?: boolean;
}

// Chart draws one or more series on a shared time axis with uPlot.
export function Chart({ data, format, height = 220, from, to }: { data: ChartSeries[]; format: (v: number) => string; height?: number; from?: number; to?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    // Merge timestamps of all series.
    const tsSet = new Set<number>();
    data.forEach((d) => d.series.points.forEach((p) => tsSet.add(p[0])));
    const ts = [...tsSet].sort((a, b) => a - b);
    const idx = new Map(ts.map((t, i) => [t, i]));
    const cols: (number | null)[][] = data.map((d) => {
      const arr: (number | null)[] = new Array(ts.length).fill(null);
      d.series.points.forEach(([t, v]) => (arr[idx.get(t)!] = d.negate ? -v : v));
      return arr;
    });
    const dark = document.documentElement.classList.contains("dark");
    const axis = { stroke: dark ? "#a1a1aa" : "#52525b", grid: { stroke: dark ? "#27272a" : "#f4f4f5" }, ticks: { stroke: dark ? "#3f3f46" : "#e4e4e7" } };
    const opts: uPlot.Options = {
      width: el.clientWidth,
      height,
      cursor: { drag: { x: true, y: false } },
      scales: { x: { time: true, ...(from && to ? { range: (): uPlot.Range.MinMax => [from, to] } : {}) } },
      axes: [axis, { ...axis, size: 70, values: (_u, vals) => vals.map((v) => format(Math.abs(v))) }],
      series: [
        {},
        ...data.map((d, i) => ({
          label: d.label,
          stroke: palette[i % palette.length],
          fill: palette[i % palette.length] + "22",
          width: 1.5,
          value: (_u: uPlot, v: number | null) => (v == null ? "-" : format(Math.abs(v))),
        })),
      ],
    };
    const u = new uPlot(opts, [ts, ...cols] as uPlot.AlignedData, el);
    const ro = new ResizeObserver(() => u.setSize({ width: el.clientWidth, height }));
    ro.observe(el);
    return () => {
      ro.disconnect();
      u.destroy();
    };
  }, [data, format, height, from, to]);
  const empty = data.every((d) => d.series.points.length === 0);
  return (
    <div className="relative">
      <div ref={ref} />
      {empty && <div className="absolute inset-0 flex items-center justify-center text-sm text-zinc-500">No data yet for this range</div>}
    </div>
  );
}

export const ranges = ["1h", "6h", "24h", "7d", "30d", "1y"];

export function RangePicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="inline-flex overflow-hidden rounded-md border border-zinc-300 dark:border-zinc-700">
      {ranges.map((r) => (
        <button
          key={r}
          onClick={() => onChange(r)}
          className={`cursor-pointer px-2.5 py-1 text-xs ${value === r ? "bg-brand-600 text-white" : "hover:bg-zinc-100 dark:hover:bg-zinc-800"}`}
        >
          {r}
        </button>
      ))}
    </div>
  );
}

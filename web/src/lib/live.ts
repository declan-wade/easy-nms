import { useEffect } from "react";
import { useQueryClient } from "@tanstack/react-query";

// useLiveUpdates listens to server-sent events and refreshes affected queries.
export function useLiveUpdates(enabled: boolean) {
  const qc = useQueryClient();
  useEffect(() => {
    if (!enabled) return;
    let es: EventSource | null = null;
    let timer: number | undefined;
    let pending = new Set<string>();
    const flush = () => {
      pending.forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
      pending = new Set();
      timer = undefined;
    };
    const mark = (...keys: string[]) => {
      keys.forEach((k) => pending.add(k));
      if (!timer) timer = window.setTimeout(flush, 1000);
    };
    const connect = () => {
      es = new EventSource("/api/events/stream");
      es.addEventListener("device", () => mark("devices", "device", "dashboard"));
      es.addEventListener("alert", () => mark("alerts", "dashboard", "device"));
      es.addEventListener("event", () => mark("events", "dashboard", "device"));
      es.addEventListener("discovery", () => mark("discovery", "devices"));
      es.onerror = () => {
        es?.close();
        setTimeout(connect, 5000);
      };
    };
    connect();
    return () => {
      es?.close();
      if (timer) clearTimeout(timer);
    };
  }, [enabled, qc]);
}

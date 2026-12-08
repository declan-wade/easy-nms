import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type Event } from "@/lib/api";
import { Card, PageHeader, Select } from "@/components/ui";
import { EventList } from "./Dashboard";

export function Events() {
  const [kind, setKind] = useState("");
  const { data } = useQuery({ queryKey: ["events", kind], queryFn: () => api<Event[]>(`/events?limit=500${kind ? `&kind=${kind}` : ""}`), refetchInterval: 30_000 });
  return (
    <>
      <PageHeader
        title="Events"
        subtitle="Alert transitions, traps, discovery and device changes (kept 90 days)"
        actions={
          <Select value={kind} onChange={(e) => setKind(e.target.value)} className="w-40">
            <option value="">All kinds</option>
            <option value="alert">Alerts</option>
            <option value="trap">Traps</option>
            <option value="device">Device</option>
            <option value="discovery">Discovery</option>
          </Select>
        }
      />
      <Card>
        <EventList events={data ?? []} />
      </Card>
    </>
  );
}

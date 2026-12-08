import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, type Alert } from "@/lib/api";
import { Card, PageHeader, Tabs } from "@/components/ui";
import { AlertTable } from "./DevicePage";

export function Alerts() {
  const [tab, setTab] = useState("open");
  const { data } = useQuery({ queryKey: ["alerts", tab], queryFn: () => api<Alert[]>(`/alerts?open=${tab === "open" ? 1 : 0}`), refetchInterval: 30_000 });
  return (
    <>
      <PageHeader title="Alerts" subtitle="Rules and notification channels are under Settings" />
      <Card>
        <div className="px-4 pt-2">
          <Tabs value={tab} onChange={setTab} tabs={[{ id: "open", label: "Open" }, { id: "all", label: "History" }]} />
        </div>
        <AlertTable alerts={data ?? []} showDevice />
      </Card>
    </>
  );
}

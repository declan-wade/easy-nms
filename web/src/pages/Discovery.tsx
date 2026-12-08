import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Credential, type DiscoveryJob } from "@/lib/api";
import { useIsAdmin } from "@/lib/auth";
import { ago } from "@/lib/format";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Empty, ErrorText, Field, Input, PageHeader, Table, Textarea, THead, TR } from "@/components/ui";

export function Discovery() {
  const isAdmin = useIsAdmin();
  const qc = useQueryClient();
  const { data: jobs } = useQuery({ queryKey: ["discovery"], queryFn: () => api<DiscoveryJob[]>("/discovery"), refetchInterval: (q) => (q.state.data?.some((j) => j.status === "running") ? 2000 : 30_000) });
  const { data: creds } = useQuery({ queryKey: ["credentials"], queryFn: () => api<Credential[]>("/credentials") });
  const [cidrs, setCidrs] = useState("");
  const [port, setPort] = useState(161);
  const [picked, setPicked] = useState<number[]>([]);
  const [err, setErr] = useState<unknown>(null);
  const running = jobs?.some((j) => j.status === "running");

  return (
    <>
      <PageHeader title="Discovery" subtitle="Scan address ranges for SNMP agents. Found devices are added and polled automatically." />
      {isAdmin && (
        <Card className="mb-5">
          <CardHeader title="New scan" />
          <CardBody>
            {creds && creds.length === 0 ? (
              <p className="text-sm">
                Add a <Link to="/settings/credentials" className="text-brand-600 underline">credential set</Link> first.
              </p>
            ) : (
              <form
                className="space-y-3"
                onSubmit={async (e) => {
                  e.preventDefault();
                  setErr(null);
                  try {
                    await api("/discovery", { body: { cidrs: [cidrs], credential_ids: picked, port: Number(port) || 161 } });
                    qc.invalidateQueries({ queryKey: ["discovery"] });
                  } catch (e) {
                    setErr(e);
                  }
                }}
              >
                <Field label="Ranges" hint="CIDR ranges or single addresses, separated by commas or new lines (up to 4096 hosts)">
                  <Textarea rows={3} value={cidrs} onChange={(e) => setCidrs(e.target.value)} placeholder={"192.168.1.0/24\n10.0.10.5"} />
                </Field>
                <Field label="SNMP port" className="w-32">
                  <Input type="number" value={port} onChange={(e) => setPort(Number(e.target.value))} />
                </Field>
                <div>
                  <div className="mb-1 text-xs font-medium text-zinc-600 dark:text-zinc-400">Credential sets to try, in order (none selected means all)</div>
                  <div className="flex flex-wrap gap-4">
                    {creds?.map((c) => (
                      <Checkbox
                        key={c.id}
                        label={`${c.name} (${c.version})`}
                        checked={picked.includes(c.id)}
                        onChange={(v) => setPicked(v ? [...picked, c.id] : picked.filter((x) => x !== c.id))}
                      />
                    ))}
                  </div>
                </div>
                <ErrorText error={err} />
                <Button disabled={running || !cidrs.trim()}>{running ? "Scan running..." : "Start scan"}</Button>
              </form>
            )}
          </CardBody>
        </Card>
      )}
      <Card>
        <CardHeader title="Recent scans" />
        {!jobs?.length ? (
          <Empty>No scans yet.</Empty>
        ) : (
          <Table>
            <THead>
              <tr>
                <th>Ranges</th>
                <th>Status</th>
                <th>Progress</th>
                <th>Found</th>
                <th>Started</th>
              </tr>
            </THead>
            <tbody>
              {jobs.map((j) => (
                <TR key={j.id}>
                  <td className="font-mono text-xs">{j.cidrs.join(", ")}</td>
                  <td>
                    <Badge tone={j.status === "running" ? "blue" : j.status === "done" ? "green" : "red"}>{j.status}</Badge>
                    {j.error && <div className="text-xs text-red-600">{j.error}</div>}
                  </td>
                  <td className="w-48">
                    <div className="h-1.5 rounded bg-zinc-200 dark:bg-zinc-800">
                      <div className="h-1.5 rounded bg-brand-600" style={{ width: `${j.total ? (j.scanned / j.total) * 100 : 0}%` }} />
                    </div>
                    <div className="mt-0.5 text-xs text-zinc-500">
                      {j.scanned} / {j.total}
                    </div>
                  </td>
                  <td>{j.found}</td>
                  <td className="text-xs text-zinc-500">{ago(j.started_at)}</td>
                </TR>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </>
  );
}

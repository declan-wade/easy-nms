import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { api, deviceName, type Credential, type Device } from "@/lib/api";
import { useIsAdmin } from "@/lib/auth";
import { ago, duration } from "@/lib/format";
import { Badge, Button, Card, Checkbox, Dialog, Empty, ErrorText, Field, Input, PageHeader, Select, StatusDot, Table, THead, TR } from "@/components/ui";

export function Devices() {
  const isAdmin = useIsAdmin();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = useState(params.get("q") ?? "");
  const [adding, setAdding] = useState(params.get("add") === "1");
  const { data: devices } = useQuery({ queryKey: ["devices"], queryFn: () => api<Device[]>("/devices"), refetchInterval: 30_000 });
  useEffect(() => setQ(params.get("q") ?? ""), [params]);

  const filtered = useMemo(() => {
    const s = q.trim().toLowerCase();
    if (!s) return devices ?? [];
    return (devices ?? []).filter((d) =>
      [d.name, d.sys_name, d.host, d.sys_descr, d.profile, d.sys_location, ...d.tags].some((x) => x?.toLowerCase().includes(s)),
    );
  }, [devices, q]);

  return (
    <>
      <PageHeader
        title="Devices"
        subtitle={devices ? `${devices.length} devices` : undefined}
        actions={
          <>
            <Input placeholder="Filter by name, IP, tag..." value={q} onChange={(e) => setQ(e.target.value)} className="w-64" />
            {isAdmin && (
              <Button onClick={() => setAdding(true)}>
                <Plus size={16} /> Add device
              </Button>
            )}
          </>
        }
      />
      <Card>
        {filtered.length === 0 ? (
          <Empty>{devices?.length ? "No devices match the filter." : "No devices yet."}</Empty>
        ) : (
          <Table>
            <THead>
              <tr>
                <th>Device</th>
                <th>Host</th>
                <th className="hidden lg:table-cell">Profile</th>
                <th className="hidden md:table-cell">Uptime</th>
                <th className="hidden md:table-cell">Ping</th>
                <th>Last poll</th>
              </tr>
            </THead>
            <tbody>
              {filtered.map((d) => (
                <TR key={d.id} className={d.disabled ? "opacity-50" : ""}>
                  <td>
                    <div className="flex items-center gap-2">
                      <StatusDot status={d.disabled ? "unknown" : d.status} />
                      <Link to={`/devices/${d.id}`} className="font-medium hover:underline">
                        {deviceName(d)}
                      </Link>
                      {d.tags.map((t) => (
                        <Badge key={t}>{t}</Badge>
                      ))}
                    </div>
                    {d.last_error && <div className="ml-4.5 text-xs text-red-600">{d.last_error}</div>}
                  </td>
                  <td className="font-mono text-xs">{d.host}</td>
                  <td className="hidden text-xs text-zinc-500 lg:table-cell">{d.profile || "-"}</td>
                  <td className="hidden md:table-cell">{duration(d.uptime_s)}</td>
                  <td className="hidden tabular-nums md:table-cell">{d.ping_ms >= 0 ? `${d.ping_ms.toFixed(1)} ms` : "-"}</td>
                  <td className="text-xs text-zinc-500">{d.disabled ? "disabled" : ago(d.last_poll_at)}</td>
                </TR>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
      <DeviceDialog
        open={adding}
        onClose={() => {
          setAdding(false);
          if (params.get("add")) setParams({});
        }}
      />
    </>
  );
}

export function DeviceDialog({ open, onClose, device }: { open: boolean; onClose: () => void; device?: Device }) {
  const qc = useQueryClient();
  const { data: creds } = useQuery({ queryKey: ["credentials"], queryFn: () => api<Credential[]>("/credentials"), enabled: open });
  const [form, setForm] = useState({ host: "", port: 161, name: "", credential_id: "", tags: "", poll_interval_s: 0, disabled: false });
  const [err, setErr] = useState<unknown>(null);
  const [warn, setWarn] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!open) return;
    setErr(null);
    setWarn("");
    setForm(
      device
        ? {
            host: device.host,
            port: device.port,
            name: device.name,
            credential_id: device.credential_id ? String(device.credential_id) : "",
            tags: device.tags.join(", "),
            poll_interval_s: device.poll_interval_s,
            disabled: device.disabled,
          }
        : { host: "", port: 161, name: "", credential_id: "", tags: "", poll_interval_s: 0, disabled: false },
    );
  }, [open, device]);
  const set = (k: string, v: any) => setForm((f) => ({ ...f, [k]: v }));

  return (
    <Dialog open={open} onClose={onClose} title={device ? "Edit device" : "Add device"}>
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr(null);
          const body = {
            host: form.host,
            port: Number(form.port) || 161,
            name: form.name,
            credential_id: form.credential_id ? Number(form.credential_id) : null,
            tags: form.tags.split(",").map((t) => t.trim()).filter(Boolean),
            poll_interval_s: Number(form.poll_interval_s) || 0,
            disabled: form.disabled,
          };
          try {
            if (device) {
              await api(`/devices/${device.id}`, { method: "PUT", body });
              onClose();
            } else {
              const r = await api<{ warning: string }>("/devices", { body });
              if (r.warning) setWarn(r.warning);
              else onClose();
            }
            qc.invalidateQueries({ queryKey: ["devices"] });
            qc.invalidateQueries({ queryKey: ["device"] });
          } catch (e) {
            setErr(e);
          } finally {
            setBusy(false);
          }
        }}
      >
        <div className="grid grid-cols-3 gap-3">
          <Field label="IP address or hostname" className="col-span-2">
            <Input value={form.host} onChange={(e) => set("host", e.target.value)} required autoFocus />
          </Field>
          <Field label="SNMP port">
            <Input type="number" value={form.port} onChange={(e) => set("port", e.target.value)} />
          </Field>
        </div>
        <Field label="Display name" hint="Leave empty to use sysName">
          <Input value={form.name} onChange={(e) => set("name", e.target.value)} />
        </Field>
        <Field label="Credential set" hint={!device ? "Automatic tries every credential set in order and keeps the first that answers" : undefined}>
          <Select value={form.credential_id} onChange={(e) => set("credential_id", e.target.value)}>
            <option value="">{device ? "None" : "Automatic"}</option>
            {creds?.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name} ({c.version})
              </option>
            ))}
          </Select>
        </Field>
        <Field label="Tags" hint="Comma separated">
          <Input value={form.tags} onChange={(e) => set("tags", e.target.value)} />
        </Field>
        <Field label="Poll interval (seconds)" hint="0 uses the default">
          <Input type="number" value={form.poll_interval_s} onChange={(e) => set("poll_interval_s", e.target.value)} />
        </Field>
        {device && <Checkbox label="Disabled (stop polling)" checked={form.disabled} onChange={(v) => set("disabled", v)} />}
        <ErrorText error={err} />
        {warn && <p className="rounded-md bg-amber-50 px-3 py-2 text-sm text-amber-800 dark:bg-amber-950/50 dark:text-amber-300">{warn}</p>}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {warn ? "Close" : "Cancel"}
          </Button>
          {!warn && <Button disabled={busy}>{busy ? (device ? "Saving..." : "Probing...") : "Save"}</Button>}
        </div>
      </form>
    </Dialog>
  );
}

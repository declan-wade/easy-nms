import { useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Pencil, Trash2, Send, Plug } from "lucide-react";
import { api, type Channel, type Credential, type Device, type Rule, type User } from "@/lib/api";
import { useAuth, useIsAdmin } from "@/lib/auth";
import { ago, dateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, Dialog, Empty, ErrorText, Field, Input, PageHeader, Select, Table, Textarea, THead, TR, severityTone } from "@/components/ui";

const sections = [
  { to: "credentials", label: "SNMP credentials", admin: true },
  { to: "rules", label: "Alert rules", admin: false },
  { to: "notifications", label: "Notifications", admin: true },
  { to: "profiles", label: "Device profiles", admin: false },
  { to: "users", label: "Users", admin: true },
  { to: "tokens", label: "API tokens", admin: false },
  { to: "config", label: "Import / export", admin: true },
  { to: "audit", label: "Audit log", admin: true },
  { to: "account", label: "My account", admin: false },
];

export function Settings() {
  const isAdmin = useIsAdmin();
  const visible = sections.filter((s) => isAdmin || !s.admin);
  return (
    <>
      <PageHeader title="Settings" />
      <div className="flex flex-col gap-5 md:flex-row">
        <nav className="flex shrink-0 flex-row flex-wrap gap-1 md:w-48 md:flex-col">
          {visible.map((s) => (
            <NavLink
              key={s.to}
              to={`/settings/${s.to}`}
              className={({ isActive }) =>
                cn("rounded-md px-3 py-1.5 text-sm", isActive ? "bg-brand-50 font-medium text-brand-700 dark:bg-brand-700/20 dark:text-brand-500" : "text-zinc-600 hover:bg-zinc-100 dark:text-zinc-400 dark:hover:bg-zinc-800")
              }
            >
              {s.label}
            </NavLink>
          ))}
        </nav>
        <div className="min-w-0 flex-1">
          <Routes>
            <Route path="credentials" element={<Credentials />} />
            <Route path="rules" element={<Rules />} />
            <Route path="notifications" element={<Channels />} />
            <Route path="profiles" element={<Profiles />} />
            <Route path="users" element={<Users />} />
            <Route path="tokens" element={<Tokens />} />
            <Route path="config" element={<ConfigIO />} />
            <Route path="audit" element={<Audit />} />
            <Route path="account" element={<Account />} />
            <Route path="*" element={<Navigate to={isAdmin ? "/settings/credentials" : "/settings/rules"} replace />} />
          </Routes>
        </div>
      </div>
    </>
  );
}

// ---------------- credentials ----------------

const emptyCred = { name: "", version: "v3", community: "", v3_user: "", sec_level: "authPriv", auth_proto: "SHA256", auth_pass: "", priv_proto: "AES", priv_pass: "", context: "", sort_order: 0 };

function Credentials() {
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["credentials"], queryFn: () => api<Credential[]>("/credentials") });
  const [edit, setEdit] = useState<Credential | null | "new">(null);
  return (
    <Card>
      <CardHeader
        title="SNMP credential sets"
        actions={
          <Button size="sm" onClick={() => setEdit("new")}>
            <Plus size={14} /> Add
          </Button>
        }
      >
        <p className="text-xs text-zinc-500">Tried in order (lowest first) when adding or discovering devices. Secrets are encrypted and never shown again.</p>
      </CardHeader>
      {!data?.length ? (
        <Empty>No credential sets yet.</Empty>
      ) : (
        <Table>
          <THead>
            <tr>
              <th>Order</th>
              <th>Name</th>
              <th>Version</th>
              <th>Details</th>
              <th />
            </tr>
          </THead>
          <tbody>
            {data.map((c) => (
              <TR key={c.id}>
                <td>{c.sort_order}</td>
                <td className="font-medium">{c.name}</td>
                <td>
                  <Badge tone={c.version === "v3" ? "green" : "zinc"}>{c.version}</Badge>
                </td>
                <td className="text-xs text-zinc-500">
                  {c.version === "v2c" ? (
                    <>community {c.community_set ? "set" : "not set"}</>
                  ) : (
                    <>
                      user {c.v3_user}, {c.sec_level}
                      {c.sec_level !== "noAuthNoPriv" && <>, {c.auth_proto}</>}
                      {c.sec_level === "authPriv" && <>/{c.priv_proto}</>}
                      {(c.auth_proto === "MD5" || c.priv_proto === "DES") && <Badge tone="amber" className="ml-1">legacy</Badge>}
                    </>
                  )}
                </td>
                <td className="whitespace-nowrap text-right">
                  <Button variant="ghost" size="icon" onClick={() => setEdit(c)}>
                    <Pencil size={14} />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={async () => {
                      if (!confirm(`Delete credential set ${c.name}? Devices using it will stop being polled.`)) return;
                      await api(`/credentials/${c.id}`, { method: "DELETE" });
                      qc.invalidateQueries({ queryKey: ["credentials"] });
                    }}
                  >
                    <Trash2 size={14} />
                  </Button>
                </td>
              </TR>
            ))}
          </tbody>
        </Table>
      )}
      <CredentialDialog cred={edit} onClose={() => setEdit(null)} />
    </Card>
  );
}

function CredentialDialog({ cred, onClose }: { cred: Credential | null | "new"; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: meta } = useQuery({ queryKey: ["meta"], queryFn: () => api<any>("/meta") });
  const [f, setF] = useState<any>(emptyCred);
  const [err, setErr] = useState<unknown>(null);
  const [testHost, setTestHost] = useState("");
  const [test, setTest] = useState<any>(null);
  const existing = cred && cred !== "new" ? cred : null;
  useEffect(() => {
    if (!cred) return;
    setErr(null);
    setTest(null);
    setF(existing ? { ...emptyCred, ...existing, community: "", auth_pass: "", priv_pass: "" } : emptyCred);
  }, [cred]);
  const set = (k: string, v: any) => setF((x: any) => ({ ...x, [k]: v }));
  const body = () => {
    const b: any = { name: f.name, version: f.version, v3_user: f.v3_user, sec_level: f.sec_level, auth_proto: f.auth_proto, priv_proto: f.priv_proto, context: f.context, sort_order: Number(f.sort_order) || 0 };
    // Only send secrets that were typed, so existing ones are kept.
    if (f.community) b.community = f.community;
    if (f.auth_pass) b.auth_pass = f.auth_pass;
    if (f.priv_pass) b.priv_pass = f.priv_pass;
    return b;
  };
  const keep = (set: boolean | undefined) => (existing && set ? "Leave empty to keep the current value" : undefined);
  return (
    <Dialog open={!!cred} onClose={onClose} title={existing ? `Edit ${existing.name}` : "Add credential set"}>
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          setErr(null);
          try {
            await api(existing ? `/credentials/${existing.id}` : "/credentials", { method: existing ? "PUT" : "POST", body: body() });
            qc.invalidateQueries({ queryKey: ["credentials"] });
            onClose();
          } catch (e) {
            setErr(e);
          }
        }}
      >
        <div className="grid grid-cols-3 gap-3">
          <Field label="Name" className="col-span-2">
            <Input value={f.name} onChange={(e) => set("name", e.target.value)} required />
          </Field>
          <Field label="Order">
            <Input type="number" value={f.sort_order} onChange={(e) => set("sort_order", e.target.value)} />
          </Field>
        </div>
        <Field label="Version">
          <Select value={f.version} onChange={(e) => set("version", e.target.value)}>
            <option value="v3">SNMP v3</option>
            <option value="v2c">SNMP v2c</option>
          </Select>
        </Field>
        {f.version === "v2c" ? (
          <Field label="Community" hint={keep(existing?.community_set)}>
            <Input type="password" value={f.community} onChange={(e) => set("community", e.target.value)} autoComplete="off" />
          </Field>
        ) : (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="User name">
                <Input value={f.v3_user} onChange={(e) => set("v3_user", e.target.value)} />
              </Field>
              <Field label="Security level">
                <Select value={f.sec_level} onChange={(e) => set("sec_level", e.target.value)}>
                  <option value="authPriv">authPriv</option>
                  <option value="authNoPriv">authNoPriv</option>
                  <option value="noAuthNoPriv">noAuthNoPriv</option>
                </Select>
              </Field>
            </div>
            {f.sec_level !== "noAuthNoPriv" && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Auth protocol">
                  <Select value={f.auth_proto} onChange={(e) => set("auth_proto", e.target.value)}>
                    {(meta?.auth_protocols ?? []).map((p: string) => (
                      <option key={p} value={p}>
                        {p}
                        {p === "MD5" ? " (legacy)" : ""}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Auth passphrase" hint={keep(existing?.auth_pass_set)}>
                  <Input type="password" value={f.auth_pass} onChange={(e) => set("auth_pass", e.target.value)} autoComplete="off" />
                </Field>
              </div>
            )}
            {f.sec_level === "authPriv" && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Privacy protocol" hint="AES192/AES256 are Blumenthal; the C variants are Reeder (Cisco)">
                  <Select value={f.priv_proto} onChange={(e) => set("priv_proto", e.target.value)}>
                    {(meta?.priv_protocols ?? []).map((p: string) => (
                      <option key={p} value={p}>
                        {p === "AES" ? "AES (128)" : p}
                        {p === "DES" ? " (legacy)" : ""}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Privacy passphrase" hint={keep(existing?.priv_pass_set)}>
                  <Input type="password" value={f.priv_pass} onChange={(e) => set("priv_pass", e.target.value)} autoComplete="off" />
                </Field>
              </div>
            )}
            <Field label="Context name (optional)">
              <Input value={f.context} onChange={(e) => set("context", e.target.value)} />
            </Field>
          </>
        )}
        <div className="rounded-md border border-dashed border-zinc-300 p-3 dark:border-zinc-700">
          <div className="flex gap-2">
            <Input placeholder="Test against host" value={testHost} onChange={(e) => setTestHost(e.target.value)} />
            <Button
              type="button"
              variant="outline"
              disabled={!testHost}
              onClick={async () => {
                setTest({ busy: true });
                try {
                  setTest(await api("/credentials/test", { body: { host: testHost, credential_id: existing?.id ?? null, credential: body() } }));
                } catch (e: any) {
                  setTest({ ok: false, error: e.message });
                }
              }}
            >
              <Plug size={14} /> Test
            </Button>
          </div>
          {test && !test.busy && (
            <p className={cn("mt-2 text-xs", test.ok ? "text-emerald-600" : "text-red-600")}>
              {test.ok ? `OK in ${test.ms} ms: ${test.sys_name} - ${test.sys_descr}` : test.error}
            </p>
          )}
          {test?.busy && <p className="mt-2 text-xs text-zinc-500">Testing...</p>}
        </div>
        <ErrorText error={err} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button>Save</Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------- rules ----------------

const commonMetrics = [
  "cpu_percent",
  "mem_used_percent",
  "storage_used_percent",
  "ping_ms",
  "if_in_util_percent",
  "if_out_util_percent",
  "if_in_errors_per_sec",
  "if_out_errors_per_sec",
  "temperature_celsius",
  "disk_temperature_celsius",
  "zpool_used_percent",
  "zpool_health",
  "wifi_clients_total",
  "load1",
];

function Rules() {
  const isAdmin = useIsAdmin();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["rules"], queryFn: () => api<Rule[]>("/rules") });
  const { data: channels } = useQuery({ queryKey: ["channels"], queryFn: () => api<Channel[]>("/channels"), enabled: isAdmin });
  const [edit, setEdit] = useState<Partial<Rule> | null>(null);
  const describe = (r: Rule) =>
    r.kind === "threshold"
      ? `${r.metric} ${r.op} ${r.value}${r.for_s ? ` for ${r.for_s}s` : ""}`
      : r.kind === "trap"
        ? `trap ${r.trap_oid}`
        : r.builtin === "device_down"
          ? "3 consecutive failed polls"
          : r.builtin.replace("_", " ");
  return (
    <Card>
      <CardHeader
        title="Alert rules"
        actions={
          isAdmin && (
            <>
              <Button size="sm" variant="outline" onClick={() => setEdit({ kind: "trap", severity: "warning", enabled: true, cooldown_s: 0, channel_ids: [], scope: {} })}>
                <Plus size={14} /> Trap rule
              </Button>
              <Button size="sm" onClick={() => setEdit({ kind: "threshold", op: ">", severity: "warning", enabled: true, for_s: 300, cooldown_s: 3600, channel_ids: [], scope: {} })}>
                <Plus size={14} /> Threshold rule
              </Button>
            </>
          )
        }
      />
      <Table>
        <THead>
          <tr>
            <th>Rule</th>
            <th>Condition</th>
            <th>Severity</th>
            <th>Notify</th>
            <th />
          </tr>
        </THead>
        <tbody>
          {data?.map((r) => (
            <TR key={r.id} className={r.enabled ? "" : "opacity-50"}>
              <td className="font-medium">
                {r.name} {r.kind === "builtin" && <Badge>built-in</Badge>}
              </td>
              <td className="font-mono text-xs">{describe(r)}</td>
              <td>
                <Badge tone={severityTone(r.severity)}>{r.severity}</Badge>
              </td>
              <td className="text-xs text-zinc-500">{r.channel_ids.length ? (channels ?? []).filter((c) => r.channel_ids.includes(c.id)).map((c) => c.name).join(", ") || `${r.channel_ids.length} channel(s)` : "none"}</td>
              <td className="whitespace-nowrap text-right">
                {isAdmin && (
                  <>
                    <Button variant="ghost" size="icon" onClick={() => setEdit(r)}>
                      <Pencil size={14} />
                    </Button>
                    {r.kind !== "builtin" && (
                      <Button
                        variant="ghost"
                        size="icon"
                        onClick={async () => {
                          if (!confirm(`Delete rule ${r.name}?`)) return;
                          await api(`/rules/${r.id}`, { method: "DELETE" });
                          qc.invalidateQueries({ queryKey: ["rules"] });
                        }}
                      >
                        <Trash2 size={14} />
                      </Button>
                    )}
                  </>
                )}
              </td>
            </TR>
          ))}
        </tbody>
      </Table>
      <RuleDialog rule={edit} channels={channels ?? []} onClose={() => setEdit(null)} />
    </Card>
  );
}

function RuleDialog({ rule, channels, onClose }: { rule: Partial<Rule> | null; channels: Channel[]; onClose: () => void }) {
  const qc = useQueryClient();
  const { data: devices } = useQuery({ queryKey: ["devices"], queryFn: () => api<Device[]>("/devices"), enabled: !!rule });
  const [r, setR] = useState<any>({});
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    if (rule) {
      setR({ ...rule, scope: { ...(rule.scope ?? {}) }, tagsText: (rule.scope?.tags ?? []).join(", ") });
      setErr(null);
    }
  }, [rule]);
  const set = (k: string, v: any) => setR((x: any) => ({ ...x, [k]: v }));
  const setScope = (k: string, v: any) => setR((x: any) => ({ ...x, scope: { ...x.scope, [k]: v } }));
  if (!rule) return null;
  return (
    <Dialog open={!!rule} onClose={onClose} title={r.id ? `Edit ${r.name}` : r.kind === "trap" ? "New trap rule" : "New threshold rule"} wide>
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          setErr(null);
          const body = {
            id: r.id ?? 0,
            name: r.name ?? "",
            kind: r.kind,
            builtin: r.builtin ?? "",
            metric: r.metric ?? "",
            op: r.op ?? ">",
            value: Number(r.value) || 0,
            for_s: Number(r.for_s) || 0,
            trap_oid: r.trap_oid ?? "",
            scope: { ...r.scope, tags: r.tagsText.split(",").map((t: string) => t.trim()).filter(Boolean) },
            severity: r.severity,
            channel_ids: r.channel_ids ?? [],
            cooldown_s: Number(r.cooldown_s) || 0,
            enabled: !!r.enabled,
            created_at: 0,
          };
          try {
            await api(r.id ? `/rules/${r.id}` : "/rules", { method: r.id ? "PUT" : "POST", body });
            qc.invalidateQueries({ queryKey: ["rules"] });
            onClose();
          } catch (e) {
            setErr(e);
          }
        }}
      >
        <div className="grid grid-cols-3 gap-3">
          <Field label="Name" className="col-span-2">
            <Input value={r.name ?? ""} onChange={(e) => set("name", e.target.value)} disabled={r.kind === "builtin"} required />
          </Field>
          <Field label="Severity">
            <Select value={r.severity} onChange={(e) => set("severity", e.target.value)}>
              <option value="info">info</option>
              <option value="warning">warning</option>
              <option value="critical">critical</option>
            </Select>
          </Field>
        </div>
        {r.kind === "threshold" && (
          <div className="grid grid-cols-4 gap-3">
            <Field label="Metric" className="col-span-2" hint="Any polled metric; see the Health tab of a device for names">
              <Input list="metric-names" value={r.metric ?? ""} onChange={(e) => set("metric", e.target.value)} required />
              <datalist id="metric-names">
                {commonMetrics.map((m) => (
                  <option key={m} value={m} />
                ))}
              </datalist>
            </Field>
            <Field label="Comparison">
              <Select value={r.op} onChange={(e) => set("op", e.target.value)}>
                {[">", ">=", "<", "<=", "==", "!="].map((o) => (
                  <option key={o}>{o}</option>
                ))}
              </Select>
            </Field>
            <Field label="Value">
              <Input type="number" step="any" value={r.value ?? 0} onChange={(e) => set("value", e.target.value)} />
            </Field>
            <Field label="For (seconds)" hint="Must hold this long before firing">
              <Input type="number" value={r.for_s ?? 0} onChange={(e) => set("for_s", e.target.value)} />
            </Field>
          </div>
        )}
        {r.kind === "trap" && (
          <Field label="Trap OID (snmpTrapOID)" hint="For example 1.3.6.1.6.3.1.1.5.3 (linkDown). Trap alerts stay open until resolved by hand.">
            <Input value={r.trap_oid ?? ""} onChange={(e) => set("trap_oid", e.target.value)} required />
          </Field>
        )}
        <fieldset className="rounded-md border border-zinc-200 p-3 dark:border-zinc-800">
          <legend className="px-1 text-xs font-medium text-zinc-500">Scope (empty means all devices)</legend>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Devices">
              <select
                multiple
                className="h-24 w-full rounded-md border border-zinc-300 bg-white px-2 text-sm dark:border-zinc-700 dark:bg-zinc-950"
                value={(r.scope?.device_ids ?? []).map(String)}
                onChange={(e) => setScope("device_ids", [...e.target.selectedOptions].map((o) => Number(o.value)))}
              >
                {devices?.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name || d.sys_name || d.host}
                  </option>
                ))}
              </select>
            </Field>
            <div className="space-y-3">
              <Field label="Device tags" hint="Comma separated; any match">
                <Input value={r.tagsText ?? ""} onChange={(e) => set("tagsText", e.target.value)} />
              </Field>
              <Field label="Interface name pattern (regex)">
                <Input value={r.scope?.if_pattern ?? ""} onChange={(e) => setScope("if_pattern", e.target.value)} placeholder="^(eth|port)" />
              </Field>
            </div>
          </div>
        </fieldset>
        <div>
          <div className="mb-1 text-xs font-medium text-zinc-600 dark:text-zinc-400">Notify</div>
          <div className="flex flex-wrap gap-4">
            {channels.length === 0 && <span className="text-xs text-zinc-500">No notification channels yet.</span>}
            {channels.map((c) => (
              <Checkbox
                key={c.id}
                label={c.name}
                checked={(r.channel_ids ?? []).includes(c.id)}
                onChange={(v) => set("channel_ids", v ? [...(r.channel_ids ?? []), c.id] : (r.channel_ids ?? []).filter((x: number) => x !== c.id))}
              />
            ))}
          </div>
        </div>
        <div className="grid grid-cols-2 items-end gap-3">
          <Field label="Re-notify while firing every (seconds)" hint="0 notifies once">
            <Input type="number" value={r.cooldown_s ?? 0} onChange={(e) => set("cooldown_s", e.target.value)} />
          </Field>
          <Checkbox label="Enabled" checked={!!r.enabled} onChange={(v) => set("enabled", v)} />
        </div>
        <ErrorText error={err} />
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            Cancel
          </Button>
          <Button>Save</Button>
        </div>
      </form>
    </Dialog>
  );
}

// ---------------- channels ----------------

function Channels() {
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["channels"], queryFn: () => api<Channel[]>("/channels") });
  const [edit, setEdit] = useState<Channel | "new" | null>(null);
  const [f, setF] = useState({ name: "", url: "", enabled: true });
  const [err, setErr] = useState<unknown>(null);
  const [results, setResults] = useState<Record<number, string>>({});
  useEffect(() => {
    if (edit) {
      setF(edit === "new" ? { name: "", url: "", enabled: true } : { name: edit.name, url: "", enabled: edit.enabled });
      setErr(null);
    }
  }, [edit]);
  const existing = edit && edit !== "new" ? edit : null;
  return (
    <Card>
      <CardHeader
        title="Notification channels"
        actions={
          <Button size="sm" onClick={() => setEdit("new")}>
            <Plus size={14} /> Add
          </Button>
        }
      >
        <p className="text-xs text-zinc-500">
          Each channel is a{" "}
          <a className="underline" href="https://containrrr.dev/shoutrrr/latest/services/overview/" target="_blank" rel="noreferrer">
            Shoutrrr URL
          </a>
          , for example <code>ntfy://ntfy.sh/my-topic</code>, <code>discord://token@id</code> or <code>smtp://user:pass@host:587/?from=a@b&to=c@d</code>.
        </p>
      </CardHeader>
      {!data?.length ? (
        <Empty>No channels yet.</Empty>
      ) : (
        <Table>
          <tbody>
            {data.map((c) => (
              <TR key={c.id}>
                <td className="font-medium">{c.name}</td>
                <td>
                  <Badge>{c.service || "?"}</Badge> {!c.enabled && <Badge tone="amber">disabled</Badge>}
                </td>
                <td className="text-xs">{results[c.id]}</td>
                <td className="whitespace-nowrap text-right">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={async () => {
                      setResults((r) => ({ ...r, [c.id]: "sending..." }));
                      const res = await api<any>(`/channels/${c.id}/test`, { method: "POST" });
                      setResults((r) => ({ ...r, [c.id]: res.ok ? "sent" : res.error }));
                    }}
                  >
                    <Send size={14} /> Send test
                  </Button>
                  <Button variant="ghost" size="icon" onClick={() => setEdit(c)}>
                    <Pencil size={14} />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    onClick={async () => {
                      if (!confirm(`Delete channel ${c.name}?`)) return;
                      await api(`/channels/${c.id}`, { method: "DELETE" });
                      qc.invalidateQueries({ queryKey: ["channels"] });
                    }}
                  >
                    <Trash2 size={14} />
                  </Button>
                </td>
              </TR>
            ))}
          </tbody>
        </Table>
      )}
      <Dialog open={!!edit} onClose={() => setEdit(null)} title={existing ? `Edit ${existing.name}` : "Add channel"}>
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr(null);
            try {
              const body: any = { name: f.name, enabled: f.enabled };
              if (f.url) body.url = f.url;
              await api(existing ? `/channels/${existing.id}` : "/channels", { method: existing ? "PUT" : "POST", body });
              qc.invalidateQueries({ queryKey: ["channels"] });
              setEdit(null);
            } catch (e) {
              setErr(e);
            }
          }}
        >
          <Field label="Name">
            <Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} required />
          </Field>
          <Field label="Shoutrrr URL" hint={existing ? "Leave empty to keep the current URL" : undefined}>
            <Input type="password" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} autoComplete="off" />
          </Field>
          <Checkbox label="Enabled" checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} />
          <ErrorText error={err} />
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setEdit(null)}>
              Cancel
            </Button>
            <Button>Save</Button>
          </div>
        </form>
      </Dialog>
    </Card>
  );
}

// ---------------- profiles ----------------

function Profiles() {
  const { data } = useQuery({ queryKey: ["profiles"], queryFn: () => api<any[]>("/profiles") });
  const [open, setOpen] = useState<string | null>(null);
  const { data: detail } = useQuery({ queryKey: ["profile", open], queryFn: () => api<any>(`/profiles/${open}`), enabled: !!open });
  return (
    <Card>
      <CardHeader title="Device profiles">
        <p className="text-xs text-zinc-500">Built-in profiles ship in the image. Drop YAML files in /data/profiles to add or override them (restart to load).</p>
      </CardHeader>
      <Table>
        <THead>
          <tr>
            <th>Name</th>
            <th>Description</th>
            <th>Extends</th>
            <th>Source</th>
          </tr>
        </THead>
        <tbody>
          {data?.map((p) => (
            <TR key={p.name}>
              <td>
                <button className="cursor-pointer font-medium hover:underline" onClick={() => setOpen(p.name)}>
                  {p.name}
                </button>
              </td>
              <td className="text-zinc-500">{p.description}</td>
              <td className="text-xs">{p.extends}</td>
              <td>
                <Badge tone={p.source === "user" ? "blue" : "zinc"}>{p.source}</Badge>
              </td>
            </TR>
          ))}
        </tbody>
      </Table>
      <Dialog open={!!open} onClose={() => setOpen(null)} title={`Profile ${open}`} wide>
        {detail && (
          <div className="space-y-3 text-sm">
            <p className="text-zinc-500">Chain: {detail.resolved.Chain.join(" -> ")}</p>
            <div>
              <h4 className="mb-1 font-medium">Scalars</h4>
              <ul className="font-mono text-xs">
                {(detail.resolved.Scalars ?? []).map((m: any) => (
                  <li key={m.name}>
                    {m.name} <span className="text-zinc-500">{m.oid}</span> {m.type === "counter" && <Badge>counter</Badge>}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h4 className="mb-1 font-medium">Tables</h4>
              <ul className="space-y-1 font-mono text-xs">
                {(detail.resolved.Tables ?? []).map((t: any) => (
                  <li key={t.name}>
                    {t.name} <span className="text-zinc-500">{t.oid}</span> {t.unverified && <Badge tone="amber">unverified</Badge>}: {t.metrics.map((m: any) => m.name).join(", ")}
                  </li>
                ))}
              </ul>
            </div>
            {detail.profile.notes && <p className="text-xs text-zinc-500">{detail.profile.notes}</p>}
          </div>
        )}
      </Dialog>
    </Card>
  );
}

// ---------------- users ----------------

function Users() {
  const qc = useQueryClient();
  const { user: me } = useAuth();
  const { data } = useQuery({ queryKey: ["users"], queryFn: () => api<User[]>("/users") });
  const [adding, setAdding] = useState(false);
  const [f, setF] = useState({ username: "", password: "", role: "viewer" });
  const [err, setErr] = useState<unknown>(null);
  return (
    <Card>
      <CardHeader
        title="Users"
        actions={
          <Button size="sm" onClick={() => setAdding(true)}>
            <Plus size={14} /> Add user
          </Button>
        }
      />
      <Table>
        <tbody>
          {data?.map((u) => (
            <TR key={u.id}>
              <td className="font-medium">{u.username}</td>
              <td>
                <Select
                  className="w-32"
                  value={u.role}
                  onChange={async (e) => {
                    try {
                      await api(`/users/${u.id}`, { method: "PUT", body: { role: e.target.value } });
                    } catch (e: any) {
                      alert(e.message);
                    }
                    qc.invalidateQueries({ queryKey: ["users"] });
                  }}
                >
                  <option value="admin">admin</option>
                  <option value="viewer">viewer</option>
                </Select>
              </td>
              <td className="text-xs text-zinc-500">{u.totp_enabled ? "TOTP on" : "TOTP off"}</td>
              <td className="whitespace-nowrap text-right">
                {u.totp_enabled && (
                  <Button size="sm" variant="ghost" onClick={async () => confirm(`Reset TOTP for ${u.username}?`) && (await api(`/users/${u.id}`, { method: "PUT", body: { reset_totp: true } }), qc.invalidateQueries({ queryKey: ["users"] }))}>
                    Reset TOTP
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    const pw = prompt(`New password for ${u.username} (at least 10 characters)`);
                    if (!pw) return;
                    try {
                      await api(`/users/${u.id}`, { method: "PUT", body: { password: pw } });
                    } catch (e: any) {
                      alert(e.message);
                    }
                  }}
                >
                  Set password
                </Button>
                {u.id !== me?.id && (
                  <Button
                    size="icon"
                    variant="ghost"
                    onClick={async () => {
                      if (!confirm(`Delete user ${u.username}?`)) return;
                      try {
                        await api(`/users/${u.id}`, { method: "DELETE" });
                      } catch (e: any) {
                        alert(e.message);
                      }
                      qc.invalidateQueries({ queryKey: ["users"] });
                    }}
                  >
                    <Trash2 size={14} />
                  </Button>
                )}
              </td>
            </TR>
          ))}
        </tbody>
      </Table>
      <Dialog open={adding} onClose={() => setAdding(false)} title="Add user">
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr(null);
            try {
              await api("/users", { body: f });
              qc.invalidateQueries({ queryKey: ["users"] });
              setAdding(false);
              setF({ username: "", password: "", role: "viewer" });
            } catch (e) {
              setErr(e);
            }
          }}
        >
          <Field label="Username">
            <Input value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })} required />
          </Field>
          <Field label="Password" hint="At least 10 characters">
            <Input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} required />
          </Field>
          <Field label="Role">
            <Select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })}>
              <option value="viewer">viewer (read only)</option>
              <option value="admin">admin</option>
            </Select>
          </Field>
          <ErrorText error={err} />
          <div className="flex justify-end">
            <Button>Create</Button>
          </div>
        </form>
      </Dialog>
    </Card>
  );
}

// ---------------- tokens ----------------

function Tokens() {
  const qc = useQueryClient();
  const isAdmin = useIsAdmin();
  const { data } = useQuery({ queryKey: ["tokens"], queryFn: () => api<any[]>("/tokens") });
  const [name, setName] = useState("");
  const [scope, setScope] = useState("read");
  const [created, setCreated] = useState("");
  const [err, setErr] = useState<unknown>(null);
  return (
    <Card>
      <CardHeader title="API tokens">
        <p className="text-xs text-zinc-500">
          Send as <code>Authorization: Bearer TOKEN</code>. For Grafana, add a Prometheus data source at <code>{location.origin}/prometheus</code> with this header.
        </p>
      </CardHeader>
      <CardBody>
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={async (e) => {
            e.preventDefault();
            setErr(null);
            try {
              const r = await api<any>("/tokens", { body: { name, scope } });
              setCreated(r.token);
              setName("");
              qc.invalidateQueries({ queryKey: ["tokens"] });
            } catch (e) {
              setErr(e);
            }
          }}
        >
          <Field label="Name" className="w-56">
            <Input value={name} onChange={(e) => setName(e.target.value)} required />
          </Field>
          <Field label="Scope" className="w-36">
            <Select value={scope} onChange={(e) => setScope(e.target.value)}>
              <option value="read">read</option>
              {isAdmin && <option value="write">read and write</option>}
            </Select>
          </Field>
          <Button>Create token</Button>
        </form>
        <ErrorText error={err} />
        {created && (
          <div className="mt-3 rounded-md bg-emerald-50 p-3 text-sm dark:bg-emerald-950/40">
            Copy this token now; it is not shown again:
            <code className="mt-1 block break-all font-mono text-xs">{created}</code>
          </div>
        )}
      </CardBody>
      <Table>
        <tbody>
          {data?.map((t) => (
            <TR key={t.id}>
              <td className="font-medium">{t.name}</td>
              <td>
                <Badge tone={t.scope === "write" ? "amber" : "zinc"}>{t.scope}</Badge>
              </td>
              <td className="text-xs text-zinc-500">created {dateTime(t.created_at)}, last used {ago(t.last_used_at)}</td>
              <td className="text-right">
                <Button
                  size="icon"
                  variant="ghost"
                  onClick={async () => {
                    if (!confirm(`Revoke token ${t.name}?`)) return;
                    await api(`/tokens/${t.id}`, { method: "DELETE" });
                    qc.invalidateQueries({ queryKey: ["tokens"] });
                  }}
                >
                  <Trash2 size={14} />
                </Button>
              </td>
            </TR>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}

// ---------------- import/export ----------------

function ConfigIO() {
  const qc = useQueryClient();
  const [pass, setPass] = useState("");
  const [yaml, setYaml] = useState("");
  const [ipass, setIpass] = useState("");
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<unknown>(null);
  return (
    <div className="space-y-5">
      <Card>
        <CardHeader title="Export" />
        <CardBody className="space-y-3">
          <p className="text-sm text-zinc-500">Downloads devices, credential sets, rules and channels as YAML. Secrets are left out unless you set a passphrase, in which case they are included encrypted with it.</p>
          <div className="flex items-end gap-2">
            <Field label="Passphrase for secrets (optional)" className="w-72">
              <Input type="password" value={pass} onChange={(e) => setPass(e.target.value)} />
            </Field>
            <Button
              onClick={async () => {
                setErr(null);
                try {
                  const text = await api<string>("/config/export", { body: { passphrase: pass }, raw: true });
                  const a = document.createElement("a");
                  a.href = URL.createObjectURL(new Blob([text], { type: "application/yaml" }));
                  a.download = `easy-nms-${new Date().toISOString().slice(0, 10)}.yaml`;
                  a.click();
                } catch (e) {
                  setErr(e);
                }
              }}
            >
              Download
            </Button>
          </div>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Import" />
        <CardBody className="space-y-3">
          <p className="text-sm text-zinc-500">Adds or updates by name (devices by host). Nothing is deleted.</p>
          <Textarea rows={10} value={yaml} onChange={(e) => setYaml(e.target.value)} placeholder="version: 1" />
          <input
            type="file"
            accept=".yaml,.yml"
            className="text-sm"
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (f) setYaml(await f.text());
            }}
          />
          <div className="flex items-end gap-2">
            <Field label="Passphrase (if the file has encrypted secrets)" className="w-72">
              <Input type="password" value={ipass} onChange={(e) => setIpass(e.target.value)} />
            </Field>
            <Button
              disabled={!yaml}
              onClick={async () => {
                setErr(null);
                setRes(null);
                try {
                  setRes(await api("/config/import", { body: { yaml, passphrase: ipass } }));
                  qc.invalidateQueries();
                } catch (e) {
                  setErr(e);
                }
              }}
            >
              Import
            </Button>
          </div>
          {res && (
            <p className="text-sm">
              Imported {res.devices} devices, {res.credentials} credential sets, {res.rules} rules, {res.channels} channels.
              {res.warnings.length > 0 && <span className="block text-amber-600">{res.warnings.join("; ")}</span>}
            </p>
          )}
        </CardBody>
      </Card>
      <ErrorText error={err} />
    </div>
  );
}

function Audit() {
  const { data } = useQuery({ queryKey: ["audit"], queryFn: () => api<any[]>("/audit") });
  return (
    <Card>
      <CardHeader title="Audit log" />
      <Table>
        <tbody>
          {data?.map((a) => (
            <TR key={a.id}>
              <td className="whitespace-nowrap text-xs text-zinc-500">{dateTime(a.ts)}</td>
              <td className="font-medium">{a.username}</td>
              <td className="font-mono text-xs">{a.action}</td>
              <td className="text-xs text-zinc-500">{a.detail}</td>
            </TR>
          ))}
        </tbody>
      </Table>
    </Card>
  );
}

// ---------------- account ----------------

function Account() {
  const { user, refresh } = useAuth();
  const [cur, setCur] = useState("");
  const [nw, setNw] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const [enrol, setEnrol] = useState<{ secret: string; url: string } | null>(null);
  const [code, setCode] = useState("");
  const [totpPw, setTotpPw] = useState("");
  return (
    <div className="space-y-5">
      <Card>
        <CardHeader title="Change password" />
        <CardBody>
          <form
            className="max-w-sm space-y-3"
            onSubmit={async (e) => {
              e.preventDefault();
              setErr(null);
              setMsg("");
              try {
                await api("/me/password", { body: { current: cur, new: nw } });
                setMsg("Password changed. Other sessions were signed out.");
                setCur("");
                setNw("");
                refresh();
              } catch (e) {
                setErr(e);
              }
            }}
          >
            <Field label="Current password">
              <Input type="password" value={cur} onChange={(e) => setCur(e.target.value)} autoComplete="current-password" />
            </Field>
            <Field label="New password" hint="At least 10 characters">
              <Input type="password" value={nw} onChange={(e) => setNw(e.target.value)} autoComplete="new-password" />
            </Field>
            <Button>Change password</Button>
          </form>
        </CardBody>
      </Card>
      <Card>
        <CardHeader title="Two-factor authentication (TOTP)" />
        <CardBody className="space-y-3 text-sm">
          {user?.totp_enabled ? (
            <>
              <p>TOTP is on for your account.</p>
              <Field label="Current password" hint="Required to turn TOTP off">
                <Input className="max-w-sm" type="password" value={totpPw} onChange={(e) => setTotpPw(e.target.value)} autoComplete="current-password" />
              </Field>
              <Button
                variant="outline"
                onClick={async () => {
                  if (!confirm("Turn off TOTP?")) return;
                  setErr(null);
                  try {
                    await api("/me/totp", { method: "DELETE", body: { password: totpPw } });
                    setTotpPw("");
                    refresh();
                  } catch (e) {
                    setErr(e);
                  }
                }}
              >
                Turn off
              </Button>
            </>
          ) : enrol ? (
            <>
              <p>Add this key to your authenticator app, then enter the 6-digit code it shows.</p>
              <code className="block break-all rounded bg-zinc-100 p-2 font-mono text-xs dark:bg-zinc-800">{enrol.secret}</code>
              <a className="block break-all text-xs text-brand-600 underline" href={enrol.url}>
                {enrol.url}
              </a>
              <div className="flex max-w-xs gap-2">
                <Input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" placeholder="123456" />
                <Button
                  onClick={async () => {
                    setErr(null);
                    try {
                      await api("/me/totp/confirm", { body: { code } });
                      setEnrol(null);
                      refresh();
                    } catch (e) {
                      setErr(e);
                    }
                  }}
                >
                  Confirm
                </Button>
              </div>
            </>
          ) : (
            <>
              <Field label="Current password" hint="Required to set up TOTP">
                <Input className="max-w-sm" type="password" value={totpPw} onChange={(e) => setTotpPw(e.target.value)} autoComplete="current-password" />
              </Field>
              <Button
                variant="outline"
                onClick={async () => {
                  setErr(null);
                  try {
                    setEnrol(await api("/me/totp", { method: "POST", body: { password: totpPw } }));
                    setTotpPw("");
                  } catch (e) {
                    setErr(e);
                  }
                }}
              >
                Set up TOTP
              </Button>
            </>
          )}
        </CardBody>
      </Card>
      {msg && <p className="text-sm text-emerald-600">{msg}</p>}
      <ErrorText error={err} />
    </div>
  );
}

// Small fetch wrapper: JSON in and out, session cookie, CSRF header on writes.

let csrf = "";
export function setCsrf(t: string) {
  csrf = t;
}

export class ApiError extends Error {
  status: number;
  body: any;
  constructor(status: number, message: string, body: any) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; raw?: boolean } = {}): Promise<T> {
  const method = opts.method ?? (opts.body !== undefined ? "POST" : "GET");
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  const res = await fetch("/api" + path, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    credentials: "same-origin",
  });
  if (opts.raw && res.ok) return (await res.text()) as T;
  let body: any = null;
  const text = await res.text();
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/auth/") && !path.startsWith("/setup")) {
      window.dispatchEvent(new Event("easynms:unauthorized"));
    }
    throw new ApiError(res.status, body?.error ?? res.statusText, body);
  }
  return body as T;
}

// ---------- types ----------

export interface User {
  id: number;
  username: string;
  role: "admin" | "viewer";
  totp_enabled: boolean;
  created_at: number;
}

export interface Device {
  id: number;
  host: string;
  port: number;
  name: string;
  sys_name: string;
  sys_descr: string;
  sys_object_id: string;
  sys_location: string;
  sys_contact: string;
  serial: string;
  profile: string;
  credential_id: number | null;
  tags: string[];
  poll_interval_s: number;
  disabled: boolean;
  status: "up" | "down" | "unknown";
  last_poll_at: number;
  last_poll_ms: number;
  last_error: string;
  uptime_s: number;
  ping_ms: number;
  engine_id: string;
  last_inventory_at: number;
}

export function deviceName(d: Pick<Device, "name" | "sys_name" | "host">) {
  return d.name || d.sys_name || d.host;
}

export interface Iface {
  id: number;
  device_id: number;
  if_index: number;
  name: string;
  descr: string;
  alias: string;
  if_type: number;
  speed_bps: number;
  mac: string;
  admin_status: number;
  oper_status: number;
  in_bps: number;
  out_bps: number;
  in_errors_ps: number;
  out_errors_ps: number;
  removed: boolean;
  updated_at: number;
}

export interface Latest {
  metric: string;
  labels: string;
  value: number;
  unit: string;
  updated_at: number;
}

export interface Alert {
  id: number;
  rule_id: number;
  device_id: number;
  subject: string;
  state: "firing" | "acknowledged" | "resolved";
  value: number;
  message: string;
  started_at: number;
  resolved_at: number;
  acked_by: string;
  rule_name: string;
  severity: "info" | "warning" | "critical";
  device_name: string;
}

export interface Event {
  id: number;
  ts: number;
  device_id: number | null;
  kind: string;
  severity: string;
  message: string;
  data: string;
}

export interface Credential {
  id: number;
  name: string;
  version: "v2c" | "v3";
  v3_user: string;
  sec_level: string;
  auth_proto: string;
  priv_proto: string;
  context: string;
  sort_order: number;
  community_set: boolean;
  auth_pass_set: boolean;
  priv_pass_set: boolean;
}

export interface Scope {
  device_ids?: number[];
  tags?: string[];
  if_pattern?: string;
  labels?: Record<string, string>;
}

export interface Rule {
  id: number;
  name: string;
  kind: "builtin" | "threshold" | "trap";
  builtin: string;
  metric: string;
  op: string;
  value: number;
  for_s: number;
  trap_oid: string;
  scope: Scope;
  severity: "info" | "warning" | "critical";
  channel_ids: number[];
  cooldown_s: number;
  enabled: boolean;
}

export interface Channel {
  id: number;
  name: string;
  enabled: boolean;
  service: string;
}

export interface Series {
  labels: Record<string, string>;
  points: [number, number][];
}

export interface DiscoveryJob {
  id: number;
  cidrs: string[];
  status: string;
  total: number;
  scanned: number;
  found: number;
  error: string;
  started_at: number;
  finished_at: number;
}

export interface LogEntry {
  time: string; // RFC 3339
  msg: string;
  severity: string;
  level: number;
  host: string; // source address
  device_id: number; // 0 when the source is not a known device
  device: string;
  hostname: string; // hostname the sender wrote in the message
  app: string;
  fields: Record<string, string>;
}

export interface LogPage {
  entries: LogEntry[];
  limit: number;
  more: boolean;
}

export interface LogHits {
  step: number;
  series: { value: string; points: [number, number][]; total: number }[];
}

export interface LogStatus {
  enabled: boolean;
  listen: string;
  store_ok?: boolean;
  receiver?: Record<string, number>;
  store?: { healthy: boolean; written: number; buffered: number; dropped_buffer_full: number; last_error: string };
}

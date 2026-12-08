CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'viewer',
  totp_secret TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

CREATE TABLE sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE api_tokens (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scope TEXT NOT NULL DEFAULT 'read',
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE credentials (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  version TEXT NOT NULL,
  community_enc TEXT NOT NULL DEFAULT '',
  v3_user TEXT NOT NULL DEFAULT '',
  sec_level TEXT NOT NULL DEFAULT '',
  auth_proto TEXT NOT NULL DEFAULT '',
  auth_pass_enc TEXT NOT NULL DEFAULT '',
  priv_proto TEXT NOT NULL DEFAULT '',
  priv_pass_enc TEXT NOT NULL DEFAULT '',
  context TEXT NOT NULL DEFAULT '',
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE devices (
  id INTEGER PRIMARY KEY,
  host TEXT NOT NULL UNIQUE,
  port INTEGER NOT NULL DEFAULT 161,
  name TEXT NOT NULL DEFAULT '',
  sys_name TEXT NOT NULL DEFAULT '',
  sys_descr TEXT NOT NULL DEFAULT '',
  sys_object_id TEXT NOT NULL DEFAULT '',
  sys_location TEXT NOT NULL DEFAULT '',
  sys_contact TEXT NOT NULL DEFAULT '',
  serial TEXT NOT NULL DEFAULT '',
  profile TEXT NOT NULL DEFAULT '',
  credential_id INTEGER REFERENCES credentials(id) ON DELETE SET NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  poll_interval_s INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'unknown',
  last_poll_at INTEGER NOT NULL DEFAULT 0,
  last_poll_ms INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  uptime_s INTEGER NOT NULL DEFAULT 0,
  ping_ms REAL NOT NULL DEFAULT -1,
  engine_id TEXT NOT NULL DEFAULT '',
  last_inventory_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE interfaces (
  id INTEGER PRIMARY KEY,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  if_index INTEGER NOT NULL,
  name TEXT NOT NULL DEFAULT '',
  descr TEXT NOT NULL DEFAULT '',
  alias TEXT NOT NULL DEFAULT '',
  if_type INTEGER NOT NULL DEFAULT 0,
  speed_bps INTEGER NOT NULL DEFAULT 0,
  mac TEXT NOT NULL DEFAULT '',
  admin_status INTEGER NOT NULL DEFAULT 0,
  oper_status INTEGER NOT NULL DEFAULT 0,
  in_bps REAL NOT NULL DEFAULT 0,
  out_bps REAL NOT NULL DEFAULT 0,
  in_errors_ps REAL NOT NULL DEFAULT 0,
  out_errors_ps REAL NOT NULL DEFAULT 0,
  removed INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE(device_id, if_index)
);

-- Latest value of every non-interface metric, so the device page loads without a TSDB query.
CREATE TABLE latest (
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  metric TEXT NOT NULL,
  labels TEXT NOT NULL DEFAULT '',
  value REAL NOT NULL,
  unit TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (device_id, metric, labels)
);

CREATE TABLE channels (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  url_enc TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE alert_rules (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,             -- builtin | threshold | trap
  builtin TEXT NOT NULL DEFAULT '', -- device_down | interface_down | rebooted | engine_changed
  metric TEXT NOT NULL DEFAULT '',
  op TEXT NOT NULL DEFAULT '>',
  value REAL NOT NULL DEFAULT 0,
  for_s INTEGER NOT NULL DEFAULT 0,
  trap_oid TEXT NOT NULL DEFAULT '',
  scope TEXT NOT NULL DEFAULT '{}',
  severity TEXT NOT NULL DEFAULT 'warning',
  channel_ids TEXT NOT NULL DEFAULT '[]',
  cooldown_s INTEGER NOT NULL DEFAULT 3600,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL
);

CREATE TABLE alerts (
  id INTEGER PRIMARY KEY,
  rule_id INTEGER NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
  device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  subject TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL,             -- firing | acknowledged | resolved
  value REAL NOT NULL DEFAULT 0,
  message TEXT NOT NULL DEFAULT '',
  started_at INTEGER NOT NULL,
  resolved_at INTEGER NOT NULL DEFAULT 0,
  last_notified_at INTEGER NOT NULL DEFAULT 0,
  acked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX alerts_open ON alerts(state, rule_id, device_id, subject);

CREATE TABLE events (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  device_id INTEGER REFERENCES devices(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,              -- alert | trap | device | discovery
  severity TEXT NOT NULL DEFAULT 'info',
  message TEXT NOT NULL,
  data TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX events_ts ON events(ts);
CREATE INDEX events_device ON events(device_id, ts);

CREATE TABLE audit (
  id INTEGER PRIMARY KEY,
  ts INTEGER NOT NULL,
  username TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT ''
);

CREATE TABLE discovery_jobs (
  id INTEGER PRIMARY KEY,
  cidrs TEXT NOT NULL,
  credential_ids TEXT NOT NULL,
  status TEXT NOT NULL,            -- running | done | failed
  total INTEGER NOT NULL DEFAULT 0,
  scanned INTEGER NOT NULL DEFAULT 0,
  found INTEGER NOT NULL DEFAULT 0,
  error TEXT NOT NULL DEFAULT '',
  started_at INTEGER NOT NULL,
  finished_at INTEGER NOT NULL DEFAULT 0
);

INSERT INTO alert_rules (name, kind, builtin, severity, created_at) VALUES
  ('Device unreachable', 'builtin', 'device_down', 'critical', strftime('%s','now')),
  ('Interface down (admin up)', 'builtin', 'interface_down', 'warning', strftime('%s','now')),
  ('Device rebooted', 'builtin', 'rebooted', 'info', strftime('%s','now')),
  ('SNMPv3 engine ID changed', 'builtin', 'engine_changed', 'warning', strftime('%s','now'));

INSERT INTO alert_rules (name, kind, trap_oid, severity, created_at) VALUES
  ('Trap: linkDown', 'trap', '1.3.6.1.6.3.1.1.5.3', 'warning', strftime('%s','now')),
  ('Trap: coldStart', 'trap', '1.3.6.1.6.3.1.1.5.1', 'info', strftime('%s','now'));

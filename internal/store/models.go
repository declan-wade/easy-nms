package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
)

var ErrNotFound = errors.New("not found")

// ---------- credentials ----------

// Credential is an SNMP credential set. *Enc fields hold sealed secrets and are never sent to clients.
type Credential struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Version      string `json:"version"` // v2c | v3
	CommunityEnc string `json:"-"`
	V3User       string `json:"v3_user"`
	SecLevel     string `json:"sec_level"` // noAuthNoPriv | authNoPriv | authPriv
	AuthProto    string `json:"auth_proto"`
	AuthPassEnc  string `json:"-"`
	PrivProto    string `json:"priv_proto"`
	PrivPassEnc  string `json:"-"`
	Context      string `json:"context"`
	SortOrder    int    `json:"sort_order"`
	CreatedAt    int64  `json:"created_at"`
	// Write-only indicators for the UI.
	CommunitySet bool `json:"community_set"`
	AuthPassSet  bool `json:"auth_pass_set"`
	PrivPassSet  bool `json:"priv_pass_set"`
}

const credCols = `id,name,version,community_enc,v3_user,sec_level,auth_proto,auth_pass_enc,priv_proto,priv_pass_enc,context,sort_order,created_at`

func scanCred(r interface{ Scan(...any) error }) (*Credential, error) {
	c := &Credential{}
	err := r.Scan(&c.ID, &c.Name, &c.Version, &c.CommunityEnc, &c.V3User, &c.SecLevel, &c.AuthProto, &c.AuthPassEnc, &c.PrivProto, &c.PrivPassEnc, &c.Context, &c.SortOrder, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.CommunitySet = c.CommunityEnc != ""
	c.AuthPassSet = c.AuthPassEnc != ""
	c.PrivPassSet = c.PrivPassEnc != ""
	return c, nil
}

func (s *Store) ListCredentials(ctx context.Context) ([]*Credential, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+credCols+` FROM credentials ORDER BY sort_order, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Credential
	for rows.Next() {
		c, err := scanCred(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetCredential(ctx context.Context, id int64) (*Credential, error) {
	c, err := scanCred(s.DB.QueryRowContext(ctx, `SELECT `+credCols+` FROM credentials WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *Store) SaveCredential(ctx context.Context, c *Credential) error {
	if c.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO credentials(name,version,community_enc,v3_user,sec_level,auth_proto,auth_pass_enc,priv_proto,priv_pass_enc,context,sort_order,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			c.Name, c.Version, c.CommunityEnc, c.V3User, c.SecLevel, c.AuthProto, c.AuthPassEnc, c.PrivProto, c.PrivPassEnc, c.Context, c.SortOrder, now())
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE credentials SET name=?,version=?,community_enc=?,v3_user=?,sec_level=?,auth_proto=?,auth_pass_enc=?,priv_proto=?,priv_pass_enc=?,context=?,sort_order=? WHERE id=?`,
		c.Name, c.Version, c.CommunityEnc, c.V3User, c.SecLevel, c.AuthProto, c.AuthPassEnc, c.PrivProto, c.PrivPassEnc, c.Context, c.SortOrder, c.ID)
	return err
}

func (s *Store) DeleteCredential(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM credentials WHERE id=?`, id)
	return err
}

func (s *Store) CountSecrets(ctx context.Context) (int, error) {
	var n int
	err := s.DB.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM credentials) + (SELECT COUNT(*) FROM channels)`).Scan(&n)
	return n, err
}

// ---------- devices ----------

type Device struct {
	ID              int64    `json:"id"`
	Host            string   `json:"host"`
	Port            int      `json:"port"`
	Name            string   `json:"name"`
	SysName         string   `json:"sys_name"`
	SysDescr        string   `json:"sys_descr"`
	SysObjectID     string   `json:"sys_object_id"`
	SysLocation     string   `json:"sys_location"`
	SysContact      string   `json:"sys_contact"`
	Serial          string   `json:"serial"`
	Profile         string   `json:"profile"`
	CredentialID    *int64   `json:"credential_id"`
	Tags            []string `json:"tags"`
	PollIntervalS   int      `json:"poll_interval_s"`
	Disabled        bool     `json:"disabled"`
	Status          string   `json:"status"`
	LastPollAt      int64    `json:"last_poll_at"`
	LastPollMs      int64    `json:"last_poll_ms"`
	LastError       string   `json:"last_error"`
	UptimeS         int64    `json:"uptime_s"`
	PingMs          float64  `json:"ping_ms"`
	EngineID        string   `json:"engine_id"`
	LastInventoryAt int64    `json:"last_inventory_at"`
	CreatedAt       int64    `json:"created_at"`
}

// DisplayName returns the user-set name, then sysName, then host.
func (d *Device) DisplayName() string {
	if d.Name != "" {
		return d.Name
	}
	if d.SysName != "" {
		return d.SysName
	}
	return d.Host
}

const devCols = `id,host,port,name,sys_name,sys_descr,sys_object_id,sys_location,sys_contact,serial,profile,credential_id,tags,poll_interval_s,disabled,status,last_poll_at,last_poll_ms,last_error,uptime_s,ping_ms,engine_id,last_inventory_at,created_at`

func scanDev(r interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	var tags string
	var cred sql.NullInt64
	err := r.Scan(&d.ID, &d.Host, &d.Port, &d.Name, &d.SysName, &d.SysDescr, &d.SysObjectID, &d.SysLocation, &d.SysContact, &d.Serial, &d.Profile, &cred, &tags, &d.PollIntervalS, &d.Disabled, &d.Status, &d.LastPollAt, &d.LastPollMs, &d.LastError, &d.UptimeS, &d.PingMs, &d.EngineID, &d.LastInventoryAt, &d.CreatedAt)
	if err != nil {
		return nil, err
	}
	if cred.Valid {
		v := cred.Int64
		d.CredentialID = &v
	}
	_ = json.Unmarshal([]byte(tags), &d.Tags)
	if d.Tags == nil {
		d.Tags = []string{}
	}
	return d, nil
}

func (s *Store) ListDevices(ctx context.Context) ([]*Device, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+devCols+` FROM devices ORDER BY COALESCE(NULLIF(name,''), NULLIF(sys_name,''), host)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDev(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) GetDevice(ctx context.Context, id int64) (*Device, error) {
	d, err := scanDev(s.DB.QueryRowContext(ctx, `SELECT `+devCols+` FROM devices WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return d, err
}

func (s *Store) GetDeviceByHost(ctx context.Context, host string) (*Device, error) {
	d, err := scanDev(s.DB.QueryRowContext(ctx, `SELECT `+devCols+` FROM devices WHERE host=?`, host))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return d, err
}

func tagsJSON(t []string) string {
	if t == nil {
		t = []string{}
	}
	clean := make([]string, 0, len(t))
	for _, x := range t {
		if x = strings.TrimSpace(x); x != "" {
			clean = append(clean, x)
		}
	}
	b, _ := json.Marshal(clean)
	return string(b)
}

// CreateDevice inserts a device with its user-editable fields.
func (s *Store) CreateDevice(ctx context.Context, d *Device) error {
	if d.Port == 0 {
		d.Port = 161
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO devices(host,port,name,credential_id,tags,poll_interval_s,disabled,created_at) VALUES(?,?,?,?,?,?,?,?)`,
		d.Host, d.Port, d.Name, d.CredentialID, tagsJSON(d.Tags), d.PollIntervalS, d.Disabled, now())
	if err != nil {
		return err
	}
	d.ID, _ = res.LastInsertId()
	d.Status = "unknown"
	d.PingMs = -1
	return nil
}

// UpdateDeviceSettings updates user-editable fields only.
func (s *Store) UpdateDeviceSettings(ctx context.Context, d *Device) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET host=?,port=?,name=?,credential_id=?,tags=?,poll_interval_s=?,disabled=? WHERE id=?`,
		d.Host, d.Port, d.Name, d.CredentialID, tagsJSON(d.Tags), d.PollIntervalS, d.Disabled, d.ID)
	return err
}

// UpdateDeviceIdentity stores what discovery learned about the device.
func (s *Store) UpdateDeviceIdentity(ctx context.Context, d *Device) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET sys_name=?,sys_descr=?,sys_object_id=?,sys_location=?,sys_contact=?,serial=?,profile=?,credential_id=?,last_inventory_at=? WHERE id=?`,
		d.SysName, d.SysDescr, d.SysObjectID, d.SysLocation, d.SysContact, d.Serial, d.Profile, d.CredentialID, d.LastInventoryAt, d.ID)
	return err
}

// UpdateDevicePoll stores the outcome of a poll.
func (s *Store) UpdateDevicePoll(ctx context.Context, d *Device) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE devices SET status=?,last_poll_at=?,last_poll_ms=?,last_error=?,uptime_s=?,ping_ms=?,engine_id=? WHERE id=?`,
		d.Status, d.LastPollAt, d.LastPollMs, d.LastError, d.UptimeS, d.PingMs, d.EngineID, d.ID)
	return err
}

func (s *Store) DeleteDevice(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM devices WHERE id=?`, id)
	return err
}

// FindDuplicate returns another device with the same sysName and serial, if any.
func (s *Store) FindDuplicate(ctx context.Context, id int64, sysName, serial string) (*Device, error) {
	if sysName == "" || serial == "" {
		return nil, nil
	}
	d, err := scanDev(s.DB.QueryRowContext(ctx, `SELECT `+devCols+` FROM devices WHERE id<>? AND sys_name=? AND serial=? LIMIT 1`, id, sysName, serial))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return d, err
}

// ---------- interfaces ----------

type Interface struct {
	ID          int64   `json:"id"`
	DeviceID    int64   `json:"device_id"`
	IfIndex     int     `json:"if_index"`
	Name        string  `json:"name"`
	Descr       string  `json:"descr"`
	Alias       string  `json:"alias"`
	IfType      int     `json:"if_type"`
	SpeedBps    int64   `json:"speed_bps"`
	MAC         string  `json:"mac"`
	AdminStatus int     `json:"admin_status"`
	OperStatus  int     `json:"oper_status"`
	InBps       float64 `json:"in_bps"`
	OutBps      float64 `json:"out_bps"`
	InErrorsPS  float64 `json:"in_errors_ps"`
	OutErrorsPS float64 `json:"out_errors_ps"`
	Removed     bool    `json:"removed"`
	UpdatedAt   int64   `json:"updated_at"`
}

const ifCols = `id,device_id,if_index,name,descr,alias,if_type,speed_bps,mac,admin_status,oper_status,in_bps,out_bps,in_errors_ps,out_errors_ps,removed,updated_at`

func scanIf(r interface{ Scan(...any) error }) (*Interface, error) {
	i := &Interface{}
	err := r.Scan(&i.ID, &i.DeviceID, &i.IfIndex, &i.Name, &i.Descr, &i.Alias, &i.IfType, &i.SpeedBps, &i.MAC, &i.AdminStatus, &i.OperStatus, &i.InBps, &i.OutBps, &i.InErrorsPS, &i.OutErrorsPS, &i.Removed, &i.UpdatedAt)
	return i, err
}

func (s *Store) ListInterfaces(ctx context.Context, deviceID int64) ([]*Interface, error) {
	q := `SELECT ` + ifCols + ` FROM interfaces`
	var args []any
	if deviceID > 0 {
		q += ` WHERE device_id=?`
		args = append(args, deviceID)
	}
	q += ` ORDER BY device_id, if_index`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Interface
	for rows.Next() {
		i, err := scanIf(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) GetInterface(ctx context.Context, id int64) (*Interface, error) {
	i, err := scanIf(s.DB.QueryRowContext(ctx, `SELECT `+ifCols+` FROM interfaces WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return i, err
}

// SyncInterfaces upserts the inventory and marks interfaces not in the list as removed (history is kept).
func (s *Store) SyncInterfaces(ctx context.Context, deviceID int64, ifs []*Interface) (added int, err error) {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	seen := map[int]bool{}
	for _, i := range ifs {
		seen[i.IfIndex] = true
		var exists int
		_ = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM interfaces WHERE device_id=? AND if_index=?`, deviceID, i.IfIndex).Scan(&exists)
		if exists == 0 {
			added++
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO interfaces(device_id,if_index,name,descr,alias,if_type,speed_bps,mac,admin_status,oper_status,removed,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,0,?)
ON CONFLICT(device_id,if_index) DO UPDATE SET name=excluded.name,descr=excluded.descr,alias=excluded.alias,if_type=excluded.if_type,speed_bps=excluded.speed_bps,mac=excluded.mac,admin_status=excluded.admin_status,oper_status=excluded.oper_status,removed=0`,
			deviceID, i.IfIndex, i.Name, i.Descr, i.Alias, i.IfType, i.SpeedBps, i.MAC, i.AdminStatus, i.OperStatus, now())
		if err != nil {
			return 0, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT if_index FROM interfaces WHERE device_id=? AND removed=0`, deviceID)
	if err != nil {
		return 0, err
	}
	var gone []int
	for rows.Next() {
		var idx int
		rows.Scan(&idx)
		if !seen[idx] {
			gone = append(gone, idx)
		}
	}
	rows.Close()
	for _, idx := range gone {
		if _, err := tx.ExecContext(ctx, `UPDATE interfaces SET removed=1 WHERE device_id=? AND if_index=?`, deviceID, idx); err != nil {
			return 0, err
		}
	}
	return added, tx.Commit()
}

// UpdateInterfaceLatest stores the latest status and rates from a poll.
func (s *Store) UpdateInterfaceLatest(ctx context.Context, deviceID int64, ifs []*Interface) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.PrepareContext(ctx, `UPDATE interfaces SET name=CASE WHEN ?<>'' THEN ? ELSE name END, alias=?, speed_bps=CASE WHEN ?>0 THEN ? ELSE speed_bps END, admin_status=?,oper_status=?,in_bps=?,out_bps=?,in_errors_ps=?,out_errors_ps=?,updated_at=? WHERE device_id=? AND if_index=?`)
	if err != nil {
		return err
	}
	defer st.Close()
	ts := now()
	for _, i := range ifs {
		if _, err := st.ExecContext(ctx, i.Name, i.Name, i.Alias, i.SpeedBps, i.SpeedBps, i.AdminStatus, i.OperStatus, i.InBps, i.OutBps, i.InErrorsPS, i.OutErrorsPS, ts, deviceID, i.IfIndex); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ---------- latest values ----------

type Latest struct {
	Metric    string  `json:"metric"`
	Labels    string  `json:"labels"`
	Value     float64 `json:"value"`
	Unit      string  `json:"unit"`
	UpdatedAt int64   `json:"updated_at"`
}

func (s *Store) ReplaceLatest(ctx context.Context, deviceID int64, vals []Latest) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM latest WHERE device_id=?`, deviceID); err != nil {
		return err
	}
	st, err := tx.PrepareContext(ctx, `INSERT OR REPLACE INTO latest(device_id,metric,labels,value,unit,updated_at) VALUES(?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, v := range vals {
		if _, err := st.ExecContext(ctx, deviceID, v.Metric, v.Labels, v.Value, v.Unit, v.UpdatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListLatest(ctx context.Context, deviceID int64) ([]Latest, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT metric,labels,value,unit,updated_at FROM latest WHERE device_id=? ORDER BY metric,labels`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Latest{}
	for rows.Next() {
		var l Latest
		if err := rows.Scan(&l.Metric, &l.Labels, &l.Value, &l.Unit, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ---------- events and audit ----------

type Event struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	DeviceID *int64 `json:"device_id"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Data     string `json:"data"`
}

func (s *Store) AddEvent(ctx context.Context, e *Event) error {
	if e.TS == 0 {
		e.TS = now()
	}
	if e.Data == "" {
		e.Data = "{}"
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	res, err := s.DB.ExecContext(ctx, `INSERT INTO events(ts,device_id,kind,severity,message,data) VALUES(?,?,?,?,?,?)`, e.TS, e.DeviceID, e.Kind, e.Severity, e.Message, e.Data)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListEvents(ctx context.Context, deviceID int64, kind string, limit int) ([]*Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id,ts,device_id,kind,severity,message,data FROM events WHERE 1=1`
	var args []any
	if deviceID > 0 {
		q += ` AND device_id=?`
		args = append(args, deviceID)
	}
	if kind != "" {
		q += ` AND kind=?`
		args = append(args, kind)
	}
	q += ` ORDER BY ts DESC, id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Event{}
	for rows.Next() {
		e := &Event{}
		var dev sql.NullInt64
		if err := rows.Scan(&e.ID, &e.TS, &dev, &e.Kind, &e.Severity, &e.Message, &e.Data); err != nil {
			return nil, err
		}
		if dev.Valid {
			v := dev.Int64
			e.DeviceID = &v
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneEvents deletes events older than the cutoff.
func (s *Store) PruneEvents(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM events WHERE ts<?`, before)
	return err
}

// PruneResolvedAlerts deletes resolved alerts that were resolved before the cutoff.
func (s *Store) PruneResolvedAlerts(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM alerts WHERE state='resolved' AND resolved_at>0 AND resolved_at<?`, before)
	return err
}

// PruneAudit deletes audit entries older than the cutoff.
func (s *Store) PruneAudit(ctx context.Context, before int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM audit WHERE ts<?`, before)
	return err
}

func (s *Store) Audit(ctx context.Context, user, action, detail string) {
	_, _ = s.DB.ExecContext(ctx, `INSERT INTO audit(ts,username,action,detail) VALUES(?,?,?,?)`, now(), user, action, detail)
}

type AuditEntry struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	Username string `json:"username"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,ts,username,action,detail FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var a AuditEntry
		if err := rows.Scan(&a.ID, &a.TS, &a.Username, &a.Action, &a.Detail); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

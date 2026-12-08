package store

import (
	"context"
	"database/sql"
	"encoding/json"
)

// ---------- notification channels ----------

type Channel struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	URLEnc    string `json:"-"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
	Service   string `json:"service"` // scheme of the Shoutrrr URL, safe to show
}

func (s *Store) ListChannels(ctx context.Context) ([]*Channel, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,url_enc,enabled,created_at FROM channels ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Channel{}
	for rows.Next() {
		c := &Channel{}
		if err := rows.Scan(&c.ID, &c.Name, &c.URLEnc, &c.Enabled, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(ctx context.Context, id int64) (*Channel, error) {
	c := &Channel{}
	err := s.DB.QueryRowContext(ctx, `SELECT id,name,url_enc,enabled,created_at FROM channels WHERE id=?`, id).Scan(&c.ID, &c.Name, &c.URLEnc, &c.Enabled, &c.CreatedAt)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return c, err
}

func (s *Store) SaveChannel(ctx context.Context, c *Channel) error {
	if c.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO channels(name,url_enc,enabled,created_at) VALUES(?,?,?,?)`, c.Name, c.URLEnc, c.Enabled, now())
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE channels SET name=?,url_enc=?,enabled=? WHERE id=?`, c.Name, c.URLEnc, c.Enabled, c.ID)
	return err
}

func (s *Store) DeleteChannel(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM channels WHERE id=?`, id)
	return err
}

// ---------- alert rules ----------

// Scope limits a rule to devices, tags or interface names. Empty fields match everything.
type Scope struct {
	DeviceIDs []int64           `json:"device_ids,omitempty"`
	Tags      []string          `json:"tags,omitempty"`
	IfPattern string            `json:"if_pattern,omitempty"` // regex on ifName
	Labels    map[string]string `json:"labels,omitempty"`     // exact label matches for table metrics
}

type Rule struct {
	ID         int64   `json:"id"`
	Name       string  `json:"name"`
	Kind       string  `json:"kind"` // builtin | threshold | trap
	Builtin    string  `json:"builtin"`
	Metric     string  `json:"metric"`
	Op         string  `json:"op"`
	Value      float64 `json:"value"`
	ForS       int     `json:"for_s"`
	TrapOID    string  `json:"trap_oid"`
	Scope      Scope   `json:"scope"`
	Severity   string  `json:"severity"`
	ChannelIDs []int64 `json:"channel_ids"`
	CooldownS  int     `json:"cooldown_s"`
	Enabled    bool    `json:"enabled"`
	CreatedAt  int64   `json:"created_at"`
}

const ruleCols = `id,name,kind,builtin,metric,op,value,for_s,trap_oid,scope,severity,channel_ids,cooldown_s,enabled,created_at`

func scanRule(r interface{ Scan(...any) error }) (*Rule, error) {
	x := &Rule{}
	var scope, ch string
	if err := r.Scan(&x.ID, &x.Name, &x.Kind, &x.Builtin, &x.Metric, &x.Op, &x.Value, &x.ForS, &x.TrapOID, &scope, &x.Severity, &ch, &x.CooldownS, &x.Enabled, &x.CreatedAt); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scope), &x.Scope)
	_ = json.Unmarshal([]byte(ch), &x.ChannelIDs)
	if x.ChannelIDs == nil {
		x.ChannelIDs = []int64{}
	}
	return x, nil
}

func (s *Store) ListRules(ctx context.Context) ([]*Rule, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+ruleCols+` FROM alert_rules ORDER BY kind, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Rule{}
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRule(ctx context.Context, id int64) (*Rule, error) {
	r, err := scanRule(s.DB.QueryRowContext(ctx, `SELECT `+ruleCols+` FROM alert_rules WHERE id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return r, err
}

func (s *Store) SaveRule(ctx context.Context, r *Rule) error {
	scope, _ := json.Marshal(r.Scope)
	if r.ChannelIDs == nil {
		r.ChannelIDs = []int64{}
	}
	ch, _ := json.Marshal(r.ChannelIDs)
	if r.ID == 0 {
		res, err := s.DB.ExecContext(ctx, `INSERT INTO alert_rules(name,kind,builtin,metric,op,value,for_s,trap_oid,scope,severity,channel_ids,cooldown_s,enabled,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.Name, r.Kind, r.Builtin, r.Metric, r.Op, r.Value, r.ForS, r.TrapOID, string(scope), r.Severity, string(ch), r.CooldownS, r.Enabled, now())
		if err != nil {
			return err
		}
		r.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE alert_rules SET name=?,metric=?,op=?,value=?,for_s=?,trap_oid=?,scope=?,severity=?,channel_ids=?,cooldown_s=?,enabled=? WHERE id=?`,
		r.Name, r.Metric, r.Op, r.Value, r.ForS, r.TrapOID, string(scope), r.Severity, string(ch), r.CooldownS, r.Enabled, r.ID)
	return err
}

func (s *Store) DeleteRule(ctx context.Context, id int64) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM alert_rules WHERE id=? AND kind<>'builtin'`, id)
	return err
}

// ---------- alerts ----------

type Alert struct {
	ID             int64   `json:"id"`
	RuleID         int64   `json:"rule_id"`
	DeviceID       int64   `json:"device_id"`
	Subject        string  `json:"subject"`
	State          string  `json:"state"`
	Value          float64 `json:"value"`
	Message        string  `json:"message"`
	StartedAt      int64   `json:"started_at"`
	ResolvedAt     int64   `json:"resolved_at"`
	LastNotifiedAt int64   `json:"last_notified_at"`
	AckedBy        string  `json:"acked_by"`
	// Joined for display.
	RuleName   string `json:"rule_name"`
	Severity   string `json:"severity"`
	DeviceName string `json:"device_name"`
}

const alertSelect = `SELECT a.id,a.rule_id,a.device_id,a.subject,a.state,a.value,a.message,a.started_at,a.resolved_at,a.last_notified_at,a.acked_by,r.name,r.severity,COALESCE(NULLIF(d.name,''),NULLIF(d.sys_name,''),d.host)
FROM alerts a JOIN alert_rules r ON r.id=a.rule_id JOIN devices d ON d.id=a.device_id`

func scanAlert(r interface{ Scan(...any) error }) (*Alert, error) {
	a := &Alert{}
	err := r.Scan(&a.ID, &a.RuleID, &a.DeviceID, &a.Subject, &a.State, &a.Value, &a.Message, &a.StartedAt, &a.ResolvedAt, &a.LastNotifiedAt, &a.AckedBy, &a.RuleName, &a.Severity, &a.DeviceName)
	return a, err
}

// ListAlerts returns open alerts (firing/acknowledged) when open is true, else the most recent alerts of any state.
func (s *Store) ListAlerts(ctx context.Context, open bool, deviceID int64, limit int) ([]*Alert, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := alertSelect + ` WHERE 1=1`
	var args []any
	if open {
		q += ` AND a.state IN ('firing','acknowledged')`
	}
	if deviceID > 0 {
		q += ` AND a.device_id=?`
		args = append(args, deviceID)
	}
	q += ` ORDER BY a.started_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Alert{}
	for rows.Next() {
		a, err := scanAlert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) GetAlert(ctx context.Context, id int64) (*Alert, error) {
	a, err := scanAlert(s.DB.QueryRowContext(ctx, alertSelect+` WHERE a.id=?`, id))
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	return a, err
}

func (s *Store) CreateAlert(ctx context.Context, a *Alert) error {
	res, err := s.DB.ExecContext(ctx, `INSERT INTO alerts(rule_id,device_id,subject,state,value,message,started_at,last_notified_at) VALUES(?,?,?,?,?,?,?,?)`,
		a.RuleID, a.DeviceID, a.Subject, a.State, a.Value, a.Message, a.StartedAt, a.LastNotifiedAt)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateAlert(ctx context.Context, a *Alert) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE alerts SET state=?,value=?,message=?,resolved_at=?,last_notified_at=?,acked_by=? WHERE id=?`,
		a.State, a.Value, a.Message, a.ResolvedAt, a.LastNotifiedAt, a.AckedBy, a.ID)
	return err
}

// ---------- discovery jobs ----------

type DiscoveryJob struct {
	ID            int64    `json:"id"`
	CIDRs         []string `json:"cidrs"`
	CredentialIDs []int64  `json:"credential_ids"`
	Status        string   `json:"status"`
	Total         int      `json:"total"`
	Scanned       int      `json:"scanned"`
	Found         int      `json:"found"`
	Error         string   `json:"error"`
	StartedAt     int64    `json:"started_at"`
	FinishedAt    int64    `json:"finished_at"`
}

func (s *Store) CreateJob(ctx context.Context, j *DiscoveryJob) error {
	c, _ := json.Marshal(j.CIDRs)
	cr, _ := json.Marshal(j.CredentialIDs)
	j.StartedAt = now()
	res, err := s.DB.ExecContext(ctx, `INSERT INTO discovery_jobs(cidrs,credential_ids,status,total,started_at) VALUES(?,?,?,?,?)`, string(c), string(cr), j.Status, j.Total, j.StartedAt)
	if err != nil {
		return err
	}
	j.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) UpdateJob(ctx context.Context, j *DiscoveryJob) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE discovery_jobs SET status=?,total=?,scanned=?,found=?,error=?,finished_at=? WHERE id=?`, j.Status, j.Total, j.Scanned, j.Found, j.Error, j.FinishedAt, j.ID)
	return err
}

func (s *Store) ListJobs(ctx context.Context, limit int) ([]*DiscoveryJob, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.DB.QueryContext(ctx, `SELECT id,cidrs,credential_ids,status,total,scanned,found,error,started_at,finished_at FROM discovery_jobs ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*DiscoveryJob{}
	for rows.Next() {
		j := &DiscoveryJob{}
		var c, cr string
		if err := rows.Scan(&j.ID, &c, &cr, &j.Status, &j.Total, &j.Scanned, &j.Found, &j.Error, &j.StartedAt, &j.FinishedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(c), &j.CIDRs)
		_ = json.Unmarshal([]byte(cr), &j.CredentialIDs)
		out = append(out, j)
	}
	return out, rows.Err()
}

// MarkStaleJobs marks jobs left running by a previous process as failed.
func (s *Store) MarkStaleJobs(ctx context.Context) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE discovery_jobs SET status='failed', error='interrupted by restart', finished_at=? WHERE status='running'`, now())
	return err
}

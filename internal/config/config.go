// Package config reads easy-nms settings from environment variables.
package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	DataDir         string        // EASYNMS_DATA_DIR, default /data
	Listen          string        // EASYNMS_LISTEN, default :8080
	TrapListen      string        // EASYNMS_TRAP_LISTEN, default :162; empty disables
	VMURL           string        // EASYNMS_VM_URL, default http://victoriametrics:8428
	EncryptionKey   string        // ENCRYPTION_KEY or contents of ENCRYPTION_KEY_FILE
	PollInterval    time.Duration // EASYNMS_POLL_INTERVAL, default 60s
	PollWorkers     int           // EASYNMS_POLL_WORKERS, default 256
	InventoryEvery  time.Duration // EASYNMS_INVENTORY_INTERVAL, default 6h
	TrustedProxies  []string      // EASYNMS_TRUSTED_PROXIES, comma separated CIDRs
	SecureCookies   bool          // EASYNMS_SECURE_COOKIES, default false
	LogLevel        string        // EASYNMS_LOG_LEVEL, default info
	ProfilesDirUser string        // <DataDir>/profiles
	PingEnabled     bool          // EASYNMS_PING, default true
	TrapCommunities []string      // EASYNMS_TRAP_COMMUNITIES, comma separated; empty accepts any
	TrapDropUnknown bool          // EASYNMS_TRAP_DROP_UNKNOWN, default false
	TrapRate        int           // EASYNMS_TRAP_RATE, traps per source per minute, default 120; 0 disables
	LogFormat       string        // EASYNMS_LOG_FORMAT, text or json, default text
	BackupInterval  time.Duration // EASYNMS_BACKUP_INTERVAL, default 24h; 0 disables
	BackupKeep      int           // EASYNMS_BACKUP_KEEP, default 7
	EventDays       int           // EASYNMS_EVENT_RETENTION_DAYS, default 90
	AlertDays       int           // EASYNMS_ALERT_RETENTION_DAYS, resolved alerts, default 365
	AuditDays       int           // EASYNMS_AUDIT_RETENTION_DAYS, default 365
	VLURL           string        // EASYNMS_VL_URL, default http://victorialogs:9428
	SyslogListen    string        // EASYNMS_SYSLOG_LISTEN, UDP and TCP, default :1514; empty disables
	SyslogAllow     []string      // EASYNMS_SYSLOG_ALLOW, comma separated CIDRs or addresses; empty accepts any source
	SyslogDropUnk   bool          // EASYNMS_SYSLOG_DROP_UNKNOWN, default false
	SyslogRate      int           // EASYNMS_SYSLOG_RATE, messages per source per minute, default 6000; 0 disables
	SyslogBufferMB  int           // EASYNMS_SYSLOG_BUFFER_MB, memory for messages waiting to be written, default 32
}

func Load() (*Config, error) {
	c := &Config{
		DataDir:       env("EASYNMS_DATA_DIR", "/data"),
		Listen:        env("EASYNMS_LISTEN", ":8080"),
		TrapListen:    env("EASYNMS_TRAP_LISTEN", ":162"),
		VMURL:         strings.TrimRight(env("EASYNMS_VM_URL", "http://victoriametrics:8428"), "/"),
		LogLevel:      env("EASYNMS_LOG_LEVEL", "info"),
		SecureCookies: envBool("EASYNMS_SECURE_COOKIES", false),
		PingEnabled:   envBool("EASYNMS_PING", true),
	}
	var err error
	if c.PollInterval, err = envDur("EASYNMS_POLL_INTERVAL", 60*time.Second); err != nil {
		return nil, err
	}
	if c.InventoryEvery, err = envDur("EASYNMS_INVENTORY_INTERVAL", 6*time.Hour); err != nil {
		return nil, err
	}
	if c.PollWorkers, err = strconv.Atoi(env("EASYNMS_POLL_WORKERS", "256")); err != nil || c.PollWorkers < 1 {
		return nil, fmt.Errorf("EASYNMS_POLL_WORKERS must be a positive integer")
	}
	if p := env("EASYNMS_TRUSTED_PROXIES", ""); p != "" {
		for _, s := range strings.Split(p, ",") {
			if s = strings.TrimSpace(s); s != "" {
				c.TrustedProxies = append(c.TrustedProxies, s)
			}
		}
	}
	if p := env("EASYNMS_TRAP_COMMUNITIES", ""); p != "" {
		for _, s := range strings.Split(p, ",") {
			if s = strings.TrimSpace(s); s != "" {
				c.TrapCommunities = append(c.TrapCommunities, s)
			}
		}
	}
	c.TrapDropUnknown = envBool("EASYNMS_TRAP_DROP_UNKNOWN", false)
	c.VLURL = strings.TrimRight(env("EASYNMS_VL_URL", "http://victorialogs:9428"), "/")
	c.SyslogListen = env("EASYNMS_SYSLOG_LISTEN", ":1514")
	if p := env("EASYNMS_SYSLOG_ALLOW", ""); p != "" {
		for _, s := range strings.Split(p, ",") {
			if s = strings.TrimSpace(s); s != "" {
				c.SyslogAllow = append(c.SyslogAllow, s)
			}
		}
	}
	c.SyslogDropUnk = envBool("EASYNMS_SYSLOG_DROP_UNKNOWN", false)
	if c.SyslogRate, err = strconv.Atoi(env("EASYNMS_SYSLOG_RATE", "6000")); err != nil || c.SyslogRate < 0 {
		return nil, fmt.Errorf("EASYNMS_SYSLOG_RATE must be 0 or a positive integer")
	}
	if c.SyslogBufferMB, err = strconv.Atoi(env("EASYNMS_SYSLOG_BUFFER_MB", "32")); err != nil || c.SyslogBufferMB < 1 {
		return nil, fmt.Errorf("EASYNMS_SYSLOG_BUFFER_MB must be a positive integer")
	}
	c.LogFormat = env("EASYNMS_LOG_FORMAT", "text")
	if c.LogFormat != "text" && c.LogFormat != "json" {
		return nil, fmt.Errorf("EASYNMS_LOG_FORMAT must be text or json")
	}
	if c.BackupInterval, err = envDur("EASYNMS_BACKUP_INTERVAL", 24*time.Hour); err != nil {
		return nil, err
	}
	for _, n := range []struct {
		key string
		def int
		dst *int
	}{
		{"EASYNMS_BACKUP_KEEP", 7, &c.BackupKeep},
		{"EASYNMS_EVENT_RETENTION_DAYS", 90, &c.EventDays},
		{"EASYNMS_ALERT_RETENTION_DAYS", 365, &c.AlertDays},
		{"EASYNMS_AUDIT_RETENTION_DAYS", 365, &c.AuditDays},
	} {
		v, err := strconv.Atoi(env(n.key, strconv.Itoa(n.def)))
		if err != nil || v < 1 {
			return nil, fmt.Errorf("%s must be a positive integer", n.key)
		}
		*n.dst = v
	}
	if c.TrapRate, err = strconv.Atoi(env("EASYNMS_TRAP_RATE", "120")); err != nil || c.TrapRate < 0 {
		return nil, fmt.Errorf("EASYNMS_TRAP_RATE must be 0 or a positive integer")
	}
	c.EncryptionKey = os.Getenv("ENCRYPTION_KEY")
	if f := os.Getenv("ENCRYPTION_KEY_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("read ENCRYPTION_KEY_FILE: %w", err)
		}
		c.EncryptionKey = strings.TrimSpace(string(b))
	}
	c.ProfilesDirUser = c.DataDir + "/profiles"
	return c, nil
}

func env(k, def string) string {
	if v, ok := os.LookupEnv(k); ok {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v, ok := os.LookupEnv(k)
	if !ok {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envDur(k string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(k)
	if !ok || v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", k, err)
	}
	return d, nil
}

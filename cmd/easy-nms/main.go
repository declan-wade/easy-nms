// Command easy-nms is a lightweight, docker-native SNMP network monitoring system.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/declan-wade/easy-nms/internal/alert"
	"github.com/declan-wade/easy-nms/internal/api"
	"github.com/declan-wade/easy-nms/internal/auth"
	"github.com/declan-wade/easy-nms/internal/config"
	"github.com/declan-wade/easy-nms/internal/confio"
	"github.com/declan-wade/easy-nms/internal/discovery"
	"github.com/declan-wade/easy-nms/internal/events"
	"github.com/declan-wade/easy-nms/internal/logs"
	"github.com/declan-wade/easy-nms/internal/metrics"
	"github.com/declan-wade/easy-nms/internal/ping"
	"github.com/declan-wade/easy-nms/internal/poller"
	"github.com/declan-wade/easy-nms/internal/profile"
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
	"github.com/declan-wade/easy-nms/internal/syslog"
	"github.com/declan-wade/easy-nms/internal/trap"
	"github.com/declan-wade/easy-nms/web"
)

// version is set at build time with -ldflags "-X main.version=..."
var version = "dev"

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "profile-check":
		err = profileCheck(args)
	case "backup":
		err = backup(args)
	case "rotate-key":
		err = rotateKey(args)
	case "reset-password":
		err = resetPassword(args)
	case "healthcheck":
		err = healthcheck()
	case "version":
		fmt.Println(version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Print(`easy-nms ` + version + `

Usage:
  easy-nms [serve]                         run the server (default)
  easy-nms profile-check --walk FILE       show which profile matches a recorded snmpwalk and what it collects
  easy-nms profile-check --host H --community C   same, against a live device (SNMP v2c)
  easy-nms backup --out FILE               write a consistent snapshot of the database
  easy-nms rotate-key --new-key-file FILE  re-encrypt all secrets with a new key (stop the server first)
  easy-nms reset-password --user NAME [--reset-totp]
                                           set a new random password for a user and sign them out
  easy-nms healthcheck                     exit 0 if the local server answers /healthz
  easy-nms version
`)
}

func newLogger(level, format string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	if format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

// openBox loads the encryption key and checks it matches the one the database was set up with.
func openBox(ctx context.Context, cfg *config.Config, st *store.Store) (*secret.Box, error) {
	if cfg.EncryptionKey == "" {
		return nil, errors.New("ENCRYPTION_KEY or ENCRYPTION_KEY_FILE must be set (generate one with: openssl rand -base64 32)")
	}
	box, err := secret.New(cfg.EncryptionKey)
	if err != nil {
		return nil, err
	}
	stored, err := st.GetMeta(ctx, "key_id")
	if err != nil {
		return nil, err
	}
	if stored == "" {
		if err := st.SetMeta(ctx, "key_id", box.KeyID); err != nil {
			return nil, err
		}
	} else if stored != box.KeyID {
		return nil, errors.New("ENCRYPTION_KEY does not match the key this database was created with; restore the original key or run rotate-key")
	}
	return box, nil
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log := newLogger(cfg.LogLevel, cfg.LogFormat)
	if err := os.MkdirAll(cfg.DataDir, 0o750); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer st.Close()
	box, err := openBox(ctx, cfg, st)
	if err != nil {
		return err
	}
	_ = st.MarkStaleJobs(ctx)

	reg, err := profile.Load(cfg.ProfilesDirUser)
	if err != nil {
		return fmt.Errorf("profiles: %w", err)
	}

	// Optional config-as-code seed, with ${ENV} expansion for secrets.
	seed := filepath.Join(cfg.DataDir, "config.yaml")
	if b, err := os.ReadFile(seed); err == nil {
		sum, err := confio.Import(ctx, st, box, []byte(os.ExpandEnv(string(b))), "")
		if err != nil {
			return fmt.Errorf("%s: %w", seed, err)
		}
		log.Info("applied config seed", "file", seed, "devices", sum.Devices, "credentials", sum.Credentials, "rules", sum.Rules, "channels", sum.Channels)
		for _, w := range sum.Warnings {
			log.Warn("config seed", "warning", w)
		}
	}

	bus := events.NewBus()
	vm := metrics.New(cfg.VMURL, log)
	notifier := alert.NewNotifier(st, box, log)
	engine := alert.NewEngine(st, notifier, bus, log)
	if err := engine.Load(ctx); err != nil {
		return err
	}
	pl := poller.New(st, box, reg, vm, engine, bus, ping.New(cfg.PingEnabled), log, poller.Options{
		Interval: cfg.PollInterval, Workers: cfg.PollWorkers, InventoryEvery: cfg.InventoryEvery,
	})
	disc := discovery.New(st, box, pl, bus, log)
	var traps *trap.Receiver
	if cfg.TrapListen != "" {
		traps = trap.New(st, box, engine, log, trap.Options{
			Communities: cfg.TrapCommunities, DropUnknown: cfg.TrapDropUnknown, RatePerMinute: cfg.TrapRate,
		})
		go traps.Run(ctx, cfg.TrapListen)
	}
	var logStore *logs.Client
	if cfg.VLURL != "" {
		logStore = logs.New(cfg.VLURL, cfg.SyslogBufferMB<<20, log)
	}
	var syslogRx *syslog.Receiver
	if cfg.SyslogListen != "" && logStore != nil {
		allow, err := syslog.ParseAllow(cfg.SyslogAllow)
		if err != nil {
			return fmt.Errorf("EASYNMS_SYSLOG_ALLOW: %w", err)
		}
		syslogRx = syslog.New(logStore, st, log, syslog.Options{
			Allow: allow, DropUnknown: cfg.SyslogDropUnk, RatePerMinute: cfg.SyslogRate,
		})
	} else if cfg.SyslogListen != "" {
		log.Warn("syslog receiver disabled: EASYNMS_VL_URL is empty")
	}

	srv, err := api.New(api.Deps{
		Store: st, Box: box, Poller: pl, Discovery: disc, Alerts: engine, Notifier: notifier, VM: vm, Bus: bus, Log: log,
		UI: web.FS(), TrustedProxies: cfg.TrustedProxies, SecureCookies: cfg.SecureCookies, Version: version,
		OnCredsChanged: func() {
			if traps != nil {
				traps.Reload(context.Background())
			}
		},
		Logs: logStore, Syslog: syslogRx, SyslogListen: cfg.SyslogListen,
	})
	if err != nil {
		return err
	}

	go vm.Run(ctx)
	// The log writer gets its own context so it can flush buffered entries after the
	// receiver has stopped; it is cancelled once the HTTP server has shut down.
	logCtx, stopLogs := context.WithCancel(context.Background())
	logsDone := make(chan struct{})
	if logStore != nil {
		go func() { logStore.Run(logCtx); close(logsDone) }()
	} else {
		close(logsDone)
	}
	defer func() { stopLogs(); <-logsDone }()
	if syslogRx != nil {
		go syslogRx.Run(ctx, cfg.SyslogListen)
	}
	go pl.Run(ctx)
	go housekeeping(ctx, st, cfg, log)

	// No WriteTimeout: /api/events/stream is a long-lived server-sent events response.
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	if web.FS() == nil {
		log.Warn("UI not built into this binary; serving API only")
	}
	log.Info("easy-nms started", "version", version, "listen", cfg.Listen, "metrics", cfg.VMURL, "poll_interval", cfg.PollInterval)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	log.Info("shutting down")
	return nil
}

// housekeeping prunes expired sessions, old events, resolved alerts and audit entries, and
// writes scheduled database backups.
func housekeeping(ctx context.Context, st *store.Store, cfg *config.Config, log *slog.Logger) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	days := func(n int) int64 { return time.Now().Add(-time.Duration(n) * 24 * time.Hour).Unix() }
	lastBackup := latestBackup(store.BackupDir(cfg.DataDir))
	for {
		_ = st.PruneSessions(ctx)
		if err := st.PruneEvents(ctx, days(cfg.EventDays)); err != nil {
			log.Warn("prune events", "err", err)
		}
		if err := st.PruneResolvedAlerts(ctx, days(cfg.AlertDays)); err != nil {
			log.Warn("prune alerts", "err", err)
		}
		if err := st.PruneAudit(ctx, days(cfg.AuditDays)); err != nil {
			log.Warn("prune audit", "err", err)
		}
		if cfg.BackupInterval > 0 && time.Since(lastBackup) >= cfg.BackupInterval {
			if dest, err := st.BackupRotate(ctx, store.BackupDir(cfg.DataDir), cfg.BackupKeep, time.Now()); err != nil {
				log.Error("scheduled backup failed", "err", err)
			} else {
				lastBackup = time.Now()
				log.Info("scheduled backup written", "file", dest)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// latestBackup returns the modification time of the newest scheduled backup in dir, or zero.
func latestBackup(dir string) time.Time {
	files, _ := filepath.Glob(filepath.Join(dir, "easy-nms-*.db"))
	var t time.Time
	for _, f := range files {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(t) {
			t = fi.ModTime()
		}
	}
	return t
}

func profileCheck(args []string) error {
	fs := flag.NewFlagSet("profile-check", flag.ExitOnError)
	walk := fs.String("walk", "", "recorded snmpwalk file (numeric OIDs, -On)")
	host := fs.String("host", "", "live device to poll instead of a walk")
	community := fs.String("community", "public", "SNMP v2c community for --host")
	force := fs.String("profile", "", "force a profile instead of auto-selecting")
	dir := fs.String("profiles", "", "extra profile directory (as /data/profiles)")
	fs.Parse(args)
	reg, err := profile.Load(*dir)
	if err != nil {
		return err
	}
	var src snmpc.Source
	switch {
	case *walk != "":
		f, err := os.Open(*walk)
		if err != nil {
			return err
		}
		defer f.Close()
		w, err := snmpc.ParseWalk(f)
		if err != nil {
			return err
		}
		fmt.Printf("walk: %s (%d varbinds)\n", *walk, w.Len())
		src = w
	case *host != "":
		c, err := snmpc.Dial(snmpc.Params{Host: *host, Version: "v2c", Community: *community, Timeout: 3 * time.Second, Retries: 1})
		if err != nil {
			return err
		}
		defer c.Close()
		src = c
	default:
		return errors.New("--walk or --host is required")
	}
	rep, err := reg.Check(src, *force)
	if err != nil {
		return err
	}
	rep.Print(os.Stdout)
	return nil
}

func backup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ExitOnError)
	out := fs.String("out", "", "destination file")
	fs.Parse(args)
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if *out == "" {
		// The container's working directory is not writable; default to the backups folder.
		if err := os.MkdirAll(store.BackupDir(cfg.DataDir), 0o750); err != nil {
			return err
		}
		*out = filepath.Join(store.BackupDir(cfg.DataDir), fmt.Sprintf("manual-%s.db", time.Now().Format("20060102-150405")))
	}
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Backup(context.Background(), *out); err != nil {
		return err
	}
	fmt.Println("wrote", *out)
	return nil
}

func rotateKey(args []string) error {
	fs := flag.NewFlagSet("rotate-key", flag.ExitOnError)
	newFile := fs.String("new-key-file", "", "file holding the new key")
	fs.Parse(args)
	if *newFile == "" {
		return errors.New("--new-key-file is required")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	oldBox, err := openBox(ctx, cfg, st)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(*newFile)
	if err != nil {
		return err
	}
	newBox, err := secret.New(strings.TrimSpace(string(b)))
	if err != nil {
		return err
	}
	n, err := st.Reencrypt(ctx, oldBox.Open, newBox.Seal)
	if err != nil {
		return err
	}
	if err := st.SetMeta(ctx, "key_id", newBox.KeyID); err != nil {
		return err
	}
	fmt.Printf("re-encrypted %d secrets; update ENCRYPTION_KEY / ENCRYPTION_KEY_FILE to the new key before starting\n", n)
	return nil
}

func resetPassword(args []string) error {
	fs := flag.NewFlagSet("reset-password", flag.ExitOnError)
	user := fs.String("user", "", "user name")
	resetTOTP := fs.Bool("reset-totp", false, "also turn off TOTP for the user")
	fs.Parse(args)
	if *user == "" {
		return errors.New("--user is required")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx := context.Background()
	st, err := store.Open(cfg.DataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.GetUserByName(ctx, *user)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			users, _ := st.ListUsers(ctx)
			names := make([]string, 0, len(users))
			for _, x := range users {
				names = append(names, x.Username)
			}
			return fmt.Errorf("no user %q (users: %s)", *user, strings.Join(names, ", "))
		}
		return err
	}
	pw := auth.RandomToken(15)
	if u.PasswordHash, err = auth.HashPassword(pw); err != nil {
		return err
	}
	if *resetTOTP {
		u.TOTPSecret = ""
	}
	if err := st.UpdateUser(ctx, u); err != nil {
		return err
	}
	if err := st.DeleteUserSessions(ctx, u.ID); err != nil {
		return err
	}
	detail := "password reset from command line"
	if *resetTOTP {
		detail += ", TOTP turned off"
	}
	st.Audit(ctx, "cli", "user_updated", u.Username+": "+detail)
	fmt.Printf("new password for %s: %s\nsign in and change it under Settings > Account\n", u.Username, pw)
	return nil
}

func healthcheck() error {
	addr := os.Getenv("EASYNMS_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	}
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

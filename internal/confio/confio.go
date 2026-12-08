// Package confio exports and imports configuration as YAML, so a setup can be version controlled.
//
// Secrets are omitted from exports by default. With a passphrase they are exported encrypted
// (argon2id-derived key, AES-256-GCM). On import, plaintext secret fields are also accepted,
// which is how the optional /data/config.yaml seed file supplies them (with ${ENV} expansion).
package confio

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"gopkg.in/yaml.v3"

	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/store"
)

type Credential struct {
	Name         string `yaml:"name"`
	Version      string `yaml:"version"`
	Community    string `yaml:"community,omitempty"`
	CommunityEnc string `yaml:"community_encrypted,omitempty"`
	V3User       string `yaml:"v3_user,omitempty"`
	SecLevel     string `yaml:"sec_level,omitempty"`
	AuthProto    string `yaml:"auth_proto,omitempty"`
	AuthPass     string `yaml:"auth_pass,omitempty"`
	AuthPassEnc  string `yaml:"auth_pass_encrypted,omitempty"`
	PrivProto    string `yaml:"priv_proto,omitempty"`
	PrivPass     string `yaml:"priv_pass,omitempty"`
	PrivPassEnc  string `yaml:"priv_pass_encrypted,omitempty"`
	Context      string `yaml:"context,omitempty"`
	SortOrder    int    `yaml:"sort_order,omitempty"`
}

type Device struct {
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port,omitempty"`
	Name          string   `yaml:"name,omitempty"`
	Credential    string   `yaml:"credential,omitempty"`
	Tags          []string `yaml:"tags,omitempty"`
	PollIntervalS int      `yaml:"poll_interval_s,omitempty"`
	Disabled      bool     `yaml:"disabled,omitempty"`
}

type Channel struct {
	Name    string `yaml:"name"`
	URL     string `yaml:"url,omitempty"`
	URLEnc  string `yaml:"url_encrypted,omitempty"`
	Enabled bool   `yaml:"enabled"`
}

type Rule struct {
	Name      string      `yaml:"name"`
	Kind      string      `yaml:"kind"`
	Builtin   string      `yaml:"builtin,omitempty"`
	Metric    string      `yaml:"metric,omitempty"`
	Op        string      `yaml:"op,omitempty"`
	Value     float64     `yaml:"value,omitempty"`
	ForS      int         `yaml:"for_s,omitempty"`
	TrapOID   string      `yaml:"trap_oid,omitempty"`
	Scope     store.Scope `yaml:"scope,omitempty"`
	Severity  string      `yaml:"severity"`
	Channels  []string    `yaml:"channels,omitempty"`
	CooldownS int         `yaml:"cooldown_s,omitempty"`
	Enabled   bool        `yaml:"enabled"`
}

type File struct {
	Version     int          `yaml:"version"`
	SecretsSalt string       `yaml:"secrets_salt,omitempty"`
	Credentials []Credential `yaml:"credentials,omitempty"`
	Devices     []Device     `yaml:"devices,omitempty"`
	Channels    []Channel    `yaml:"channels,omitempty"`
	Rules       []Rule       `yaml:"rules,omitempty"`
}

// Export builds a YAML document. With a non-empty passphrase, secrets are included encrypted.
func Export(ctx context.Context, st *store.Store, box *secret.Box, passphrase string) ([]byte, error) {
	f := File{Version: 1}
	var pbox *secret.Box
	if passphrase != "" {
		salt := make([]byte, 16)
		rand.Read(salt)
		var err error
		if pbox, err = secret.PassphraseBox(passphrase, salt); err != nil {
			return nil, err
		}
		f.SecretsSalt = base64.StdEncoding.EncodeToString(salt)
	}
	reseal := func(sealed string) (string, error) {
		if pbox == nil || sealed == "" {
			return "", nil
		}
		plain, err := box.Open(sealed)
		if err != nil {
			return "", err
		}
		return pbox.Seal(plain)
	}
	creds, err := st.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	credName := map[int64]string{}
	for _, c := range creds {
		credName[c.ID] = c.Name
		x := Credential{Name: c.Name, Version: c.Version, V3User: c.V3User, SecLevel: c.SecLevel, AuthProto: c.AuthProto, PrivProto: c.PrivProto, Context: c.Context, SortOrder: c.SortOrder}
		if x.CommunityEnc, err = reseal(c.CommunityEnc); err != nil {
			return nil, err
		}
		if x.AuthPassEnc, err = reseal(c.AuthPassEnc); err != nil {
			return nil, err
		}
		if x.PrivPassEnc, err = reseal(c.PrivPassEnc); err != nil {
			return nil, err
		}
		f.Credentials = append(f.Credentials, x)
	}
	devs, err := st.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range devs {
		x := Device{Host: d.Host, Port: d.Port, Name: d.Name, Tags: d.Tags, PollIntervalS: d.PollIntervalS, Disabled: d.Disabled}
		if d.Port == 161 {
			x.Port = 0
		}
		if d.CredentialID != nil {
			x.Credential = credName[*d.CredentialID]
		}
		f.Devices = append(f.Devices, x)
	}
	chans, err := st.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	chanName := map[int64]string{}
	for _, c := range chans {
		chanName[c.ID] = c.Name
		x := Channel{Name: c.Name, Enabled: c.Enabled}
		if x.URLEnc, err = reseal(c.URLEnc); err != nil {
			return nil, err
		}
		f.Channels = append(f.Channels, x)
	}
	rules, err := st.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		x := Rule{Name: r.Name, Kind: r.Kind, Builtin: r.Builtin, Metric: r.Metric, Op: r.Op, Value: r.Value, ForS: r.ForS, TrapOID: r.TrapOID, Scope: r.Scope, Severity: r.Severity, CooldownS: r.CooldownS, Enabled: r.Enabled}
		for _, id := range r.ChannelIDs {
			if n, ok := chanName[id]; ok {
				x.Channels = append(x.Channels, n)
			}
		}
		f.Rules = append(f.Rules, x)
	}
	return yaml.Marshal(f)
}

// Summary counts what an import changed.
type Summary struct {
	Credentials int      `json:"credentials"`
	Devices     int      `json:"devices"`
	Channels    int      `json:"channels"`
	Rules       int      `json:"rules"`
	Warnings    []string `json:"warnings"`
}

// Import upserts credentials (by name), devices (by host), channels (by name) and rules (by name).
// Nothing is deleted.
func Import(ctx context.Context, st *store.Store, box *secret.Box, data []byte, passphrase string) (*Summary, error) {
	var f File
	dec := yaml.NewDecoder(bytesReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("unsupported config version %d", f.Version)
	}
	sum := &Summary{Warnings: []string{}}
	var pbox *secret.Box
	if f.SecretsSalt != "" && passphrase != "" {
		salt, err := base64.StdEncoding.DecodeString(f.SecretsSalt)
		if err != nil {
			return nil, err
		}
		if pbox, err = secret.PassphraseBox(passphrase, salt); err != nil {
			return nil, err
		}
	}
	// secretOf returns the value to store (sealed with box), or "" to keep the existing one.
	secretOf := func(plain, enc string) (string, error) {
		if plain != "" {
			return box.Seal(plain)
		}
		if enc != "" {
			if pbox == nil {
				return "", fmt.Errorf("file contains encrypted secrets: passphrase required")
			}
			p, err := pbox.Open(enc)
			if err != nil {
				return "", fmt.Errorf("wrong passphrase")
			}
			return box.Seal(p)
		}
		return "", nil
	}

	existingCreds, err := st.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}
	credByName := map[string]*store.Credential{}
	for _, c := range existingCreds {
		credByName[c.Name] = c
	}
	for _, x := range f.Credentials {
		c := credByName[x.Name]
		if c == nil {
			c = &store.Credential{}
		}
		c.Name, c.Version, c.V3User, c.SecLevel, c.AuthProto, c.PrivProto, c.Context, c.SortOrder = x.Name, x.Version, x.V3User, x.SecLevel, x.AuthProto, x.PrivProto, x.Context, x.SortOrder
		for _, p := range []struct {
			dst        *string
			plain, enc string
		}{{&c.CommunityEnc, x.Community, x.CommunityEnc}, {&c.AuthPassEnc, x.AuthPass, x.AuthPassEnc}, {&c.PrivPassEnc, x.PrivPass, x.PrivPassEnc}} {
			v, err := secretOf(p.plain, p.enc)
			if err != nil {
				return nil, fmt.Errorf("credential %s: %w", x.Name, err)
			}
			if v != "" {
				*p.dst = v
			}
		}
		if c.Version == "v2c" && c.CommunityEnc == "" {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("credential %s has no community; set it in the UI", x.Name))
		}
		if err := st.SaveCredential(ctx, c); err != nil {
			return nil, fmt.Errorf("credential %s: %w", x.Name, err)
		}
		credByName[c.Name] = c
		sum.Credentials++
	}

	for _, x := range f.Devices {
		if x.Host == "" {
			continue
		}
		var cid *int64
		if x.Credential != "" {
			if c, ok := credByName[x.Credential]; ok {
				id := c.ID
				cid = &id
			} else {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("device %s: unknown credential %q", x.Host, x.Credential))
			}
		}
		port := x.Port
		if port == 0 {
			port = 161
		}
		d, err := st.GetDeviceByHost(ctx, x.Host)
		if err == store.ErrNotFound {
			d = &store.Device{Host: x.Host, Port: port, Name: x.Name, CredentialID: cid, Tags: x.Tags, PollIntervalS: x.PollIntervalS, Disabled: x.Disabled}
			if err := st.CreateDevice(ctx, d); err != nil {
				return nil, fmt.Errorf("device %s: %w", x.Host, err)
			}
		} else if err != nil {
			return nil, err
		} else {
			d.Port, d.Name, d.Tags, d.PollIntervalS, d.Disabled = port, x.Name, x.Tags, x.PollIntervalS, x.Disabled
			if cid != nil {
				d.CredentialID = cid
			}
			if err := st.UpdateDeviceSettings(ctx, d); err != nil {
				return nil, err
			}
		}
		sum.Devices++
	}

	chans, err := st.ListChannels(ctx)
	if err != nil {
		return nil, err
	}
	chanByName := map[string]*store.Channel{}
	for _, c := range chans {
		chanByName[c.Name] = c
	}
	for _, x := range f.Channels {
		c := chanByName[x.Name]
		if c == nil {
			c = &store.Channel{Name: x.Name}
		}
		c.Enabled = x.Enabled
		v, err := secretOf(x.URL, x.URLEnc)
		if err != nil {
			return nil, fmt.Errorf("channel %s: %w", x.Name, err)
		}
		if v != "" {
			c.URLEnc = v
		}
		if c.URLEnc == "" {
			sum.Warnings = append(sum.Warnings, fmt.Sprintf("channel %s skipped: no URL", x.Name))
			continue
		}
		if err := st.SaveChannel(ctx, c); err != nil {
			return nil, err
		}
		chanByName[c.Name] = c
		sum.Channels++
	}

	rules, err := st.ListRules(ctx)
	if err != nil {
		return nil, err
	}
	ruleByName := map[string]*store.Rule{}
	builtinBy := map[string]*store.Rule{}
	for _, r := range rules {
		ruleByName[r.Name] = r
		if r.Kind == "builtin" {
			builtinBy[r.Builtin] = r
		}
	}
	for _, x := range f.Rules {
		var r *store.Rule
		if x.Kind == "builtin" {
			r = builtinBy[x.Builtin]
			if r == nil {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("unknown built-in rule %q", x.Builtin))
				continue
			}
		} else {
			r = ruleByName[x.Name]
			if r == nil {
				r = &store.Rule{Kind: x.Kind}
			}
			if r.Kind != x.Kind {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("rule %s: kind mismatch, skipped", x.Name))
				continue
			}
			r.Name, r.Metric, r.Op, r.Value, r.ForS, r.TrapOID = x.Name, x.Metric, x.Op, x.Value, x.ForS, x.TrapOID
		}
		r.Scope, r.Severity, r.CooldownS, r.Enabled = x.Scope, x.Severity, x.CooldownS, x.Enabled
		r.ChannelIDs = nil
		for _, n := range x.Channels {
			if c, ok := chanByName[n]; ok {
				r.ChannelIDs = append(r.ChannelIDs, c.ID)
			} else {
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("rule %s: unknown channel %q", x.Name, n))
			}
		}
		if err := st.SaveRule(ctx, r); err != nil {
			return nil, err
		}
		sum.Rules++
	}
	return sum, nil
}

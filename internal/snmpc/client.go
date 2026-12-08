package snmpc

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Params describes how to reach a device. Secrets are plaintext here and never logged.
type Params struct {
	Host      string
	Port      int
	Version   string // v2c | v3
	Community string
	V3User    string
	SecLevel  string // noAuthNoPriv | authNoPriv | authPriv
	AuthProto string // MD5 | SHA | SHA224 | SHA256 | SHA384 | SHA512
	AuthPass  string
	PrivProto string // DES | AES | AES192 | AES256 | AES192C | AES256C
	PrivPass  string
	Context   string
	Timeout   time.Duration
	Retries   int
	// MaxRepetitions for GetBulk; 0 uses a default of 20.
	MaxRepetitions uint32
}

// Client is a connected SNMP session.
type Client struct {
	g *gosnmp.GoSNMP
}

var authMap = map[string]gosnmp.SnmpV3AuthProtocol{
	"": gosnmp.NoAuth, "MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA224": gosnmp.SHA224,
	"SHA256": gosnmp.SHA256, "SHA384": gosnmp.SHA384, "SHA512": gosnmp.SHA512,
}

var privMap = map[string]gosnmp.SnmpV3PrivProtocol{
	"": gosnmp.NoPriv, "DES": gosnmp.DES, "AES": gosnmp.AES, "AES192": gosnmp.AES192,
	"AES256": gosnmp.AES256, "AES192C": gosnmp.AES192C, "AES256C": gosnmp.AES256C,
}

// AuthProtocols and PrivProtocols list accepted names, for validation and the UI.
var AuthProtocols = []string{"MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"}
var PrivProtocols = []string{"DES", "AES", "AES192", "AES256", "AES192C", "AES256C"}

func AuthProto(name string) (gosnmp.SnmpV3AuthProtocol, bool) {
	p, ok := authMap[strings.ToUpper(name)]
	return p, ok
}

func PrivProto(name string) (gosnmp.SnmpV3PrivProtocol, bool) {
	p, ok := privMap[strings.ToUpper(name)]
	return p, ok
}

// MsgFlags maps a security level name to gosnmp flags.
func MsgFlags(level string) (gosnmp.SnmpV3MsgFlags, error) {
	switch level {
	case "noAuthNoPriv":
		return gosnmp.NoAuthNoPriv, nil
	case "authNoPriv":
		return gosnmp.AuthNoPriv, nil
	case "authPriv", "":
		return gosnmp.AuthPriv, nil
	}
	return 0, fmt.Errorf("unknown security level %q", level)
}

// USM builds gosnmp USM parameters from Params.
func USM(p Params) (*gosnmp.UsmSecurityParameters, gosnmp.SnmpV3MsgFlags, error) {
	flags, err := MsgFlags(p.SecLevel)
	if err != nil {
		return nil, 0, err
	}
	usm := &gosnmp.UsmSecurityParameters{UserName: p.V3User}
	if flags&gosnmp.AuthNoPriv != 0 {
		a, ok := AuthProto(p.AuthProto)
		if !ok || a == gosnmp.NoAuth {
			return nil, 0, fmt.Errorf("unknown auth protocol %q", p.AuthProto)
		}
		usm.AuthenticationProtocol = a
		usm.AuthenticationPassphrase = p.AuthPass
	}
	if flags&gosnmp.AuthPriv == gosnmp.AuthPriv {
		pr, ok := PrivProto(p.PrivProto)
		if !ok || pr == gosnmp.NoPriv {
			return nil, 0, fmt.Errorf("unknown privacy protocol %q", p.PrivProto)
		}
		usm.PrivacyProtocol = pr
		usm.PrivacyPassphrase = p.PrivPass
	}
	return usm, flags, nil
}

// Dial opens a UDP session. For v3 this does not contact the device until the first request.
func Dial(p Params) (*Client, error) {
	if p.Port == 0 {
		p.Port = 161
	}
	if p.Timeout == 0 {
		p.Timeout = 3 * time.Second
	}
	if p.MaxRepetitions == 0 {
		p.MaxRepetitions = 20
	}
	g := &gosnmp.GoSNMP{
		Target:             p.Host,
		Port:               uint16(p.Port),
		Transport:          "udp",
		Timeout:            p.Timeout,
		Retries:            p.Retries,
		MaxOids:            gosnmp.MaxOids,
		MaxRepetitions:     p.MaxRepetitions,
		ExponentialTimeout: false,
	}
	switch p.Version {
	case "v2c", "":
		g.Version = gosnmp.Version2c
		g.Community = p.Community
	case "v3":
		usm, flags, err := USM(p)
		if err != nil {
			return nil, err
		}
		g.Version = gosnmp.Version3
		g.SecurityModel = gosnmp.UserSecurityModel
		g.MsgFlags = flags
		g.SecurityParameters = usm
		g.ContextName = p.Context
	default:
		return nil, fmt.Errorf("unsupported SNMP version %q", p.Version)
	}
	if err := g.Connect(); err != nil {
		return nil, err
	}
	return &Client{g: g}, nil
}

func (c *Client) Close() {
	if c.g != nil && c.g.Conn != nil {
		c.g.Conn.Close()
	}
}

// EngineID returns the authoritative engine ID learned during v3 discovery (hex), or "".
func (c *Client) EngineID() string {
	if c.g.Version != gosnmp.Version3 {
		return ""
	}
	if usm, ok := c.g.SecurityParameters.(*gosnmp.UsmSecurityParameters); ok {
		return hex.EncodeToString([]byte(usm.AuthoritativeEngineID))
	}
	return ""
}

func (c *Client) Get(oids []string) ([]Value, error) {
	var out []Value
	for i := 0; i < len(oids); i += 20 {
		end := min(i+20, len(oids))
		pkt, err := c.g.Get(oids[i:end])
		if err != nil {
			return nil, ClassifyError(err)
		}
		if pkt.Error != gosnmp.NoError {
			return nil, fmt.Errorf("snmp error: %s", pkt.Error)
		}
		for _, v := range pkt.Variables {
			out = append(out, convert(v))
		}
	}
	return out, nil
}

func (c *Client) Walk(root string) ([]Value, error) {
	var out []Value
	err := c.g.BulkWalk(root, func(v gosnmp.SnmpPDU) error {
		out = append(out, convert(v))
		return nil
	})
	if err != nil {
		return out, ClassifyError(err)
	}
	return out, nil
}

func convert(v gosnmp.SnmpPDU) Value {
	r := Value{OID: NormOID(v.Name)}
	switch v.Type {
	case gosnmp.Integer:
		r.Kind = KindInteger
		r.Int = gosnmp.ToBigInt(v.Value).Int64()
	case gosnmp.Counter32:
		r.Kind = KindCounter32
		r.Num = gosnmp.ToBigInt(v.Value).Uint64()
	case gosnmp.Counter64:
		r.Kind = KindCounter64
		r.Num = gosnmp.ToBigInt(v.Value).Uint64()
	case gosnmp.Gauge32, gosnmp.Uinteger32:
		r.Kind = KindGauge
		r.Num = gosnmp.ToBigInt(v.Value).Uint64()
	case gosnmp.TimeTicks:
		r.Kind = KindTimeTicks
		r.Num = gosnmp.ToBigInt(v.Value).Uint64()
	case gosnmp.OctetString, gosnmp.Opaque, gosnmp.BitString:
		r.Kind = KindString
		if b, ok := v.Value.([]byte); ok {
			r.Bytes = b
		} else if s, ok := v.Value.(string); ok {
			r.Bytes = []byte(s)
		}
	case gosnmp.ObjectIdentifier:
		r.Kind = KindOID
		r.Str = NormOID(fmt.Sprint(v.Value))
	case gosnmp.IPAddress:
		r.Kind = KindIP
		r.Str = fmt.Sprint(v.Value)
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView:
		r.Kind = KindNoSuch
	default:
		r.Kind = KindNull
	}
	return r
}

// ClassifyError turns gosnmp errors into messages a user can act on.
func ClassifyError(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "timeout") || strings.Contains(low, "request timeout"):
		return fmt.Errorf("timeout: no response (check host, port, firewall, community or v3 user)")
	case strings.Contains(low, "unknown user") || strings.Contains(low, "usmstatsunknownusernames"):
		return fmt.Errorf("unknown v3 user name")
	case strings.Contains(low, "wrong digest") || strings.Contains(low, "usmstatswrongdigests") || strings.Contains(low, "incoming packet is not authentic"):
		return fmt.Errorf("wrong digest: auth protocol or auth passphrase does not match")
	case strings.Contains(low, "decryption") || strings.Contains(low, "usmstatsdecryptionerrors"):
		return fmt.Errorf("decryption error: privacy protocol or privacy passphrase does not match")
	case strings.Contains(low, "unsupported security") || strings.Contains(low, "usmstatsunsupportedseclevels"):
		return fmt.Errorf("unsupported security level for this user")
	case strings.Contains(low, "not in time window") || strings.Contains(low, "usmstatsnotintimewindows"):
		return fmt.Errorf("not in time window (v3 engine boots/time mismatch)")
	}
	var ne net.Error
	if ok := asNetErr(err, &ne); ok && ne.Timeout() {
		return fmt.Errorf("timeout: no response")
	}
	return err
}

func asNetErr(err error, target *net.Error) bool {
	ne, ok := err.(net.Error)
	if ok {
		*target = ne
	}
	return ok
}

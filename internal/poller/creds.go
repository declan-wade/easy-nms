package poller

import (
	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/snmpc"
	"github.com/declan-wade/easy-nms/internal/store"
)

// Params builds SNMP connection parameters for host:port from a credential set.
func Params(box *secret.Box, c *store.Credential, host string, port int) (snmpc.Params, error) {
	p := snmpc.Params{Host: host, Port: port, Version: c.Version, V3User: c.V3User, SecLevel: c.SecLevel,
		AuthProto: c.AuthProto, PrivProto: c.PrivProto, Context: c.Context, Retries: 1}
	var err error
	if p.Community, err = box.Open(c.CommunityEnc); err != nil {
		return p, err
	}
	if p.AuthPass, err = box.Open(c.AuthPassEnc); err != nil {
		return p, err
	}
	if p.PrivPass, err = box.Open(c.PrivPassEnc); err != nil {
		return p, err
	}
	return p, nil
}

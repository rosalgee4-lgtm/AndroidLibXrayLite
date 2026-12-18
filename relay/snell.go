package relay

import (
	"context"
	"errors"
	"net"
	"strconv"

	obfs "github.com/metacubex/mihomo/transport/simple-obfs"
	"github.com/metacubex/mihomo/transport/snell"
)

// snellOutbound speaks Snell v1-v5 through mihomo's transport; v5 servers accept v4 clients.
type snellOutbound struct {
	cfg     Config
	psk     []byte
	version int
}

func newSnell(cfg Config) (outbound, error) {
	if cfg.Password == "" {
		return nil, errors.New("snell: psk is required")
	}
	version := cfg.SnellVersion
	if version == 0 {
		version = snell.DefaultSnellVersion
	}
	if version == snell.Version5 {
		version = snell.Version4
	}
	if version < snell.Version1 || version > snell.Version4 {
		return nil, errors.New("snell: unsupported version")
	}
	switch cfg.SnellObfs {
	case "", "http", "tls":
	default:
		return nil, errors.New("snell: unsupported obfs mode")
	}
	return &snellOutbound{cfg: cfg, psk: []byte(cfg.Password), version: version}, nil
}

func (o *snellOutbound) stream(ctx context.Context) (*snell.Snell, error) {
	conn, err := dialTCP(ctx, o.cfg.address())
	if err != nil {
		return nil, err
	}
	host := o.cfg.SnellObfsHost
	if host == "" {
		host = "bing.com"
	}
	switch o.cfg.SnellObfs {
	case "tls":
		conn = obfs.NewTLSObfs(conn, host)
	case "http":
		conn = obfs.NewHTTPObfs(conn, host, strconv.Itoa(o.cfg.Port))
	}
	return snell.StreamConn(conn, o.psk, o.version), nil
}

func (o *snellOutbound) DialTCP(ctx context.Context, destination string) (net.Conn, error) {
	host, portText, err := net.SplitHostPort(destination)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	conn, err := o.stream(ctx)
	if err != nil {
		return nil, err
	}
	if err := snell.WriteHeader(conn, host, uint16(port), o.version, false, nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (o *snellOutbound) DialUDP(ctx context.Context) (packetConn, error) {
	if o.version < snell.Version3 {
		return nil, errUDPUnsupported
	}
	conn, err := o.stream(ctx)
	if err != nil {
		return nil, err
	}
	err = snell.WriteUDPHeader(conn, o.version, nil)
	if err == nil && o.version >= snell.Version4 {
		err = conn.ReadReply()
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &netPacketConn{conn: snell.PacketConn(conn)}, nil
}

func (o *snellOutbound) Close() error { return nil }

package relay

import (
	"context"
	"net"
	"time"

	anytls "github.com/anytls/sing-anytls"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

type anytlsOutbound struct {
	client *anytls.Client
}

func newAnyTLS(cfg Config) (outbound, error) {
	client, err := anytls.NewClient(context.Background(), anytls.ClientConfig{
		Password:                 cfg.Password,
		IdleSessionCheckInterval: 30 * time.Second,
		IdleSessionTimeout:       30 * time.Second,
		DialOut: func(ctx context.Context) (net.Conn, error) {
			return dialSecure(ctx, cfg, nil)
		},
	})
	if err != nil {
		return nil, err
	}
	return &anytlsOutbound{client: client}, nil
}

func (o *anytlsOutbound) DialTCP(ctx context.Context, destination string) (net.Conn, error) {
	return o.client.CreateProxy(ctx, M.ParseSocksaddr(destination))
}

// DialUDP uses sing's UDP-over-TCP v2, the only UDP path AnyTLS defines.
func (o *anytlsOutbound) DialUDP(ctx context.Context) (packetConn, error) {
	conn, err := o.client.CreateProxy(ctx, uot.RequestDestination(uot.Version))
	if err != nil {
		return nil, err
	}
	// Not a connected request: each datagram names its own target, so the request's is a placeholder.
	request := uot.Request{Destination: M.ParseSocksaddr("0.0.0.0:0")}
	return &netPacketConn{conn: uot.NewLazyConn(conn, request)}, nil
}

func (o *anytlsOutbound) Close() error {
	return o.client.Close()
}

// netPacketConn adapts a net.PacketConn that addresses peers by net.Addr.
type netPacketConn struct {
	conn net.PacketConn
}

func (p *netPacketConn) WriteTo(payload []byte, destination string) (int, error) {
	// Socksaddr keeps a domain target intact; both UoT and Snell encode it by its String form.
	return p.conn.WriteTo(payload, M.ParseSocksaddr(destination))
}

func (p *netPacketConn) ReadFrom(buffer []byte) (int, string, error) {
	n, addr, err := p.conn.ReadFrom(buffer)
	if err != nil {
		return 0, "", err
	}
	return n, M.SocksaddrFromNet(addr).String(), nil
}

func (p *netPacketConn) Close() error { return p.conn.Close() }

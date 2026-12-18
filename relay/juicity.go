package relay

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/google/uuid"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
)

const (
	juicityTCP byte = 1
	juicityUDP byte = 3
)

// juicityOutbound multiplexes every stream over one authenticated QUIC connection.
type juicityOutbound struct {
	cfg  Config
	id   uuid.UUID
	mu   sync.Mutex
	conn *quic.Conn
}

func newJuicity(cfg Config) (outbound, error) {
	id, err := uuid.Parse(cfg.Username)
	if err != nil {
		return nil, errors.New("juicity: uuid is invalid")
	}
	if cfg.Password == "" {
		return nil, errors.New("juicity: password is required")
	}
	return &juicityOutbound{cfg: cfg, id: id}, nil
}

func (o *juicityOutbound) connection(ctx context.Context) (*quic.Conn, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn != nil && o.conn.Context().Err() == nil {
		return o.conn, nil
	}
	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()
	conn, err := quic.DialAddr(dialCtx, o.cfg.address(), &tls.Config{
		ServerName:         o.cfg.serverName(),
		InsecureSkipVerify: o.cfg.Insecure,
		NextProtos:         []string{"h3"},
	}, &quic.Config{KeepAlivePeriod: 15 * time.Second, MaxIdleTimeout: 60 * time.Second})
	if err != nil {
		return nil, err
	}
	if o.cfg.CongestionControl == "" || o.cfg.CongestionControl == "bbr" {
		congestion.UseBBR(conn, bbr.ProfileStandard)
	}
	if err := o.authenticate(conn); err != nil {
		_ = conn.CloseWithError(0, "")
		return nil, err
	}
	o.conn = conn
	return conn, nil
}

// authenticate sends 0x00 0x00, the uuid, and a TLS exporter token keyed by uuid and password.
func (o *juicityOutbound) authenticate(conn *quic.Conn) error {
	state := conn.ConnectionState().TLS
	token, err := state.ExportKeyingMaterial(string(o.id[:]), []byte(o.cfg.Password), 32)
	if err != nil {
		return err
	}
	stream, err := conn.OpenUniStream()
	if err != nil {
		return err
	}
	frame := append(append([]byte{0, 0}, o.id[:]...), token...)
	if _, err := stream.Write(frame); err != nil {
		return err
	}
	return stream.Close()
}

func (o *juicityOutbound) openStream(ctx context.Context, header []byte) (*quic.Stream, error) {
	conn, err := o.connection(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write(header); err != nil {
		stream.CancelWrite(0)
		stream.CancelRead(0)
		return nil, err
	}
	return stream, nil
}

func (o *juicityOutbound) DialTCP(ctx context.Context, destination string) (net.Conn, error) {
	header, err := appendSocksAddr([]byte{juicityTCP}, destination)
	if err != nil {
		return nil, err
	}
	stream, err := o.openStream(ctx, header)
	if err != nil {
		return nil, err
	}
	return &juicityConn{Stream: stream, conn: o.conn}, nil
}

// DialUDP opens a stream that names the network once and every datagram's address.
func (o *juicityOutbound) DialUDP(ctx context.Context) (packetConn, error) {
	header, _ := appendSocksAddr([]byte{juicityUDP}, "0.0.0.0:0")
	stream, err := o.openStream(ctx, header)
	if err != nil {
		return nil, err
	}
	return &juicityPacketConn{stream: stream}, nil
}

func (o *juicityOutbound) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn != nil {
		return o.conn.CloseWithError(0, "")
	}
	return nil
}

type juicityConn struct {
	*quic.Stream
	conn   *quic.Conn
	finish sync.Once
}

// CloseWrite sends FIN; CancelWrite after it would drop data still awaiting acknowledgement.
func (c *juicityConn) CloseWrite() error {
	var err error
	c.finish.Do(func() { err = c.Stream.Close() })
	return err
}

func (c *juicityConn) Close() error {
	c.finish.Do(func() { c.CancelWrite(0) })
	c.CancelRead(0)
	return nil
}

func (c *juicityConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *juicityConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

type juicityPacketConn struct {
	stream *quic.Stream
	wmu    sync.Mutex
}

func (p *juicityPacketConn) WriteTo(payload []byte, destination string) (int, error) {
	if len(payload) > 65535 {
		return 0, errors.New("juicity: datagram too large")
	}
	packet, err := appendSocksAddr(nil, destination)
	if err != nil {
		return 0, err
	}
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(payload)))
	packet = append(packet, payload...)
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if _, err := p.stream.Write(packet); err != nil {
		return 0, err
	}
	return len(payload), nil
}

func (p *juicityPacketConn) ReadFrom(buffer []byte) (int, string, error) {
	source, err := readSocksAddr(p.stream)
	if err != nil {
		return 0, "", err
	}
	var size [2]byte
	if _, err := io.ReadFull(p.stream, size[:]); err != nil {
		return 0, "", err
	}
	n := int(binary.BigEndian.Uint16(size[:]))
	if n > len(buffer) {
		if _, err := io.CopyN(io.Discard, p.stream, int64(n)); err != nil {
			return 0, "", err
		}
		return 0, source, nil
	}
	if _, err := io.ReadFull(p.stream, buffer[:n]); err != nil {
		return 0, "", err
	}
	return n, source, nil
}

func (p *juicityPacketConn) Close() error {
	p.stream.CancelRead(0)
	return p.stream.Close()
}

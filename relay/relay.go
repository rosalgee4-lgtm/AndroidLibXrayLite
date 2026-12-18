// Package relay runs a loopback SOCKS5 server whose connections leave through a protocol
// Xray-core does not speak (AnyTLS, NaiveProxy, Juicity, Snell); Xray chains to it.
package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// Config describes one upstream node. Fields that a protocol does not use are ignored.
type Config struct {
	Protocol          string   `json:"protocol"`
	Server            string   `json:"server"`
	Port              int      `json:"port"`
	Username          string   `json:"username"`
	Password          string   `json:"password"`
	Security          string   `json:"security"`
	SNI               string   `json:"sni"`
	Insecure          bool     `json:"insecure"`
	ALPN              []string `json:"alpn"`
	Fingerprint       string   `json:"fingerprint"`
	RealityPublicKey  string   `json:"realityPublicKey"`
	RealityShortID    string   `json:"realityShortId"`
	CongestionControl string   `json:"congestionControl"`
	SnellVersion      int      `json:"snellVersion"`
	SnellObfs         string   `json:"snellObfs"`
	SnellObfsHost     string   `json:"snellObfsHost"`
	UDP               bool     `json:"udp"`
	// ListenPort is the loopback port to serve on; 0 picks a free one.
	ListenPort int `json:"listenPort"`
	// The loopback SOCKS5 listener demands these so other apps on the device cannot use it.
	SocksUser string `json:"socksUser"`
	SocksPass string `json:"socksPass"`
}

func ParseConfig(raw string) (Config, error) {
	var cfg Config
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return cfg, fmt.Errorf("relay config: %w", err)
	}
	if cfg.Server == "" || cfg.Port <= 0 || cfg.Port > 65535 {
		return cfg, errors.New("relay config: server and port are required")
	}
	return cfg, nil
}

func (c Config) address() string {
	return net.JoinHostPort(c.Server, strconv.Itoa(c.Port))
}

func (c Config) serverName() string {
	if c.SNI != "" {
		return c.SNI
	}
	return c.Server
}

// packetConn carries datagrams to and from SOCKS-style "host:port" destinations.
type packetConn interface {
	WriteTo(payload []byte, destination string) (int, error)
	ReadFrom(buffer []byte) (int, string, error)
	Close() error
}

type outbound interface {
	DialTCP(ctx context.Context, destination string) (net.Conn, error)
	// DialUDP returns errUDPUnsupported when the protocol has no UDP path.
	DialUDP(ctx context.Context) (packetConn, error)
	Close() error
}

var errUDPUnsupported = errors.New("relay: protocol has no UDP support")

const dialTimeout = 15 * time.Second

func newOutbound(cfg Config) (outbound, error) {
	switch cfg.Protocol {
	case "anytls":
		return newAnyTLS(cfg)
	case "naive":
		return newNaive(cfg)
	case "juicity":
		return newJuicity(cfg)
	case "snell":
		return newSnell(cfg)
	default:
		return nil, fmt.Errorf("relay: unknown protocol %q", cfg.Protocol)
	}
}

// Server is one running relay.
type Server struct {
	cfg      Config
	out      outbound
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
}

// Start listens on a free loopback port and serves until Close.
func Start(cfg Config) (*Server, error) {
	out, err := newOutbound(cfg)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.ListenPort)))
	if err != nil {
		_ = out.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, out: out, listener: listener, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *Server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

func (s *Server) Close() error {
	s.cancel()
	err := s.listener.Close()
	s.mu.Lock()
	for conn := range s.conns {
		_ = conn.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	_ = s.out.Close()
	return err
}

func (s *Server) track(conn net.Conn, add bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		if s.ctx.Err() != nil {
			return false
		}
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
	return true
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		if !s.track(conn, true) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.track(conn, false)
			defer conn.Close()
			s.handle(conn)
		}()
	}
}

// pipe copies both ways and half-closes each direction when its source ends.
func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	copyHalf := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
		done <- struct{}{}
	}
	go copyHalf(a, b)
	go copyHalf(b, a)
	<-done
	<-done
}

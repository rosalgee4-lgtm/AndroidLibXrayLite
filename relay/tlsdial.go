package relay

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	utls "github.com/refraction-networking/utls"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet/reality"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func dialTCP(ctx context.Context, address string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: dialTimeout}
	return dialer.DialContext(ctx, "tcp", address)
}

func fingerprintOf(cfg Config) *utls.ClientHelloID {
	name := cfg.Fingerprint
	if name == "" {
		name = "chrome"
	}
	if id := xtls.GetFingerprint(name); id != nil {
		return id
	}
	return &utls.HelloChrome_Auto
}

// dialSecure opens the TLS or REALITY layer a TCP-based protocol runs on.
func dialSecure(ctx context.Context, cfg Config, alpn []string) (net.Conn, error) {
	raw, err := dialTCP(ctx, cfg.address())
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(cfg.Security, "reality") {
		conn, err := dialReality(ctx, raw, cfg)
		if err != nil {
			_ = raw.Close()
		}
		return conn, err
	}
	if len(cfg.ALPN) > 0 {
		alpn = cfg.ALPN
	}
	conn := utls.UClient(raw, &utls.Config{
		ServerName:         cfg.serverName(),
		InsecureSkipVerify: cfg.Insecure,
		NextProtos:         alpn,
	}, *fingerprintOf(cfg))
	if err := conn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	// The fingerprint's own ALPN list would win otherwise; the protocol needs exactly ours.
	if len(alpn) > 0 {
		for _, ext := range conn.Extensions {
			if alpnExt, ok := ext.(*utls.ALPNExtension); ok {
				alpnExt.AlpnProtocols = alpn
			}
		}
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func dialReality(ctx context.Context, raw net.Conn, cfg Config) (net.Conn, error) {
	publicKey, err := base64.RawURLEncoding.DecodeString(cfg.RealityPublicKey)
	if err != nil || len(publicKey) != 32 {
		return nil, fmt.Errorf("reality: bad public key")
	}
	shortID := make([]byte, 8)
	if cfg.RealityShortID != "" {
		decoded, err := hex.DecodeString(cfg.RealityShortID)
		if err != nil || len(decoded) > 8 {
			return nil, fmt.Errorf("reality: bad short id")
		}
		copy(shortID, decoded)
	}
	fingerprint := cfg.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	return reality.UClient(raw, &reality.Config{
		ServerName:  cfg.serverName(),
		Fingerprint: fingerprint,
		PublicKey:   publicKey,
		ShortId:     shortID,
	}, ctx, xnet.TCPDestination(xnet.ParseAddress(cfg.Server), xnet.Port(cfg.Port)))
}

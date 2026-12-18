package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// TestPanelInterop drives every client against 3x-ui's own servers; it needs that panel's
// devserver (RELAY_DEVSERVER_PBK set to its REALITY key) and an HTTP target in RELAY_HTTP_TARGET.
func TestPanelInterop(t *testing.T) {
	pbk := os.Getenv("RELAY_DEVSERVER_PBK")
	target := os.Getenv("RELAY_HTTP_TARGET")
	if pbk == "" || target == "" {
		t.Skip("RELAY_DEVSERVER_PBK / RELAY_HTTP_TARGET are not set")
	}
	const uuid, secret = "a0000000-0000-4000-8000-000000000001", "dev-secret"
	cases := []struct {
		name string
		cfg  Config
	}{
		{"anytls-tls", Config{Protocol: "anytls", Port: 20001, Password: secret, SNI: "relay.test", Insecure: true, UDP: true}},
		{"anytls-reality", Config{Protocol: "anytls", Port: 20002, Password: secret, Security: "reality", SNI: "relay.test", RealityPublicKey: pbk, RealityShortID: "0123456789abcdef", UDP: true}},
		{"naive", Config{Protocol: "naive", Port: 20003, Username: uuid, Password: secret, SNI: "relay.test", Insecure: true}},
		{"juicity", Config{Protocol: "juicity", Port: 20004, Username: uuid, Password: secret, SNI: "relay.test", Insecure: true, CongestionControl: "bbr", UDP: true}},
		{"snell-v4", Config{Protocol: "snell", Port: 20005, Password: secret, SnellVersion: 4, UDP: true}},
		{"snell-v5", Config{Protocol: "snell", Port: 20006, Password: secret, SnellVersion: 5, UDP: true}},
		{"snell-http", Config{Protocol: "snell", Port: 20007, Password: secret, SnellVersion: 4, SnellObfs: "http", SnellObfsHost: "bing.com", UDP: true}},
		{"snell-tls", Config{Protocol: "snell", Port: 20008, Password: secret, SnellVersion: 4, SnellObfs: "tls", SnellObfsHost: "bing.com", UDP: true}},
	}
	want := fetch(t, http.DefaultClient, target)
	echo := udpEcho(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.Server, cfg.SocksUser, cfg.SocksPass = "127.0.0.1", "u", "p"
			server, err := Start(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer server.Close()
			address := "127.0.0.1:" + strconv.Itoa(server.Port())
			dialer, err := proxy.SOCKS5("tcp", address, &proxy.Auth{User: "u", Password: "p"}, proxy.Direct)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Dial: dialer.Dial, DisableKeepAlives: true}}
			for round := 0; round < 3; round++ {
				if got := fetch(t, client, target); got != want {
					t.Fatalf("round %d: body hash %x, want %x", round, got, want)
				}
			}
			if cfg.UDP {
				if err := udpRoundTrip(address, echo); err != nil {
					t.Fatalf("udp: %v", err)
				}
			}
		})
	}
}

func fetch(t *testing.T, client *http.Client, target string) [32]byte {
	t.Helper()
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return sha256.Sum256(body)
}

func udpEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := conn.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buffer[:n], from)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr)
}

// udpRoundTrip performs a SOCKS5 UDP ASSOCIATE with user/password auth and echoes one datagram.
func udpRoundTrip(socks string, echo *net.UDPAddr) error {
	control, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		return err
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(20 * time.Second))
	reply := make([]byte, 512)
	if _, err := control.Write([]byte{5, 1, 2}); err != nil {
		return err
	}
	if _, err := io.ReadFull(control, reply[:2]); err != nil {
		return err
	}
	if _, err := control.Write([]byte{1, 1, 'u', 1, 'p'}); err != nil {
		return err
	}
	if _, err := io.ReadFull(control, reply[:2]); err != nil || reply[1] != 0 {
		return io.ErrUnexpectedEOF
	}
	if _, err := control.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(control, reply[:10]); err != nil {
		return err
	}
	if reply[1] != 0 {
		return &net.OpError{Op: "associate", Err: io.EOF}
	}
	relayAddr := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(binary.BigEndian.Uint16(reply[8:10]))}
	conn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	payload := bytes.Repeat([]byte("ping-"), 200)
	packet := append([]byte{0, 0, 0, 1}, echo.IP.To4()...)
	packet = binary.BigEndian.AppendUint16(packet, uint16(echo.Port))
	packet = append(packet, payload...)
	buffer := make([]byte, 65535)
	for attempt := 0; attempt < 5; attempt++ {
		if _, err := conn.Write(packet); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buffer)
		if err != nil {
			continue
		}
		if n < 10 || !bytes.Equal(buffer[10:n], payload) {
			return io.ErrShortBuffer
		}
		return nil
	}
	return os.ErrDeadlineExceeded
}

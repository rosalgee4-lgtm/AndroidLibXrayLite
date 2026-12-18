package relay

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// fakeOutbound records the destinations it is asked for and echoes everything back.
type fakeOutbound struct {
	mu   sync.Mutex
	tcp  []string
	sent []string
}

func (f *fakeOutbound) DialTCP(_ context.Context, destination string) (net.Conn, error) {
	f.mu.Lock()
	f.tcp = append(f.tcp, destination)
	f.mu.Unlock()
	if destination == "refused.test:1" {
		return nil, errors.New("refused")
	}
	client, server := net.Pipe()
	go func() { _, _ = io.Copy(server, server) }()
	return client, nil
}

func (f *fakeOutbound) DialUDP(context.Context) (packetConn, error) {
	return &echoPackets{owner: f, queue: make(chan [2]string, 8)}, nil
}

func (f *fakeOutbound) Close() error { return nil }

func (f *fakeOutbound) snapshot() (tcp, sent []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tcp...), append([]string(nil), f.sent...)
}

type echoPackets struct {
	owner *fakeOutbound
	queue chan [2]string
}

func (e *echoPackets) WriteTo(payload []byte, destination string) (int, error) {
	e.owner.mu.Lock()
	e.owner.sent = append(e.owner.sent, destination)
	e.owner.mu.Unlock()
	e.queue <- [2]string{destination, string(payload)}
	return len(payload), nil
}

func (e *echoPackets) ReadFrom(buffer []byte) (int, string, error) {
	packet, ok := <-e.queue
	if !ok {
		return 0, "", io.EOF
	}
	return copy(buffer, packet[1]), packet[0], nil
}

func (e *echoPackets) Close() error {
	defer func() { _ = recover() }()
	close(e.queue)
	return nil
}

func startFake(t *testing.T, cfg Config) (*Server, *fakeOutbound) {
	t.Helper()
	fake := &fakeOutbound{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{cfg: cfg, out: fake, listener: listener, ctx: ctx, cancel: cancel, conns: map[net.Conn]struct{}{}}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(func() { _ = s.Close() })
	return s, fake
}

func TestConnectNeedsTheConfiguredCredentials(t *testing.T) {
	server, fake := startFake(t, Config{SocksUser: "user", SocksPass: "secret"})
	address := "127.0.0.1:" + strconv.Itoa(server.Port())

	wrong, _ := proxy.SOCKS5("tcp", address, &proxy.Auth{User: "user", Password: "nope"}, proxy.Direct)
	if _, err := wrong.Dial("tcp", "example.test:80"); err == nil {
		t.Fatal("a wrong password was accepted")
	}
	anonymous, _ := proxy.SOCKS5("tcp", address, nil, proxy.Direct)
	if _, err := anonymous.Dial("tcp", "example.test:80"); err == nil {
		t.Fatal("a client without credentials was accepted")
	}
	if tcp, _ := fake.snapshot(); len(tcp) != 0 {
		t.Fatalf("an unauthenticated client reached the upstream: %v", tcp)
	}

	right, _ := proxy.SOCKS5("tcp", address, &proxy.Auth{User: "user", Password: "secret"}, proxy.Direct)
	conn, err := right.Dial("tcp", "example.test:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hello" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if tcp, _ := fake.snapshot(); tcp[0] != "example.test:80" {
		t.Fatalf("upstream asked for %q", tcp[0])
	}
}

func TestConnectReportsAnUpstreamFailure(t *testing.T) {
	server, _ := startFake(t, Config{})
	dialer, _ := proxy.SOCKS5("tcp", "127.0.0.1:"+strconv.Itoa(server.Port()), nil, proxy.Direct)
	if _, err := dialer.Dial("tcp", "refused.test:1"); err == nil {
		t.Fatal("a refused upstream dial was reported as success")
	}
}

func TestUDPAssociateCarriesDomainAndIPv6Targets(t *testing.T) {
	server, fake := startFake(t, Config{UDP: true})
	control, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(server.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	_ = control.SetDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 10)
	mustWrite(t, control, []byte{5, 1, 0})
	mustRead(t, control, reply[:2])
	mustWrite(t, control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	mustRead(t, control, reply)
	if reply[1] != 0 {
		t.Fatalf("associate refused: %v", reply)
	}
	relayAddr := &net.UDPAddr{IP: net.IP(reply[4:8]), Port: int(reply[8])<<8 | int(reply[9])}
	conn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	for _, destination := range []string{"dns.example:53", "[2001:db8::1]:443"} {
		header, err := appendSocksAddr([]byte{0, 0, 0}, destination)
		if err != nil {
			t.Fatal(err)
		}
		mustWrite(t, conn, append(header, "payload"...))
		buffer := make([]byte, 512)
		n, err := conn.Read(buffer)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buffer[:n], append(header, "payload"...)) {
			t.Fatalf("%s: reply %x", destination, buffer[:n])
		}
	}
	if _, sent := fake.snapshot(); sent[0] != "dns.example:53" || sent[1] != "[2001:db8::1]:443" {
		t.Fatalf("upstream targets = %v", sent)
	}
}

func TestUDPAssociateIsRefusedWithoutUDP(t *testing.T) {
	server, _ := startFake(t, Config{})
	control, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(server.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	reply := make([]byte, 10)
	mustWrite(t, control, []byte{5, 1, 0})
	mustRead(t, control, reply[:2])
	mustWrite(t, control, []byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
	mustRead(t, control, reply)
	if reply[1] != replyCmdUnsup {
		t.Fatalf("reply code = %d, want %d", reply[1], replyCmdUnsup)
	}
}

func TestNaivePaddingRoundTrips(t *testing.T) {
	var wire bytes.Buffer
	writer := newPaddedWriter(&wire)
	var want []byte
	for i := 0; i < 12; i++ {
		chunk := bytes.Repeat([]byte{byte('a' + i)}, 100+i)
		want = append(want, chunk...)
		if _, err := writer.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if wire.Len() <= len(want)+8*paddedFrameHeader-1 {
		t.Fatalf("wire carried %d bytes for %d of payload: the first frames were not framed", wire.Len(), len(want))
	}
	got, err := io.ReadAll(newPaddedReader(&wire))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("padded stream did not round-trip")
	}
}

func TestPaddingHeaderValueIsNaiveShaped(t *testing.T) {
	for i := 0; i < 50; i++ {
		value := paddingHeaderValue()
		if len(value) < 30 || len(value) > 61 {
			t.Fatalf("length %d outside NaiveProxy's 30-61", len(value))
		}
		if !bytes.ContainsAny([]byte(value[:16]), paddingHeaderChars) || value[16:] != string(bytes.Repeat([]byte{'~'}, len(value)-16)) {
			t.Fatalf("unexpected shape %q", value)
		}
	}
}

func TestParseConfigRejectsMissingEndpoint(t *testing.T) {
	if _, err := ParseConfig(`{"protocol":"snell","password":"x"}`); err == nil {
		t.Fatal("a config without server and port was accepted")
	}
	if _, err := Start(Config{Protocol: "vmess", Server: "x", Port: 1}); err == nil {
		t.Fatal("an unknown protocol was accepted")
	}
}

func mustWrite(t *testing.T, w io.Writer, b []byte) {
	t.Helper()
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
}

func mustRead(t *testing.T, r io.Reader, b []byte) {
	t.Helper()
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
}

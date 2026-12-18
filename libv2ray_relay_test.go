package libv2ray

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"testing"
	"time"
)

const snellRelayConfig = `{"protocol":"snell","server":"127.0.0.1","port":%d,"password":"dev-secret","snellVersion":4,"udp":true,"socksUser":"u","socksPass":"p"}`

func refusesConnections(port int32) bool {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(int(port)), time.Second)
	if err == nil {
		_ = conn.Close()
		return false
	}
	return true
}

func TestStopLoopClosesRelaysEvenWithoutACore(t *testing.T) {
	controller := NewCoreController(nil)
	port, err := controller.StartRelay(fmt.Sprintf(snellRelayConfig, 9))
	if err != nil {
		t.Fatal(err)
	}
	if refusesConnections(port) {
		t.Fatal("relay is not listening")
	}
	if err := controller.StopLoop(); err != nil {
		t.Fatal(err)
	}
	if !refusesConnections(port) {
		t.Fatal("relay still listens after StopLoop")
	}
}

func TestFailedStartLoopClosesItsRelays(t *testing.T) {
	controller := NewCoreController(nil)
	port, err := controller.StartRelay(fmt.Sprintf(snellRelayConfig, 9))
	if err != nil {
		t.Fatal(err)
	}
	if err := controller.StartLoop("{not json", 0); err == nil {
		t.Fatal("a broken config started")
	}
	if !refusesConnections(port) {
		t.Fatal("relay outlived the failed start")
	}
}

func TestStartRelayRequiresCredentials(t *testing.T) {
	controller := NewCoreController(nil)
	if _, err := controller.StartRelay(`{"protocol":"snell","server":"127.0.0.1","port":9,"password":"x"}`); err == nil {
		t.Fatal("a relay without SOCKS credentials was started")
	}
}

// TestXrayChainsThroughRelay runs a real core whose proxy outbound is the relay; it needs
// 3x-ui's relay devserver (Snell v4 on 20005) and an HTTP target in RELAY_HTTP_TARGET.
func TestXrayChainsThroughRelay(t *testing.T) {
	target := os.Getenv("RELAY_HTTP_TARGET")
	if target == "" {
		t.Skip("RELAY_HTTP_TARGET is not set")
	}
	controller := NewCoreController(nil)
	defer controller.StopLoop()
	relayPort, err := controller.StartRelay(fmt.Sprintf(snellRelayConfig, 20005))
	if err != nil {
		t.Fatal(err)
	}
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	inbound := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	config := fmt.Sprintf(`{
	  "inbounds": [{"listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"udp": true}}],
	  "outbounds": [{"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d, "users": [{"user": "u", "pass": "p"}]}]}}]
	}`, inbound, relayPort)
	if err := controller.StartLoop(config, 0); err != nil {
		t.Fatal(err)
	}
	proxyURL, _ := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(inbound))
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	direct, err := http.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := io.ReadAll(direct.Body)
	_ = direct.Body.Close()
	response, err := client.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if sha256.Sum256(got) != sha256.Sum256(want) {
		t.Fatalf("got %d bytes through the chain, want %d", len(got), len(want))
	}
}

func TestStartRelayHonoursTheRequestedPort(t *testing.T) {
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	want := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	controller := NewCoreController(nil)
	defer controller.StopLoop()
	config := fmt.Sprintf(`{"protocol":"snell","server":"127.0.0.1","port":9,"password":"x","listenPort":%d,"socksUser":"u","socksPass":"p"}`, want)
	got, err := controller.StartRelay(config)
	if err != nil {
		t.Fatal(err)
	}
	if int(got) != want {
		t.Fatalf("relay listens on %d, want %d", got, want)
	}
}

func TestMeasureOutboundDelayWithRelaysRejectsABrokenRelayList(t *testing.T) {
	if _, err := MeasureOutboundDelayWithRelays("{}", "not json", "http://127.0.0.1/"); err == nil {
		t.Fatal("a broken relay list was accepted")
	}
}

// TestMeasureOutboundDelayWithRelays probes through a relay that only exists for the probe.
func TestMeasureOutboundDelayWithRelays(t *testing.T) {
	target := os.Getenv("RELAY_HTTP_TARGET")
	if target == "" {
		t.Skip("RELAY_HTTP_TARGET is not set")
	}
	listener, _ := net.Listen("tcp", "127.0.0.1:0")
	relayPort := listener.Addr().(*net.TCPAddr).Port
	_ = listener.Close()
	relays := fmt.Sprintf(`[{"protocol":"snell","server":"127.0.0.1","port":20005,"password":"dev-secret","snellVersion":4,"listenPort":%d,"socksUser":"u","socksPass":"p"}]`, relayPort)
	config := fmt.Sprintf(`{"outbounds": [{"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "127.0.0.1", "port": %d, "users": [{"user": "u", "pass": "p"}]}]}}]}`, relayPort)
	delay, err := MeasureOutboundDelayWithRelays(config, relays, target)
	if err != nil || delay < 0 {
		t.Fatalf("delay = %d, err = %v", delay, err)
	}
	if !refusesConnections(int32(relayPort)) {
		t.Fatal("the probe's relay outlived it")
	}
}

package libv2ray

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/2dust/AndroidLibXrayLite/relay"
)

// StartRelay starts a loopback SOCKS5 relay for a protocol Xray-core does not speak and returns
// its port; the core config chains to it with a socks outbound. Relays live until StopLoop.
func (x *CoreController) StartRelay(configJSON string) (int32, error) {
	cfg, err := relay.ParseConfig(configJSON)
	if err != nil {
		return 0, err
	}
	if cfg.SocksUser == "" || cfg.SocksPass == "" {
		return 0, errors.New("relay: socksUser and socksPass are required")
	}
	server, err := relay.Start(cfg)
	if err != nil {
		return 0, err
	}
	x.mu.Lock()
	x.relays = append(x.relays, server)
	x.mu.Unlock()
	return int32(server.Port()), nil
}

// closeRelays must run with mu held.
func (x *CoreController) closeRelays() {
	for _, server := range x.relays {
		_ = server.Close()
	}
	x.relays = nil
}

// MeasureOutboundDelayWithRelays is MeasureOutboundDelay for a config whose outbounds chain to
// relays; relaysJSON is a JSON array of relay configs, each with its listenPort set.
func MeasureOutboundDelayWithRelays(configContent string, relaysJSON string, url string) (int64, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(relaysJSON), &raw); err != nil {
		return -1, fmt.Errorf("relays: %w", err)
	}
	var servers []*relay.Server
	defer func() {
		for _, server := range servers {
			_ = server.Close()
		}
	}()
	for _, item := range raw {
		cfg, err := relay.ParseConfig(string(item))
		if err != nil {
			return -1, err
		}
		server, err := relay.Start(cfg)
		if err != nil {
			return -1, err
		}
		servers = append(servers, server)
	}
	return MeasureOutboundDelay(configContent, url)
}

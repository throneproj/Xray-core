package internet

import (
	"context"
	"strings"
	"testing"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
)

func TestBindEgress(t *testing.T) {
	remote := net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)
	cases := []struct {
		name    string
		iface   string
		mark    uint32
		sockopt *SocketConfig
		want    *SocketConfig
	}{
		{"no config", "eth0", 42, nil, &SocketConfig{Interface: "eth0", Mark: 42}},
		{"other options stay", "eth0", 42, &SocketConfig{Tfo: 1}, &SocketConfig{Interface: "eth0", Mark: 42, Tfo: 1}},
		{"zero mark keeps the config's own", "eth0", 0, &SocketConfig{Mark: 7}, &SocketConfig{Interface: "eth0", Mark: 7}},
		{"mark replaces the config's own", "eth0", 42, &SocketConfig{Mark: 7}, &SocketConfig{Interface: "eth0", Mark: 42}},
		{"pinned interface", "eth0", 42, &SocketConfig{Interface: "ygg0"}, &SocketConfig{Interface: "ygg0", Mark: 42}},
		{"pinned without a default", "", 42, &SocketConfig{Interface: "ygg0"}, &SocketConfig{Interface: "ygg0", Mark: 42}},
		{"no default", "", 42, &SocketConfig{Tfo: 1}, nil},
	}
	for _, c := range cases {
		w := new(ThroneWiring)
		if got, err := w.bindEgress(remote, c.sockopt); err != nil || got != c.sockopt {
			t.Errorf("%s: before SetEgress got %v, %v, want the config untouched", c.name, got, err)
		}
		w.SetEgress("wlan0", 1)
		w.SetEgress(c.iface, c.mark)
		original := proto.Clone(c.sockopt)
		got, err := w.bindEgress(remote, c.sockopt)
		if (err != nil) != (c.want == nil) || !proto.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v, want %v", c.name, got, err, c.want)
		}
		if !proto.Equal(c.sockopt, original) {
			t.Errorf("%s: the caller's config changed to %v", c.name, c.sockopt)
		}
	}

	w := new(ThroneWiring)
	w.SetEgress("", 42)
	if _, err := w.bindEgress(net.TCPDestination(net.LocalHostIP, 1080), nil); err != nil {
		t.Errorf("loopback without a default interface: %v", err)
	}
}

// The transports of an outbound dial with contexts of their own, which do not carry its instance.
func TestFinalMaskDialsWithItsInstance(t *testing.T) {
	w := new(ThroneWiring)
	w.SetEgress("", 0)
	fm := FinalMask{OwnerCtx: ContextWithThroneWiring(context.Background(), w)}
	remote := net.TCPDestination(net.ParseAddress("192.0.2.1"), 443)
	if _, err := fm.DialTCP(context.Background(), remote); err == nil || !strings.Contains(err.Error(), "no default interface") {
		t.Errorf("DialTCP: %v", err)
	}
	remote.Network = net.Network_UDP
	if _, err := fm.DialUDP(context.Background(), remote); err == nil || !strings.Contains(err.Error(), "no default interface") {
		t.Errorf("DialUDP: %v", err)
	}
}

type fakeDNSClient struct {
	dns.Client
	id string
}

type fakeOutboundManager struct {
	outbound.Manager
	id string
}

// A second instance, such as that of a URL test, must not take over the dials of the first.
func TestInstancesKeepTheirFeatures(t *testing.T) {
	client, manager := defaultWiring.features()
	t.Cleanup(func() { defaultWiring.setFeatures(client, manager) })

	contexts := make(map[string]context.Context)
	for _, id := range []string{"first", "second"} {
		contexts[id] = ContextWithThroneWiring(context.Background(), new(ThroneWiring))
		InitSystemDialer(contexts[id], &fakeDNSClient{id: id}, &fakeOutboundManager{id: id})
	}
	contexts["last"] = context.Background()
	for name, want := range map[string]string{"first": "first", "second": "second", "last": "second"} {
		dc, om := ThroneWiringFromContext(contexts[name]).features()
		if got := dc.(*fakeDNSClient).id; got != want {
			t.Errorf("%s: DNS client of %s, want %s", name, got, want)
		}
		if got := om.(*fakeOutboundManager).id; got != want {
			t.Errorf("%s: outbound manager of %s, want %s", name, got, want)
		}
	}
}

func TestIsLoopbackAddress(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:443":     true,
		"127.1.1.1:53":      true,
		"[::1]:443":         true,
		"127.0.0.1":         true,
		"::1":               true,
		"1.2.3.4:443":       false,
		"[2001:db8::1]:443": false,
		"example.com:443":   false,
		"":                  false,
	}
	for address, want := range cases {
		if got := isLoopbackAddress(address); got != want {
			t.Errorf("isLoopbackAddress(%q) = %v, want %v", address, got, want)
		}
	}
}

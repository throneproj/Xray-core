package internet

import (
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"weak"

	"github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/outbound"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"google.golang.org/protobuf/proto"
)

// ThroneWiring is what the sockets an instance dials depend on besides their own
// config: its DNS client and outbound manager, and what Throne sets on it, the
// egress interface and mark and the resolver of outbound server domains. The
// context of the instance carries it, so instances in one process stay apart.
type ThroneWiring struct {
	access sync.RWMutex

	dnsClient dns.Client
	obm       outbound.Manager

	bound bool
	iface string
	mark  uint32

	resolver dns.Client
	strategy DomainStrategy

	closed  bool
	sockets []func() io.Closer
	sweepAt int
}

// DialSystem calls system dialer to create a network connection.
func DialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	wiring := ThroneWiringFromContext(ctx)
	sockopt, err := wiring.bindEgress(dest, sockopt)
	if err != nil {
		return nil, err
	}
	conn, err := dialSystem(ctx, dest, sockopt)
	if err != nil {
		return nil, err
	}
	if !wiring.own(conn) {
		conn.Close()
		return nil, errClosed
	}
	return conn, nil
}

var errClosed = errors.New("throne: instance closed")

// own has Close close conn as well. It reports false when w is closed already. The
// reference is weak: some transports leave an abandoned connection to the GC.
func (w *ThroneWiring) own(conn net.Conn) bool {
	var socket func() io.Closer
	switch c := conn.(type) {
	case *net.TCPConn:
		socket = weakCloser(c)
	case *net.PacketConnWrapper:
		if c, ok := c.PacketConn.(*net.UDPConn); ok {
			socket = weakCloser(c)
		}
	}
	w.access.Lock()
	defer w.access.Unlock()
	if w.closed {
		return false
	}
	if socket == nil {
		return true
	}
	if len(w.sockets) >= w.sweepAt {
		w.sockets = slices.DeleteFunc(w.sockets, func(socket func() io.Closer) bool { return socket() == nil })
		w.sweepAt = 2*len(w.sockets) + 64
	}
	w.sockets = append(w.sockets, socket)
	return true
}

func weakCloser[T any, P interface {
	*T
	io.Closer
}](closer P) func() io.Closer {
	pointer := weak.Make((*T)(closer))
	return func() io.Closer {
		if closer := pointer.Value(); closer != nil {
			return P(closer)
		}
		return nil
	}
}

// Close closes the sockets that are still open and fails every later dial. Some
// transports leave sockets open when their instance closes, and outbounds go on
// retrying, both of which would outlast a profile test.
func (w *ThroneWiring) Close() {
	w.access.Lock()
	w.closed = true
	sockets := w.sockets
	w.sockets = nil
	w.access.Unlock()
	for _, socket := range sockets {
		if closer := socket(); closer != nil {
			closer.Close()
		}
	}
}

// SetEgress has every dial from now on bind to the interface name, unless its
// sockopt names one itself, and carry mark. With an empty name, meaning there is
// no default interface, dials fail instead of leaving on the default route, which
// can be a TUN leading back here. A zero mark leaves the one of the sockopt alone.
//
// The mark is not optional next to a sing-box TUN with auto_redirect: that one
// redirects by destination address, whatever the interface, except for its mark.
func (w *ThroneWiring) SetEgress(name string, mark uint32) {
	w.access.Lock()
	defer w.access.Unlock()
	w.bound, w.iface, w.mark = true, name, mark
}

// SetOutboundDNS has dials resolve domains with resolver and strategy when their
// sockopt has no domain strategy. A nil resolver leaves them to the system again.
func (w *ThroneWiring) SetOutboundDNS(resolver dns.Client, strategy DomainStrategy) {
	w.access.Lock()
	defer w.access.Unlock()
	w.resolver, w.strategy = resolver, strategy
}

func (w *ThroneWiring) setFeatures(dc dns.Client, om outbound.Manager) {
	w.access.Lock()
	defer w.access.Unlock()
	w.dnsClient, w.obm = dc, om
}

func (w *ThroneWiring) features() (dns.Client, outbound.Manager) {
	w.access.RLock()
	defer w.access.RUnlock()
	return w.dnsClient, w.obm
}

func (w *ThroneWiring) outboundDNS() (dns.Client, DomainStrategy) {
	w.access.RLock()
	defer w.access.RUnlock()
	return w.resolver, w.strategy
}

// bindEgress returns sockopt with the egress interface and mark for a dial to dest.
func (w *ThroneWiring) bindEgress(dest net.Destination, sockopt *SocketConfig) (*SocketConfig, error) {
	w.access.RLock()
	closed, bound, iface, mark := w.closed, w.bound, w.iface, w.mark
	w.access.RUnlock()
	if closed {
		return nil, errClosed
	}
	if !bound {
		return sockopt, nil
	}
	if sockopt.GetInterface() != "" {
		iface = sockopt.GetInterface()
	}
	if iface == "" && !(dest.Address.Family().IsIP() && dest.Address.IP().IsLoopback()) {
		return nil, errors.New("throne: no default interface available to bind egress")
	}
	if sockopt == nil {
		sockopt = new(SocketConfig)
	} else {
		sockopt = proto.Clone(sockopt).(*SocketConfig)
	}
	sockopt.Interface = iface
	if mark != 0 {
		sockopt.Mark = int32(mark)
	}
	return sockopt, nil
}

// defaultWiring serves dials without an instance, with the features of the last one.
var defaultWiring ThroneWiring

type throneWiringKey struct{}

func ContextWithThroneWiring(ctx context.Context, w *ThroneWiring) context.Context {
	return context.WithValue(ctx, throneWiringKey{}, w)
}

func ThroneWiringFromContext(ctx context.Context) *ThroneWiring {
	if w, _ := ctx.Value(throneWiringKey{}).(*ThroneWiring); w != nil {
		return w
	}
	return &defaultWiring
}

// ParseDomainStrategy maps the name of a domain strategy, such as "UseIPv4v6", to
// its value. An unknown one is USE_IP.
func ParseDomainStrategy(s string) DomainStrategy {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "asis":
		return DomainStrategy_AS_IS
	case "useip":
		return DomainStrategy_USE_IP
	case "useipv4", "useip4":
		return DomainStrategy_USE_IP4
	case "useipv6", "useip6":
		return DomainStrategy_USE_IP6
	case "useipv4v6", "useip46":
		return DomainStrategy_USE_IP46
	case "useipv6v4", "useip64":
		return DomainStrategy_USE_IP64
	case "forceip":
		return DomainStrategy_FORCE_IP
	case "forceipv4", "forceip4":
		return DomainStrategy_FORCE_IP4
	case "forceipv6", "forceip6":
		return DomainStrategy_FORCE_IP6
	case "forceipv4v6", "forceip46":
		return DomainStrategy_FORCE_IP46
	case "forceipv6v4", "forceip64":
		return DomainStrategy_FORCE_IP64
	default:
		return DomainStrategy_USE_IP
	}
}

// isLoopbackAddress reports whether address, the resolved peer of a socket as
// host:port, is on this host. Binding such a socket to another interface breaks it:
// Windows refuses the connection, Linux and macOS send it out to nowhere.
func isLoopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// dialInOrder tries ips one by one. The answers of the outbound resolver keep their
// order until they expire, and so do the addresses that connections end up on.
func dialInOrder(ctx context.Context, src net.Address, ips []net.IP, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	var firstErr error
	for _, ip := range ips {
		dest.Address = net.IPAddress(ip)
		errors.LogInfo(ctx, "replace destination with "+dest.String())
		conn, err := effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
		if err == nil {
			return conn, nil
		}
		errors.LogInfoInner(ctx, err, "failed to dial "+dest.String())
		if firstErr == nil {
			firstErr = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, firstErr
}

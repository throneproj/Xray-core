package internet

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/outbound"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/pipe"
)

// Dialer is the interface for dialing outbound connections.
type Dialer interface {
	// Dial dials a system connection to the given destination.
	Dial(ctx context.Context, destination net.Destination) (stat.Connection, error)

	// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
	DestIpAddress() net.IP

	// SetOutboundGateway set outbound gateway
	SetOutboundGateway(ctx context.Context, ob *session.Outbound)
}

// dialFunc is an interface to dial network connection to a specific destination.
type dialFunc func(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error)

var transportDialerCache = make(map[string]dialFunc)

// RegisterTransportDialer registers a Dialer with given name.
func RegisterTransportDialer(protocol string, dialer dialFunc) error {
	if _, found := transportDialerCache[protocol]; found {
		return errors.New(protocol, " dialer already registered")
	}
	transportDialerCache[protocol] = dialer
	return nil
}

// Dial dials a internet connection towards the given destination.
func Dial(ctx context.Context, dest net.Destination, streamSettings *MemoryStreamConfig) (stat.Connection, error) {
	if w := ThroneWiringFromContext(ctx); w != nil && w.Lifetime != nil && w.Lifetime.Err() != nil {
		return nil, w.Lifetime.Err()
	}
	if dest.Network == net.Network_TCP {
		if streamSettings == nil {
			s, err := ToMemoryStreamConfig(nil)
			if err != nil {
				return nil, errors.New("failed to create default stream settings").Base(err)
			}
			streamSettings = s
		}

		protocol := streamSettings.ProtocolName
		dialer := transportDialerCache[protocol]
		if dialer == nil {
			return nil, errors.New(protocol, " dialer not registered")
		}
		return dialer(ctx, dest, streamSettings)
	}

	if dest.Network == net.Network_UDP {
		udpDialer := transportDialerCache["udp"]
		if udpDialer == nil {
			return nil, errors.New("UDP dialer not registered")
		}
		return udpDialer(ctx, dest, streamSettings)
	}

	return nil, errors.New("unknown network ", dest.Network)
}

// DestIpAddress returns the ip of proxy server. It is useful in case of Android client, which prepare an IP before proxy connection is established
func DestIpAddress() net.IP {
	return effectiveSystemDialer.DestIpAddress()
}

// Set by InitSystemDialer on every core.New, so with more than one live instance
// they describe whichever was built last. They are only a fallback now: dial paths
// that can reach an Instance read its features instead (see instanceFeatures).
// The lock keeps a dial from reading them while a concurrent core.New writes.
var (
	systemDialerAccess sync.RWMutex
	dnsClient          dns.Client
	obm                outbound.Manager
)

func systemDialerFeatures() (dns.Client, outbound.Manager) {
	systemDialerAccess.RLock()
	defer systemDialerAccess.RUnlock()
	return dnsClient, obm
}

// LookupForIP resolves through the last-initialized instance's DNS client. Callers
// that can reach their own Instance should use LookupForIPWithClient instead, so a
// second instance cannot take over their resolution.
func LookupForIP(domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	client, _ := systemDialerFeatures()
	return LookupForIPWithClient(client, domain, strategy, localAddr)
}

// LookupForIPWithClient resolves domain through an explicit DNS client. It backs
// LookupForIP, Throne's outbound domain resolution (using the wired throne-dns
// resolver) and every caller holding its own instance's client.
func LookupForIPWithClient(client dns.Client, domain string, strategy DomainStrategy, localAddr net.Address) ([]net.IP, error) {
	if client == nil {
		return nil, errors.New("DNS client not initialized")
	}

	ips, _, err := client.LookupIP(domain, dns.IPOption{
		IPv4Enable: (localAddr == nil && strategy.PreferIP4()) || (localAddr != nil && localAddr.Family().IsIPv4() && (strategy.PreferIP4() || strategy.FallbackIP4())),
		IPv6Enable: (localAddr == nil && strategy.PreferIP6()) || (localAddr != nil && localAddr.Family().IsIPv6() && (strategy.PreferIP6() || strategy.FallbackIP6())),
	})
	{ // Resolve fallback
		if (len(ips) == 0 || err != nil) && strategy.HasFallback() && localAddr == nil {
			ips, _, err = client.LookupIP(domain, dns.IPOption{
				IPv4Enable: strategy.FallbackIP4(),
				IPv6Enable: strategy.FallbackIP6(),
			})
		}
	}

	if err == nil && len(ips) == 0 {
		return nil, dns.ErrEmptyResponse
	}
	return ips, err
}

func redirect(ctx context.Context, dst net.Destination, obt string, h outbound.Handler) net.Conn {
	errors.LogInfo(ctx, "redirecting request "+dst.String()+" to "+obt)
	outbounds := session.OutboundsFromContext(ctx)
	ctx = session.ContextWithOutbounds(ctx, append(outbounds, &session.Outbound{
		Target:  dst,
		Gateway: nil,
		Tag:     obt,
	})) // add another outbound in session ctx

	ur, uw := pipe.New(pipe.OptionsFromContext(ctx)...)
	dr, dw := pipe.New(pipe.OptionsFromContext(ctx)...)

	go h.Dispatch(context.WithoutCancel(ctx), &transport.Link{Reader: ur, Writer: dw})
	var readerOpt cnc.ConnectionOption
	if dst.Network == net.Network_TCP {
		readerOpt = cnc.ConnectionOutputMulti(dr)
	} else {
		readerOpt = cnc.ConnectionOutputMultiUDP(dr)
	}
	nc := cnc.NewConnection(
		cnc.ConnectionInputMulti(uw),
		readerOpt,
		cnc.ConnectionOnClose(common.ChainedClosable{uw, dw}),
	)
	return nc
}

func checkAddressPortStrategy(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (*net.Destination, error) {
	if sockopt.AddressPortStrategy == AddressPortStrategy_None {
		return nil, nil
	}
	newDest := dest
	var OverridePort, OverrideAddress bool
	var OverrideBy string
	switch sockopt.AddressPortStrategy {
	case AddressPortStrategy_SrvPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "srv"
	case AddressPortStrategy_SrvAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_SrvPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "srv"
	case AddressPortStrategy_TxtPortOnly:
		OverridePort = true
		OverrideAddress = false
		OverrideBy = "txt"
	case AddressPortStrategy_TxtAddressOnly:
		OverridePort = false
		OverrideAddress = true
		OverrideBy = "txt"
	case AddressPortStrategy_TxtPortAndAddress:
		OverridePort = true
		OverrideAddress = true
		OverrideBy = "txt"
	default:
		return nil, errors.New("unknown AddressPortStrategy")
	}

	if !dest.Address.Family().IsDomain() {
		return nil, nil
	}

	if OverrideBy == "srv" {
		errors.LogDebug(ctx, "query SRV record for "+dest.Address.String())
		parts := strings.SplitN(dest.Address.String(), ".", 3)
		if len(parts) != 3 {
			return nil, errors.New("invalid address format", dest.Address.String())
		}
		_, srvRecords, err := net.DefaultResolver.LookupSRV(context.Background(), parts[0][1:], parts[1][1:], parts[2])
		if err != nil {
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		errors.LogDebug(ctx, "SRV record: "+fmt.Sprintf("addr=%s, port=%d, priority=%d, weight=%d", srvRecords[0].Target, srvRecords[0].Port, srvRecords[0].Priority, srvRecords[0].Weight))
		if OverridePort {
			newDest.Port = net.Port(srvRecords[0].Port)
		}
		if OverrideAddress {
			newDest.Address = net.ParseAddress(srvRecords[0].Target)
		}
		return &newDest, nil
	}
	if OverrideBy == "txt" {
		errors.LogDebug(ctx, "query TXT record for "+dest.Address.String())
		txtRecords, err := net.DefaultResolver.LookupTXT(ctx, dest.Address.String())
		if err != nil {
			errors.LogError(ctx, "failed to lookup SRV record: "+err.Error())
			return nil, errors.New("failed to lookup SRV record").Base(err)
		}
		for _, txtRecord := range txtRecords {
			errors.LogDebug(ctx, "TXT record: "+txtRecord)
			addr_s, port_s, _ := net.SplitHostPort(string(txtRecord))
			addr := net.ParseAddress(addr_s)
			port, err := net.PortFromString(port_s)
			if err != nil {
				continue
			}

			if OverridePort {
				newDest.Port = port
			}
			if OverrideAddress {
				newDest.Address = addr
			}
			return &newDest, nil
		}
	}
	return nil, nil
}

// DialSystem calls system dialer to create a network connection.
func DialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig) (net.Conn, error) {
	wiring := ThroneWiringFromContext(ctx)
	if wiring == nil || wiring.Lifetime == nil {
		return dialSystem(ctx, dest, sockopt, wiring)
	}
	owner := wiring.Lifetime
	if err := owner.Err(); err != nil {
		return nil, err
	}
	// Mux, DNS and HTTP transports can dial with a detached request context.
	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(owner, cancel)
	defer stop()
	defer cancel()
	conn, err := dialSystem(dialCtx, dest, sockopt, wiring)
	if conn != nil {
		// A transport may already be waiting for a handshake on the returned socket.
		context.AfterFunc(owner, func() { conn.Close() })
	}
	return conn, err
}

func dialSystem(ctx context.Context, dest net.Destination, sockopt *SocketConfig, wiring *ThroneWiring) (net.Conn, error) {
	var src net.Address
	outbounds := session.OutboundsFromContext(ctx)
	var outboundName string
	var origTargetAddr net.Address
	if len(outbounds) > 0 {
		ob := outbounds[len(outbounds)-1]
		if sockopt == nil || len(sockopt.DialerProxy) == 0 {
			src = ob.Gateway
		}
		outboundName = ob.Name
		origTargetAddr = ob.OriginalTarget.Address
		if origTargetAddr == nil {
			origTargetAddr = ob.Target.Address
		}
	}
	// Throne per-instance egress wiring (dynamic interface finder + outbound
	// DNS resolver), injected onto the instance after core.New. It is nil for
	// validation and latency/URL-test instances, which fall back to the plain
	// dial path below.
	var (
		throneResolver dns.Client
		throneStrategy DomainStrategy
		bindIface      string
		bindMark       uint32
		bindActive     bool
	)
	if wiring != nil {
		throneResolver, throneStrategy = wiring.dnsResolution()
		// A pinned sockopt.interface comes back as bindIface, so the fold-in below keeps it.
		bindIface, bindMark, bindActive = wiring.bindState(sockopt)
	}

	// With no default interface, a non-loopback dial would leak onto the default route - under TUN, back into the tun.
	if bindActive && bindIface == "" && !isLoopbackDestination(dest) {
		return nil, errors.New("throne: no default interface available to bind egress")
	}

	// Ahead of every branch below: callers handing us a SocketConfig the wiring never
	// registered (or none at all) would otherwise dial unbound. See ThroneWiring.
	// Loopback is exempt for the same reason the per-OS appliers skip it.
	if bindActive && bindIface != "" && !isLoopbackDestination(dest) {
		sockopt = withEgressBind(sockopt, bindIface, bindMark)
	}

	if sockopt == nil && throneResolver == nil {
		return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
	}

	// Resolved past the early return above: the common dial never needs either and
	// this costs a context lookup.
	instanceDNS, instanceOBM := instanceFeatures(ctx)

	if sockopt != nil {
		if newDest, err := checkAddressPortStrategy(ctx, dest, sockopt); err == nil && newDest != nil {
			errors.LogInfo(ctx, "replace destination with "+newDest.String())
			dest = *newDest
		}
	}

	// Resolve the outbound server domain. An explicit sockopt strategy (e.g.
	// from a user's custom config) wins; otherwise, when throne-dns is wired,
	// resolve through it with the wired strategy. With neither, the domain is
	// passed through to the system dialer unchanged (default behavior).
	resolveStrategy := DomainStrategy_AS_IS
	resolveClient := instanceDNS
	throneResolved := false
	if sockopt != nil && sockopt.DomainStrategy.HasStrategy() {
		resolveStrategy = sockopt.DomainStrategy
	} else if throneResolver != nil {
		resolveStrategy = throneStrategy
		resolveClient = throneResolver
		throneResolved = true
	}

	if resolveStrategy.HasStrategy() && dest.Address.Family().IsDomain() {
		finalStrategy := resolveStrategy
		if outboundName == "freedom" && dest.Network == net.Network_UDP && origTargetAddr != nil && src == nil {
			finalStrategy = finalStrategy.GetDynamicStrategy(origTargetAddr.Family())
		}
		ips, err := LookupForIPWithClient(resolveClient, dest.Address.Domain(), finalStrategy, src)
		if wiring != nil && wiring.Lifetime != nil && wiring.Lifetime.Err() != nil {
			return nil, wiring.Lifetime.Err()
		}
		if err != nil {
			if resolveStrategy.ForceIP() {
				errors.LogErrorInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain())
				return nil, err
			}
			errors.LogInfoInner(ctx, err, "failed to resolve ip for: ", dest.Address.Domain(), ", but continue due to USEIP* strategy")
		} else if sockopt == nil || sockopt.HappyEyeballs == nil || sockopt.HappyEyeballs.TryDelayMs == 0 || sockopt.HappyEyeballs.MaxConcurrentTry == 0 || len(ips) < 2 || len(sockopt.DialerProxy) > 0 || dest.Network != net.Network_TCP {
			// throne-dns answers in sing-box's cached order, so keeping that order holds one endpoint until the TTL expires.
			if throneResolved && (sockopt == nil || len(sockopt.DialerProxy) == 0) {
				return dialSerial(ctx, src, ips, dest, sockopt)
			}
			pick := 0
			if !throneResolved {
				pick = dice.Roll(len(ips))
			}
			dest.Address = net.IPAddress(ips[pick])
			errors.LogInfo(ctx, "replace destination with "+dest.String())
		} else {
			return TcpRaceDial(ctx, src, ips, dest.Port, sockopt, dest.Address.String())
		}
	}

	if sockopt != nil && len(sockopt.DialerProxy) > 0 {
		if instanceOBM == nil {
			return nil, errors.New("there is no outbound manager for dialerProxy")
		}
		h := instanceOBM.GetHandler(sockopt.DialerProxy)
		if h == nil {
			return nil, errors.New("there is no outbound handler for dialerProxy")
		}
		return redirect(ctx, dest, sockopt.DialerProxy, h), nil
	}

	return effectiveSystemDialer.Dial(ctx, src, dest, sockopt)
}

func InitSystemDialer(dc dns.Client, om outbound.Manager) {
	systemDialerAccess.Lock()
	defer systemDialerAccess.Unlock()
	dnsClient = dc
	obm = om
}

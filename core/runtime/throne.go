package runtime

import (
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/transport/internet"
)

// SetEgress sets the interface and mark of the sockets this instance dials, see
// internet.ThroneWiring. It can be called again whenever the default route moves,
// connections that are already open stay where they are.
func (s *Instance) SetEgress(name string, mark uint32) {
	s.wiring.SetEgress(name, mark)
}

// SetOutboundDNS sets what resolves the server domains of the outbounds, see
// internet.ThroneWiring.
func (s *Instance) SetOutboundDNS(resolver dnstypes.Client, strategy internet.DomainStrategy) {
	s.wiring.SetOutboundDNS(resolver, strategy)
}

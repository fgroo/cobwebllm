package platform

import "net"

// reportsEndpoint decides whether an established connection is worth showing as LLM traffic.
// Towards the internet only HTTPS (443) and the LLM-specific ports count: that is how the radar
// sees an app talking to its cloud provider, while BitTorrent peers on 8000 or random web servers
// on 8080/3000 stay out. On loopback and private addresses the usual local LLM ports count too.
func reportsEndpoint(ip net.IP, port uint16) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		switch port {
		case 443, 11434, 1234, 8000, 8080, 3000:
			return true
		}
		return false
	}
	return port == 443 || port == 11434 || port == 1234
}

// towardsLocalEngine: a connection from this machine to a port a local engine listens on. The radar
// reports it whatever the port's number: Strata listens on 23420, on none of the usual ones.
func towardsLocalEngine(ip net.IP, port uint16, enginePorts map[uint16]bool) bool {
	return port != 0 && ip != nil && ip.IsLoopback() && enginePorts[port]
}

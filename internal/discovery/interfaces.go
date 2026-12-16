package discovery

import (
	"net"
)

// IfaceAddr is one usable IPv4 address of a network interface: the
// interface name, the local address, and the subnet it belongs to.
// Discovery opens one socket per IfaceAddr so the request leaves on
// every interface, not just the default route — on a multi-homed
// machine (the user's Windows PC has several) a single wildcard
// socket only ever broadcasts out of one of them, and the device
// server on another segment never hears it (observed 2026-12-17:
// sxvl-discover found 0 servers on the multi-NIC Windows PC while
// unicast sxvl-devices worked).
type IfaceAddr struct {
	Name    string     // interface name, e.g. "eth0"
	IP      net.IP     // local IPv4 address
	Network *net.IPNet // subnet of IP (address + mask as reported by the OS)
}

// DirectedBroadcast returns the subnet-directed broadcast address of
// network: the network address with all host bits set
// (IP | ^mask), e.g. 192.0.2.24/24 -> 192.0.2.255. It returns nil
// for a nil network, a non-IPv4 network, or a mask that is not a
// simple IPv4 mask.
func DirectedBroadcast(network *net.IPNet) net.IP {
	if network == nil {
		return nil
	}
	ip4 := network.IP.To4()
	if ip4 == nil {
		return nil
	}
	mask := network.Mask
	if len(mask) == net.IPv6len { // IPv4-in-IPv6 form: keep the low 4 bytes
		mask = mask[net.IPv6len-net.IPv4len:]
	}
	if len(mask) != net.IPv4len {
		return nil
	}
	out := make(net.IP, net.IPv4len)
	for i := 0; i < net.IPv4len; i++ {
		out[i] = ip4[i] | ^mask[i]
	}
	return out
}

// ifaceInfo is the testable snapshot of one net.Interface: its name,
// flags and addresses, decoupled from the OS so the selection logic
// can be unit-tested with synthetic values.
type ifaceInfo struct {
	name  string
	flags net.Flags
	addrs []net.Addr
}

// selectIPv4Interfaces filters interface snapshots down to the IPv4
// addresses discovery should send from: the interface must be up,
// must not be loopback, and must carry at least one IPv4 address.
// One IfaceAddr is returned per IPv4 address (an interface with two
// addresses yields two entries). Order follows the input order.
func selectIPv4Interfaces(infos []ifaceInfo) []IfaceAddr {
	var out []IfaceAddr
	for _, info := range infos {
		if info.flags&net.FlagUp == 0 {
			continue
		}
		if info.flags&net.FlagLoopback != 0 {
			continue
		}
		for _, a := range info.addrs {
			var ipnet *net.IPNet
			switch v := a.(type) {
			case *net.IPNet:
				ipnet = v
			case *net.IPAddr:
				// No mask is available for a bare IPAddr; Network
				// keeps a nil mask, DirectedBroadcast returns nil
				// for it, and the sender falls back to the global
				// broadcast destination only. (Interface.Addrs
				// returns *net.IPNet in practice.)
				ipnet = &net.IPNet{IP: v.IP}
			default:
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil {
				continue
			}
			out = append(out, IfaceAddr{
				Name: info.name,
				IP:   append(net.IP(nil), ip4...),
				Network: &net.IPNet{
					IP:   append(net.IP(nil), ipnet.IP...),
					Mask: append(net.IPMask(nil), ipnet.Mask...),
				},
			})
		}
	}
	return out
}

// ListIPv4Interfaces enumerates the machine's interfaces with
// net.Interfaces and returns their usable IPv4 addresses (see
// selectIPv4Interfaces). It uses only the portable net package API,
// so it behaves the same on Linux and Windows.
func ListIPv4Interfaces() ([]IfaceAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	infos := make([]ifaceInfo, 0, len(ifaces))
	for _, ifi := range ifaces {
		addrs, err := ifi.Addrs()
		if err != nil {
			continue // an interface whose addresses cannot be read is unusable anyway
		}
		infos = append(infos, ifaceInfo{name: ifi.Name, flags: ifi.Flags, addrs: addrs})
	}
	return selectIPv4Interfaces(infos), nil
}

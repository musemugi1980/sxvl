package discovery

import (
	"context"
	"net"
	"testing"
	"time"
)

func ipnet(cidr string) *net.IPNet {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil {
		panic(err)
	}
	return &net.IPNet{IP: ip, Mask: n.Mask}
}

func TestDirectedBroadcast(t *testing.T) {
	cases := []struct {
		in   string // CIDR whose address+mask form the network
		want string
	}{
		{"192.0.2.24/24", "192.0.2.255"},
		{"192.0.2.199/24", "192.0.2.255"},
		{"10.1.2.3/8", "10.255.255.255"},
		{"172.16.5.5/16", "172.16.255.255"},
		{"198.51.100.10/30", "198.51.100.11"},
		{"192.0.2.24/32", "192.0.2.24"},  // host route: broadcast is itself
		{"0.0.0.0/0", "255.255.255.255"},     // /0: the global broadcast
		{"192.0.2.24/25", "192.0.2.127"}, // upper half of a /24 split
	}
	for _, c := range cases {
		if got := DirectedBroadcast(ipnet(c.in)); got == nil || got.String() != c.want {
			t.Errorf("DirectedBroadcast(%s) = %v, want %s", c.in, got, c.want)
		}
	}
	if got := DirectedBroadcast(nil); got != nil {
		t.Errorf("DirectedBroadcast(nil) = %v, want nil", got)
	}
	// An IPv6 network has no directed broadcast.
	if got := DirectedBroadcast(ipnet("fe80::1/64")); got != nil {
		t.Errorf("DirectedBroadcast(fe80::1/64) = %v, want nil", got)
	}
	// A mask-less network (from a bare *net.IPAddr) yields nil.
	if got := DirectedBroadcast(&net.IPNet{IP: net.IPv4(192, 0, 2, 24)}); got != nil {
		t.Errorf("DirectedBroadcast(maskless) = %v, want nil", got)
	}
}

func TestSelectIPv4Interfaces(t *testing.T) {
	infos := []ifaceInfo{
		{ // loopback: excluded even though up with an IPv4 address
			name:  "lo",
			flags: net.FlagUp | net.FlagLoopback,
			addrs: []net.Addr{ipnet("127.0.0.1/8")},
		},
		{ // down interface: excluded
			name:  "eth-down",
			flags: 0,
			addrs: []net.Addr{ipnet("10.0.0.2/8")},
		},
		{ // IPv6 only: excluded
			name:  "eth-v6only",
			flags: net.FlagUp,
			addrs: []net.Addr{ipnet("fe80::1/64"), ipnet("2001:db8::1/64")},
		},
		{ // no addresses at all: excluded
			name:  "eth-bare",
			flags: net.FlagUp,
		},
		{ // ordinary LAN interface, one IPv4 + one IPv6: 1 entry
			name:  "eth0",
			flags: net.FlagUp | net.FlagBroadcast,
			addrs: []net.Addr{ipnet("fe80::42/64"), ipnet("192.0.2.24/24")},
		},
		{ // two IPv4 addresses: 2 entries
			name:  "eth1",
			flags: net.FlagUp,
			addrs: []net.Addr{ipnet("198.51.100.5/24"), ipnet("172.16.0.5/16")},
		},
	}
	got := selectIPv4Interfaces(infos)
	if len(got) != 3 {
		t.Fatalf("entries = %d, want 3: %+v", len(got), got)
	}
	want := []struct{ name, ip, bcast string }{
		{"eth0", "192.0.2.24", "192.0.2.255"},
		{"eth1", "198.51.100.5", "198.51.100.255"},
		{"eth1", "172.16.0.5", "172.16.255.255"},
	}
	for i, w := range want {
		if got[i].Name != w.name || got[i].IP.String() != w.ip {
			t.Errorf("entry %d = %s (%v), want %s (%s)", i, got[i].Name, got[i].IP, w.name, w.ip)
		}
		if db := DirectedBroadcast(got[i].Network); db == nil || db.String() != w.bcast {
			t.Errorf("entry %d directed broadcast = %v, want %s", i, db, w.bcast)
		}
	}
}

// TestListIPv4InterfacesShape checks the OS-backed enumeration only
// for invariants that hold anywhere: no loopback entries, every
// entry a real IPv4 address with a network attached. (On a machine
// with no usable interface the empty result is also acceptable.)
func TestListIPv4InterfacesShape(t *testing.T) {
	got, err := ListIPv4Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ia := range got {
		if ia.Name == "" {
			t.Errorf("entry with empty name: %+v", ia)
		}
		if ia.IP == nil || ia.IP.To4() == nil {
			t.Errorf("entry %s has non-IPv4 IP %v", ia.Name, ia.IP)
		}
		if ia.IP.IsLoopback() {
			t.Errorf("entry %s is loopback %v", ia.Name, ia.IP)
		}
		if ia.Network == nil {
			t.Errorf("entry %s has nil network", ia.Name)
		}
	}
}

func parseFake(t *testing.T, cookie uint16, name string, mac net.HardwareAddr, ip net.IP) *ServerRecord {
	t.Helper()
	resp := BuildFakeResponse(cookie, name, mac, ip, "Ver 0.0.0", "FAKE MAKER", "FAKE-MODEL")
	rec, err := ParseResponse(resp, cookie)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestSameServer(t *testing.T) {
	const cookie = 0x4444
	macA := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	macB := net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x99}
	base := parseFake(t, cookie, "WN-G300TVGR", macA, net.IPv4(192, 0, 2, 199))

	// Identical response heard again (second round / second NIC).
	if !sameServer(base, parseFake(t, cookie, "WN-G300TVGR", macA, net.IPv4(192, 0, 2, 199))) {
		t.Error("identical record not recognised as same server")
	}
	// Same IP, different MAC bytes on the wire: still the same server
	// (identity is IP OR MAC, not both).
	if !sameServer(base, parseFake(t, cookie, "WN-G300TVGR", macB, net.IPv4(192, 0, 2, 199))) {
		t.Error("same-IP record not recognised as same server")
	}
	// Same MAC, different advertised IP (e.g. the server moved): same.
	if !sameServer(base, parseFake(t, cookie, "WN-G300TVGR", macA, net.IPv4(192, 168, 0, 55))) {
		t.Error("same-MAC record not recognised as same server")
	}
	// Different IP and different MAC: a different server.
	if sameServer(base, parseFake(t, cookie, "OTHER", macB, net.IPv4(192, 168, 0, 55))) {
		t.Error("distinct server recognised as same")
	}
	if sameServer(base, nil) || sameServer(nil, base) {
		t.Error("nil handling wrong")
	}
	if !sameServer(nil, nil) {
		t.Error("nil/nil should be same")
	}
}

// TestDiscoverBroadcastNoServers exercises the broadcast path on a
// quiet network: no server answers, so the result is empty but not
// an error, and every record slot stays empty. Skipped where the
// sandbox forbids UDP sends entirely.
func TestDiscoverBroadcastNoServers(t *testing.T) {
	requireUDP(t)
	// Use an unassigned port so nothing on the test network can
	// answer even if a real server is present.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Discover(ctx, Options{
		Port:           19599,
		Rounds:         1,
		InitialTimeout: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 0 {
		t.Fatalf("records = %d, want 0 on an unused port", len(res.Records))
	}
}

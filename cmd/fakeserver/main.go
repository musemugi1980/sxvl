// Command fakeserver is a TEST FIXTURE for the SXVL discovery client:
// it answers SXUPTP discovery requests with synthetic 164-byte
// response datagrams in the real layout (see internal/discovery).
//
// The field VALUES are invented; only the layout follows the captured
// WN-G300TVGR response. Its only purpose is to exercise sxvl-discover
// and the parser end to end.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"

	"sxvl/internal/discovery"
)

func main() {
	addr := flag.String("addr", ":19540", "UDP listen address")
	name := flag.String("name", "FAKE-SERVER", "server name placed at +0x24")
	ipStr := flag.String("ip", "192.0.2.42", "IPv4 placed at +0x42")
	macStr := flag.String("mac", "02:00:00:00:00:01", "MAC placed at +0x38 (6 bytes)")
	version := flag.String("version", "Ver 0.0.0", "firmware version string placed at +0x48")
	manufacturer := flag.String("manufacturer", "FAKE MAKER", "manufacturer string placed at +0x54")
	model := flag.String("model", "FAKE-MODEL", "model name placed at +0x74")
	flag.Parse()

	mac, err := net.ParseMAC(*macStr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad --mac:", err)
		os.Exit(1)
	}
	ip := net.ParseIP(*ipStr)

	conn, err := net.ListenUDP("udp4", mustResolve(*addr))
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Printf("fakeserver (TEST FIXTURE, not a real device server) listening on %v\n", conn.LocalAddr())

	buf := make([]byte, 2048)
	for {
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read:", err)
			continue
		}
		req := buf[:n]
		if len(req) != discovery.RequestLen || binary.BigEndian.Uint16(req[0:2]) != discovery.TypeRequest {
			fmt.Printf("ignored %d-byte datagram from %v (not a discovery request)\n", n, from)
			continue
		}
		cookie := binary.BigEndian.Uint16(req[2:4])
		resp := discovery.BuildFakeResponse(cookie, *name, mac, ip, *version, *manufacturer, *model)
		if _, err := conn.WriteToUDP(resp, from); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			continue
		}
		fmt.Printf("answered %v (cookie %#04x) with %d-byte synthetic response\n", from, cookie, len(resp))
	}
}

func mustResolve(s string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp4", s)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bad --addr:", err)
		os.Exit(1)
	}
	return a
}

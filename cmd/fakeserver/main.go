// Command fakeserver is a TEST FIXTURE for the SXVL discovery client:
// it answers SXUPTP discovery requests with synthetic response datagrams
// shaped by the offsets the parser knows about (see internal/discovery).
//
// It does NOT reproduce a real Silex device server's response — the real
// response layout beyond those offsets is unverified. Its only purpose
// is to exercise sxvl-discover and the parser end to end.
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
	name := flag.String("name", "FAKE-SERVER-0001", "value placed in the +0x24 field (16 bytes, zero padded)")
	ipStr := flag.String("ip", "192.0.2.42", "IPv4 placed at +0x26")
	macStr := flag.String("mac", "02:00:00:00:00:01", "MAC-like value placed at +0x38 (6 bytes)")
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
		resp := discovery.BuildFakeResponse(cookie, []byte(*name), mac, ip)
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

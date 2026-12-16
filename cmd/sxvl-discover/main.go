// Command sxvl-discover is the M1 discovery client for SXUPTP
// (SX Virtual Link) device servers.
//
// It sends the 88-byte discovery request (UDP broadcast to port
// 19540 from every IPv4 interface, or unicast to --target addresses)
// and prints the server records that answer, in the real 164-byte
// response layout confirmed against a WN-G300TVGR capture (see
// internal/discovery and capture/FINDINGS.md). The default cookie
// 0x9506 is the value the official client sends and the only one the
// server answers. Broadcast records show the interface each answer
// arrived on ("via <iface> (<local ip>)"), which matters on
// multi-homed machines.
//
// Modes:
//
//	sxvl-discover [--cookie 0xXXXX] [--target IP ...] [--dump file]
//	sxvl-discover --listen 10s [--dump file]   (receive only, no send)
package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"sxvl/internal/discovery"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

func main() {
	var (
		cookieStr = flag.String("cookie", "0x9506", "SrchRuleCookie (decimal or 0x-prefixed); 0x9506 is the confirmed value the server answers")
		port      = flag.Int("port", discovery.DefaultPort, "destination UDP port")
		targets   stringList
		rounds    = flag.Int("rounds", 2, "send/collect rounds")
		timeout   = flag.Duration("timeout", 1000*time.Millisecond, "first round collect timeout (grows 500ms/round, cap 5s)")
		tailHex   = flag.String("tail-hex", "", "hex for request bytes +4..+87 (max 84 bytes); default zeros, which is what the official client sends")
		listen    = flag.Duration("listen", 0, "listen-only mode: receive for this duration without sending")
		dumpPath  = flag.String("dump", "", "write raw received datagrams to this file (u32be length-prefixed)")
	)
	flag.Var(&targets, "target", "unicast target IP or IP:port (repeatable); default is broadcast")
	flag.Parse()

	cookie64, err := strconv.ParseUint(*cookieStr, 0, 16)
	if err != nil {
		fatal("bad --cookie: %v", err)
	}
	cookie := uint16(cookie64)

	var dump *os.File
	if *dumpPath != "" {
		dump, err = os.Create(*dumpPath)
		if err != nil {
			fatal("dump file: %v", err)
		}
		defer dump.Close()
	}

	if *listen > 0 {
		if err := runListen(*port, *listen, dump); err != nil {
			fatal("%v", err)
		}
		return
	}

	var tail []byte
	if *tailHex != "" {
		tail, err = hex.DecodeString(*tailHex)
		if err != nil {
			fatal("bad --tail-hex: %v", err)
		}
	}

	ctx := context.Background()
	res, err := discovery.Discover(ctx, discovery.Options{
		Cookie:         cookie,
		Tail:           tail,
		Port:           *port,
		Targets:        targets,
		Rounds:         *rounds,
		InitialTimeout: *timeout,
	})
	if err != nil {
		fatal("discover: %v", err)
	}

	for _, p := range res.Raw {
		fmt.Printf("--- %d bytes from %v%s\n", len(p.Data), p.From, viaSuffix(p.ViaInterface, p.ViaIP))
		fmt.Print(hexdump(p.Data))
		if dump != nil {
			writeDump(dump, p.Data)
		}
	}
	fmt.Printf("=== %d server record(s), %d datagram(s) dropped\n", len(res.Records), res.Dropped)
	for i, rec := range res.Records {
		fmt.Printf("[%d] from %v\n", i, rec.From)
		if rec.ViaInterface != "" {
			fmt.Printf("    via          : %s (%v)\n", rec.ViaInterface, rec.ViaIP)
		}
		fmt.Printf("    name         : %q\n", rec.Name)
		fmt.Printf("    model        : %q\n", rec.Model)
		fmt.Printf("    manufacturer : %q\n", rec.Manufacturer)
		fmt.Printf("    version      : %q\n", rec.Version)
		fmt.Printf("    ip           : %v\n", rec.IP)
		fmt.Printf("    mac          : %v\n", rec.MAC)
		fmt.Printf("    unknown +0x52: % x (uninterpreted)\n", rec.Unknown52)
		fmt.Printf("    checksum     : %#06x (client-local dedup hash, not a wire field)\n", rec.Checksum)
	}
}

// viaSuffix renders " via <iface> (<local ip>)" for datagrams and
// records received during broadcast discovery, or "" when the
// receiving interface is unknown (unicast mode).
func viaSuffix(iface string, ip net.IP) string {
	if iface == "" {
		return ""
	}
	return fmt.Sprintf(" via %s (%v)", iface, ip)
}

func runListen(port int, dur time.Duration, dump *os.File) error {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer conn.Close()
	fmt.Printf("listening on UDP :%d for %s (no packets sent)\n", port, dur)
	deadline := time.Now().Add(dur)
	buf := make([]byte, 4096)
	count := 0
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			return err
		}
		data := append([]byte(nil), buf[:n]...)
		count++
		fmt.Printf("--- packet %d: %d bytes from %v\n", count, n, from)
		fmt.Print(hexdump(data))
		if dump != nil {
			writeDump(dump, data)
		}
	}
	fmt.Printf("=== %d packet(s) captured\n", count)
	return nil
}

// writeDump appends one datagram as {u32be length, raw bytes}.
func writeDump(f *os.File, data []byte) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	_, _ = f.Write(hdr[:])
	_, _ = f.Write(data)
}

func hexdump(b []byte) string {
	var sb strings.Builder
	for off := 0; off < len(b); off += 16 {
		end := off + 16
		if end > len(b) {
			end = len(b)
		}
		fmt.Fprintf(&sb, "%04x  %-47s  ", off, hex.EncodeToString(b[off:end]))
		for _, c := range b[off:end] {
			if c >= 0x20 && c < 0x7f {
				sb.WriteByte(c)
			} else {
				sb.WriteByte('.')
			}
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sxvl-discover: "+format+"\n", args...)
	os.Exit(1)
}

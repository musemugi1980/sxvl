// Command sxvl-discover is the M1 discovery client for SXUPTP
// (SX Virtual Link) device servers.
//
// It sends the 88-byte discovery request (UDP broadcast to port 19540,
// or unicast to --target addresses) and prints any server records that
// answer, following the protocol shape recovered from Sxuptp.dll.
// Bytes +4..+87 of the request are UNVERIFIED in the original protocol;
// they default to zeros and can be replaced with --tail-hex.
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
		cookieStr = flag.String("cookie", "0", "SrchRuleCookie (decimal or 0x-prefixed); the official client's value is UNVERIFIED")
		port      = flag.Int("port", discovery.DefaultPort, "destination UDP port")
		targets   stringList
		rounds    = flag.Int("rounds", 2, "send/collect rounds")
		timeout   = flag.Duration("timeout", 1000*time.Millisecond, "first round collect timeout (grows 500ms/round, cap 5s)")
		tailHex   = flag.String("tail-hex", "", "hex for request bytes +4..+87 (max 84 bytes); default zeros (content UNVERIFIED)")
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
		fmt.Printf("--- %d bytes from %v\n", len(p.Data), p.From)
		fmt.Print(hexdump(p.Data))
		if dump != nil {
			writeDump(dump, p.Data)
		}
	}
	fmt.Printf("=== %d server record(s), %d datagram(s) dropped\n", len(res.Records), res.Dropped)
	for i, rec := range res.Records {
		fmt.Printf("[%d] from %v\n", i, rec.From)
		fmt.Printf("    checksum : %#06x\n", rec.Checksum)
		fmt.Printf("    field+0x24 (16B, meaning unverified): % x\n", rec.Field24())
		fmt.Printf("    field+0x38 (6B, MAC-like, unverified): % x\n", rec.Field38())
		fmt.Printf("    u32@+0x26 as IPv4 (unverified)      : %v\n", rec.IPGuess())
		fmt.Printf("    u32@+0x3a=%#010x  u16@+0x3e=%#06x  u32@+0x44=%#010x (unverified)\n",
			rec.U32At(0x3a), rec.U16At(0x3e), rec.U32At(0x44))
		fmt.Printf("    payload  : % x\n", rec.Payload)
	}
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

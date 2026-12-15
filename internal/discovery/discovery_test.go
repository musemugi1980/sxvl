package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

func TestBuildRequestKnownFields(t *testing.T) {
	req, err := BuildRequest(0x04bb, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(req) != RequestLen {
		t.Fatalf("len = %d, want %d", len(req), RequestLen)
	}
	// Only the first 4 bytes are written by the DLL send path:
	// {u16be type=4, u16be cookie}.
	if want := []byte{0x00, 0x04, 0x04, 0xbb}; !bytes.Equal(req[:4], want) {
		t.Fatalf("header = % x, want % x", req[:4], want)
	}
	// Default tail is zeros (content UNVERIFIED, replaceable).
	if !bytes.Equal(req[4:], make([]byte, RequestLen-4)) {
		t.Fatalf("default tail not zero: % x", req[4:])
	}
}

func TestBuildRequestTailReplaceable(t *testing.T) {
	tail := bytes.Repeat([]byte{0xab}, 84)
	req, err := BuildRequest(0x1234, tail)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req[4:], tail) {
		t.Fatalf("tail not copied: % x", req[4:])
	}
	if _, err := BuildRequest(0, make([]byte, 85)); err == nil {
		t.Fatal("expected error for oversized tail")
	}
}

func TestChecksumSignedAndUnsignedRanges(t *testing.T) {
	resp := make([]byte, MinResponseLen)
	// +0x24 range (16 bytes) is summed as SIGNED bytes (movsx).
	resp[0x24] = 0xff // -1
	resp[0x25] = 0x02 // +2
	// +0x38 range (6 bytes) is summed as UNSIGNED bytes (movzx).
	resp[0x38] = 0xff // +255
	got, err := Checksum(resp)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint16(-1 + 2 + 255); got != want {
		t.Fatalf("checksum = %d, want %d", got, want)
	}
}

func TestChecksumTruncatesTo16Bits(t *testing.T) {
	resp := make([]byte, MinResponseLen)
	for i := 0x38; i < 0x3e; i++ {
		resp[i] = 0xff
	}
	// Also push the signed range positive-large.
	for i := 0x24; i < 0x34; i++ {
		resp[i] = 0x7f
	}
	sum := 6*255 + 16*127
	got, err := Checksum(resp)
	if err != nil {
		t.Fatal(err)
	}
	if want := uint16(sum); got != want {
		t.Fatalf("checksum = %d, want %d", got, want)
	}
	if _, err := Checksum(make([]byte, 10)); err == nil {
		t.Fatal("expected error for short input")
	}
}

func TestParseResponseFake(t *testing.T) {
	mac := []byte{0x00, 0x0b, 0x2f, 0xaa, 0xbb, 0xcc}
	field24 := []byte("TEST-SERVER-0001") // exactly 16 bytes
	ip := net.IPv4(192, 168, 0, 42)
	resp := BuildFakeResponse(0x2222, field24, mac, ip)

	rec, err := ParseResponse(resp, 0x2222)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Flag != 1 {
		t.Fatalf("flag = %d, want 1", rec.Flag)
	}
	csum, _ := Checksum(resp)
	if rec.Checksum != csum {
		t.Fatalf("checksum = %d, want %d", rec.Checksum, csum)
	}
	if !bytes.Equal(rec.Payload[:], resp[6:72]) {
		t.Fatal("payload mismatch")
	}
	if got := rec.Field38(); !bytes.Equal(got, mac) {
		t.Fatalf("field38 = % x, want % x", got, mac)
	}
	if got := rec.Field24(); !bytes.Equal(got, resp[0x24:0x34]) {
		t.Fatalf("field24 = % x, want % x", got, resp[0x24:0x34])
	}
	if got := rec.IPGuess(); !got.Equal(ip) {
		t.Fatalf("ip guess = %v, want %v", got, ip)
	}
	// Record layout: {u32 flag, u16 checksum, 66-byte payload} = 72 bytes.
	m := rec.MarshalRecord()
	if len(m) != RecordLen {
		t.Fatalf("record len = %d, want %d", len(m), RecordLen)
	}
	if binary.LittleEndian.Uint32(m[0:4]) != 1 || binary.LittleEndian.Uint16(m[4:6]) != csum {
		t.Fatal("record header mismatch")
	}
}

func TestParseResponseRejects(t *testing.T) {
	good := BuildFakeResponse(0x1111, nil, nil, nil)

	wrongType := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(wrongType[0:2], TypeRequest)
	if _, err := ParseResponse(wrongType, 0x1111); err == nil {
		t.Fatal("expected error for request-type datagram")
	}

	// Cookie mismatch must be discarded (the DLL drops these silently).
	if _, err := ParseResponse(good, 0x9999); err == nil {
		t.Fatal("expected error for cookie mismatch")
	} else if err != nil && !isErr(err, ErrCookieMismatch) {
		t.Fatalf("expected ErrCookieMismatch, got %v", err)
	}

	if _, err := ParseResponse(good[:40], 0x1111); err == nil {
		t.Fatal("expected error for short response")
	}
}

func isErr(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// requireUDP skips the test when the sandbox forbids UDP sends
// entirely (observed on the Muse VM: even loopback sendto returns
// EPERM "operation not permitted"). The parser-level tests do not
// need UDP and always run.
func requireUDP(t *testing.T) {
	t.Helper()
	// Probe with exactly the mechanism Discover uses (an unconnected
	// socket + WriteToUDP): on the Muse VM sandbox that sendto call
	// returns EPERM even on loopback, while connected-socket writes
	// behave differently.
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer srv.Close()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer c.Close()
	dst := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: srv.LocalAddr().(*net.UDPAddr).Port}
	if _, err := c.WriteToUDP([]byte{0}, dst); err != nil {
		t.Skipf("UDP WriteToUDP unavailable in this environment: %v", err)
	}
}

// TestDiscoverAgainstFakeServer runs the client against an in-process
// UDP fake server that answers with BuildFakeResponse datagrams. The
// fake is a parser/client test fixture, not a real device server.
func TestDiscoverAgainstFakeServer(t *testing.T) {
	requireUDP(t)
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	port := srv.LocalAddr().(*net.UDPAddr).Port

	const cookie = 0x3333
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			if len(req) != RequestLen || binary.BigEndian.Uint16(req[0:2]) != TypeRequest {
				continue
			}
			resp := BuildFakeResponse(cookie,
				[]byte("FAKE-SERVER-0001"),
				[]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
				net.IPv4(192, 168, 0, 42))
			// Send the same response twice: the client must dedup.
			_, _ = srv.WriteToUDP(resp, from)
			_, _ = srv.WriteToUDP(resp, from)
			// And one with a wrong cookie: must be dropped.
			bad := BuildFakeResponse(cookie+1, nil, nil, nil)
			_, _ = srv.WriteToUDP(bad, from)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := Discover(ctx, Options{
		Cookie:         cookie,
		Port:           port,
		Targets:        []string{"127.0.0.1"},
		Rounds:         1,
		InitialTimeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Records) != 1 {
		t.Fatalf("records = %d, want 1 (deduped)", len(res.Records))
	}
	if res.Dropped < 1 {
		t.Fatalf("dropped = %d, want >= 1 (wrong-cookie response)", res.Dropped)
	}
	if len(res.Raw) < 3 {
		t.Fatalf("raw packets = %d, want >= 3", len(res.Raw))
	}
}

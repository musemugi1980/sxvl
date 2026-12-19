package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"
)

func TestBuildRequestKnownFields(t *testing.T) {
	req, err := BuildRequest(DefaultCookie, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(req) != RequestLen {
		t.Fatalf("len = %d, want %d", len(req), RequestLen)
	}
	// {u16be type=4, u16be cookie=0x9506}, the rest zeros.
	if want := []byte{0x00, 0x04, 0x95, 0x06}; !bytes.Equal(req[:4], want) {
		t.Fatalf("header = % x, want % x", req[:4], want)
	}
	if !bytes.Equal(req[4:], make([]byte, RequestLen-4)) {
		t.Fatalf("default tail not zero: % x", req[4:])
	}
}

// TestBuildRequestMatchesCapture: the request we build with the
// default cookie must be byte-identical to what the official client
// sent (events.txt [0]).
func TestBuildRequestMatchesCapture(t *testing.T) {
	req, err := BuildRequest(DefaultCookie, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realDiscoveryRequestHex); !bytes.Equal(req, want) {
		t.Fatalf("request differs from capture:\n got % x\nwant % x", req, want)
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

// TestChecksumRealResponse: over the WN-G300TVGR response fixture
// (IP/MAC replaced by documentation-range values) the DLL checksum
// is 0x03ee. It is a client-local dedup hash; the datagram itself
// carries no checksum field to verify it against
// (all bytes outside the documented fields are zero).
func TestChecksumRealResponse(t *testing.T) {
	resp := mustHex(realDiscoveryResponseHex)
	got, err := Checksum(resp)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x03ee {
		t.Fatalf("checksum = %#06x, want 0x03ee", got)
	}
}

// TestParseResponseRealCapture parses the actual 164-byte response
// from events.txt [2] and checks every structured field.
func TestParseResponseRealCapture(t *testing.T) {
	resp := mustHex(realDiscoveryResponseHex)
	if len(resp) != ResponseLen {
		t.Fatalf("fixture len = %d, want %d", len(resp), ResponseLen)
	}
	rec, err := ParseResponse(resp, DefaultCookie)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Name != "WN-G300TVGR" {
		t.Fatalf("name = %q, want %q", rec.Name, "WN-G300TVGR")
	}
	wantMAC := net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55}
	if !bytes.Equal(rec.MAC, wantMAC) {
		t.Fatalf("mac = %v, want %v", rec.MAC, wantMAC)
	}
	if want := net.IPv4(192, 0, 2, 199); !rec.IP.Equal(want) {
		t.Fatalf("ip = %v, want %v", rec.IP, want)
	}
	if rec.Version != "Ver 2.2.0" {
		t.Fatalf("version = %q, want %q", rec.Version, "Ver 2.2.0")
	}
	if rec.Unknown52 != ([2]byte{0x80, 0x83}) {
		t.Fatalf("unknown52 = % x, want 80 83", rec.Unknown52)
	}
	// The captured manufacturer string ends with a space before NUL.
	if rec.Manufacturer != "I-O DATA DEVICE, INC. I-O DATA " {
		t.Fatalf("manufacturer = %q", rec.Manufacturer)
	}
	if rec.Model != "WN-G300TVGR" {
		t.Fatalf("model = %q, want %q", rec.Model, "WN-G300TVGR")
	}
	if rec.Checksum != 0x03ee {
		t.Fatalf("checksum = %#06x, want 0x03ee", rec.Checksum)
	}
	if !bytes.Equal(rec.Raw, resp) {
		t.Fatal("raw mismatch")
	}
}

func TestParseResponseFake(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x0b, 0x2f, 0xaa, 0xbb, 0xcc}
	ip := net.IPv4(192, 168, 0, 42)
	resp := BuildFakeResponse(0x2222, "TEST-SERVER", mac, ip, "Ver 9.9.9", "FAKE MAKER", "FAKE-MODEL")
	if len(resp) != ResponseLen {
		t.Fatalf("fake response len = %d, want %d", len(resp), ResponseLen)
	}
	rec, err := ParseResponse(resp, 0x2222)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Name != "TEST-SERVER" || rec.Model != "FAKE-MODEL" ||
		rec.Manufacturer != "FAKE MAKER" || rec.Version != "Ver 9.9.9" {
		t.Fatalf("fields = %+v", rec)
	}
	if !bytes.Equal(rec.MAC, mac) {
		t.Fatalf("mac = %v, want %v", rec.MAC, mac)
	}
	if !rec.IP.Equal(ip) {
		t.Fatalf("ip = %v, want %v", rec.IP, ip)
	}
	csum, _ := Checksum(resp)
	if rec.Checksum != csum {
		t.Fatalf("checksum = %d, want %d", rec.Checksum, csum)
	}
}

func TestParseResponseRejects(t *testing.T) {
	good := mustHex(realDiscoveryResponseHex)

	wrongType := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(wrongType[0:2], TypeRequest)
	if _, err := ParseResponse(wrongType, DefaultCookie); !errors.Is(err, ErrNotResponse) {
		t.Fatalf("expected ErrNotResponse, got %v", err)
	}

	// Cookie mismatch must be discarded (the DLL drops these silently,
	// and the real server only ever echoes 0x9506).
	if _, err := ParseResponse(good, 0x9999); !errors.Is(err, ErrCookieMismatch) {
		t.Fatalf("expected ErrCookieMismatch, got %v", err)
	}

	if _, err := ParseResponse(good[:72], DefaultCookie); !errors.Is(err, ErrShortResponse) {
		t.Fatalf("expected ErrShortResponse for old 72-byte size, got %v", err)
	}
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
			resp := BuildFakeResponse(cookie, "FAKE-SERVER",
				net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
				net.IPv4(192, 168, 0, 42), "Ver 0.0.0", "FAKE MAKER", "FAKE-MODEL")
			// Send the same response twice: the client must dedup.
			_, _ = srv.WriteToUDP(resp, from)
			_, _ = srv.WriteToUDP(resp, from)
			// And one with a wrong cookie: must be dropped.
			bad := BuildFakeResponse(cookie+1, "FAKE-SERVER", nil, nil, "", "", "")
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
	if got := res.Records[0]; got.Name != "FAKE-SERVER" || got.Model != "FAKE-MODEL" {
		t.Fatalf("record fields = %+v", got)
	}
	if res.Dropped < 1 {
		t.Fatalf("dropped = %d, want >= 1 (wrong-cookie response)", res.Dropped)
	}
	if len(res.Raw) < 3 {
		t.Fatalf("raw packets = %d, want >= 3", len(res.Raw))
	}
}

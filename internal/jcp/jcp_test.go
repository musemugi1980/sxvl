package jcp

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeTransport replies based on the request frame's type: it returns
// the canned datagram registered for that type and records sends.
type fakeTransport struct {
	sent    [][]byte
	replies map[uint16][]byte
}

func (f *fakeTransport) Send(b []byte) error {
	f.sent = append(f.sent, append([]byte(nil), b...))
	return nil
}
func (f *fakeTransport) Receive() ([]byte, error) {
	last := f.sent[len(f.sent)-1]
	typ := binary.BigEndian.Uint16(last[0:2])
	return f.replies[typ], nil
}
func (f *fakeTransport) Close() error { return nil }

func TestVocabulary(t *testing.T) {
	// Spot-check the commands the SXVL project cares about, copied
	// from Sxuptp.dll .data.
	for _, want := range []string{"GET USB_DEVICE_LIST", "GET EEP_DATA", "EXEC REBOOT SYSTEM:", "POLLING", "GET STATUS:"} {
		found := false
		for _, c := range Commands {
			if c == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("vocabulary missing %q", want)
		}
	}
}

// TestBuildRequestMatchesCapture: the frames we build must be
// byte-identical to the official client's (events.txt [7] and [10]).
func TestBuildRequestMatchesCapture(t *testing.T) {
	got1, err := BuildRequest(TypeDeviceListFirst, 1, CmdGetUSBDeviceList)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realJCPRequestType1Hex); !bytes.Equal(got1, want) {
		t.Fatalf("type-1 frame differs from capture:\n got % x\nwant % x", got1, want)
	}
	got3, err := BuildRequest(TypeDeviceListNext, 1, CmdGetUSBDeviceList)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realJCPRequestType3Hex); !bytes.Equal(got3, want) {
		t.Fatalf("type-3 frame differs from capture:\n got % x\nwant % x", got3, want)
	}
	if _, err := BuildRequest(7, 1, CmdGetUSBDeviceList); err == nil {
		t.Fatal("expected error for type without confirmed trailer")
	}
}

// TestParseResponseRealCapture parses the actual type-1 response
// (events.txt [9]) and checks header words and the device record.
func TestParseResponseRealCapture(t *testing.T) {
	raw := mustHex(realJCPResponseType1Hex)
	resp, err := ParseResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Type != 1 || resp.Word2 != 0 || resp.Word4 != 0 || resp.Word6 != 0x58 {
		t.Fatalf("header = type %d words %d/%d/%d, want 1, 0/0/0x58",
			resp.Type, resp.Word2, resp.Word4, resp.Word6)
	}
	if len(resp.Record) != RecordLen {
		t.Fatalf("record len = %d, want %d", len(resp.Record), RecordLen)
	}

	dev, err := ParseDeviceRecord(resp.Record)
	if err != nil {
		t.Fatal(err)
	}
	if dev.Empty() {
		t.Fatal("type-1 record must not be empty")
	}
	if dev.Flag != 1 {
		t.Fatalf("flag = %d, want 1", dev.Flag)
	}
	if dev.Path != "dev-001/005/0" {
		t.Fatalf("path = %q, want %q", dev.Path, "dev-001/005/0")
	}
	if dev.Name != "I-O DATA DEVICE, INC. I-O DATA GV-DTX051" {
		t.Fatalf("name = %q", dev.Name)
	}
	if dev.Unknown3C != ([2]byte{0x80, 0x83}) {
		t.Fatalf("unknown3c = % x, want 80 83", dev.Unknown3C)
	}
	if dev.VID != 0x04bb || dev.PID != 0x053d {
		t.Fatalf("vid:pid = %04x:%04x, want 04bb:053d", dev.VID, dev.PID)
	}
	if dev.Serial != "H11" {
		t.Fatalf("serial = %q, want %q", dev.Serial, "H11")
	}
	if dev.Byte53 != 0xff {
		t.Fatalf("byte53 = %#x, want 0xff", dev.Byte53)
	}
}

// TestParseResponseType3Empty: the type-3 response (events.txt [11])
// is the empty continuation page.
func TestParseResponseType3Empty(t *testing.T) {
	resp, err := ParseResponse(mustHex(realJCPResponseType3Hex))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Type != 3 || resp.Word4 != 0x58 || resp.Word6 != 0 {
		t.Fatalf("header = type %d words %d/%d/%d, want 3, 0/0x58/0",
			resp.Type, resp.Word2, resp.Word4, resp.Word6)
	}
	dev, err := ParseDeviceRecord(resp.Record)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.Empty() {
		t.Fatal("type-3 record must be empty")
	}
	if _, err := ParseResponse(mustHex(realJCPResponseType3Hex)[:100]); err == nil {
		t.Fatal("expected error for short response")
	}
}

// TestGetUSBDeviceListFakeTransport drives the client with the real
// captured responses: page 1 yields the GV-DTX051, page 3 is empty.
func TestGetUSBDeviceListFakeTransport(t *testing.T) {
	ft := &fakeTransport{replies: map[uint16][]byte{
		TypeDeviceListFirst: mustHex(realJCPResponseType1Hex),
		TypeDeviceListNext:  mustHex(realJCPResponseType3Hex),
	}}
	c := &Client{T: ft}
	devs, err := c.GetUSBDeviceList()
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 {
		t.Fatalf("devices = %d, want 1", len(devs))
	}
	if devs[0].VID != 0x04bb || devs[0].PID != 0x053d {
		t.Fatalf("vid:pid = %04x:%04x", devs[0].VID, devs[0].PID)
	}
	// Both pages must have been requested with the captured frames.
	if len(ft.sent) != 2 {
		t.Fatalf("sent %d frames, want 2", len(ft.sent))
	}
	if !bytes.Equal(ft.sent[0], mustHex(realJCPRequestType1Hex)) ||
		!bytes.Equal(ft.sent[1], mustHex(realJCPRequestType3Hex)) {
		t.Fatal("sent frames differ from capture")
	}
}

// TestBuildResponseRoundTrip: BuildResponse reproduces the captured
// header patterns, so fake servers can answer realistically.
func TestBuildResponseRoundTrip(t *testing.T) {
	rec := mustHex(realJCPResponseType1Hex)[HeaderLen:]
	got, err := BuildResponse(TypeDeviceListFirst, rec)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realJCPResponseType1Hex); !bytes.Equal(got, want) {
		t.Fatal("type-1 BuildResponse differs from capture")
	}
	got, err = BuildResponse(TypeDeviceListNext, make([]byte, RecordLen))
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realJCPResponseType3Hex); !bytes.Equal(got, want) {
		t.Fatal("type-3 BuildResponse differs from capture")
	}
}

// TestAgainstFakeUDPServer exercises DialUDP + GetUSBDeviceList
// against an in-process fake server that answers with the captured
// response datagrams. It skips when the sandbox forbids UDP sends
// entirely (observed on the Muse VM: loopback sendto returns EPERM).
func TestAgainstFakeUDPServer(t *testing.T) {
	// Probe UDP round-trip availability first (same pattern as the
	// discovery tests).
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	probe, err := DialUDP(echo.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Skipf("UDP dial unavailable: %v", err)
	}
	defer probe.Close()
	if err := probe.Send([]byte("probe")); err != nil {
		t.Skipf("UDP send unavailable in this environment: %v", err)
	}
	if _, err := probe.Receive(); err != nil {
		t.Skipf("UDP round-trip unavailable in this environment: %v", err)
	}

	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	replies := map[uint16][]byte{
		TypeDeviceListFirst: mustHex(realJCPResponseType1Hex),
		TypeDeviceListNext:  mustHex(realJCPResponseType3Hex),
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 2 {
				continue
			}
			if resp, ok := replies[binary.BigEndian.Uint16(buf[:2])]; ok {
				_, _ = srv.WriteToUDP(resp, from)
			}
		}
	}()

	tr, err := DialUDP(srv.LocalAddr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c := &Client{T: tr}
	devs, err := c.GetUSBDeviceList()
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0].PID != 0x053d {
		t.Fatalf("devices = %+v", devs)
	}
}

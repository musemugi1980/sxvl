package jcp

// The real device-info packet, transcribed from
// capture/connect_events.txt [8] (WN-G300TVGR, 192.0.2.199 ->
// 192.0.2.24:19540, official SX Virtual Link 5.2.1 client,
// 2026-12-16). See capture/CONNECT_FINDINGS.md §3.

import (
	"bytes"
	"encoding/hex"
	"net"
	"testing"
)

const realDeviceInfoHex = "29080105c00002c7303230310000000001000000000000000000000000000000" +
	"0000000000000000000000000000000048313100000000000000000000000000" +
	"120102000000004004bb053d0100010200010000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0902002e01010080fa0904000004ffffff000705810202000007050202020000" +
	"0705830300400107058402020000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000" +
	"0000000000000000000000000000000000000000000000000000000000000000"

func realDeviceInfo(t *testing.T) []byte {
	t.Helper()
	b, err := hex.DecodeString(realDeviceInfoHex)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != DeviceInfoLen {
		t.Fatalf("fixture is %d bytes, want %d", len(b), DeviceInfoLen)
	}
	return b
}

func TestParseDeviceInfoRealCapture(t *testing.T) {
	raw := realDeviceInfo(t)
	if !IsDeviceInfoPacket(raw) {
		t.Fatal("real packet not recognized by IsDeviceInfoPacket")
	}
	info, err := ParseDeviceInfo(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ServerIP.Equal(net.ParseIP("192.0.2.199")) {
		t.Errorf("ServerIP = %v, want 192.0.2.199", info.ServerIP)
	}
	if info.Serial != "H11" {
		t.Errorf("Serial = %q, want H11", info.Serial)
	}
	if info.VID != 0x04bb || info.PID != 0x053d {
		t.Errorf("VID/PID = %04x:%04x, want 04bb:053d", info.VID, info.PID)
	}
	// The un-swapped device descriptor must be the canonical USB
	// form (CONNECT_FINDINGS.md §3: identical to the descriptor
	// the TCP enumeration returned).
	wantDev := []byte{
		0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40,
		0xbb, 0x04, 0x3d, 0x05, 0x00, 0x01, 0x01, 0x02, 0x00, 0x01,
	}
	if !bytes.Equal(info.DeviceDescriptor, wantDev) {
		t.Errorf("DeviceDescriptor = % x, want % x", info.DeviceDescriptor, wantDev)
	}
	// Same for the configuration set: wTotalLength 46 and
	// wMaxPacketSize 512 back in little-endian.
	wantCfg := []byte{
		0x09, 0x02, 0x2e, 0x00, 0x01, 0x01, 0x00, 0x80, 0xfa,
		0x09, 0x04, 0x00, 0x00, 0x04, 0xff, 0xff, 0xff, 0x00,
		0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00,
		0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,
		0x07, 0x05, 0x83, 0x03, 0x40, 0x00, 0x01,
		0x07, 0x05, 0x84, 0x02, 0x00, 0x02, 0x00,
	}
	if !bytes.Equal(info.ConfigDescriptor, wantCfg) {
		t.Errorf("ConfigDescriptor = % x, want % x", info.ConfigDescriptor, wantCfg)
	}
}

func TestBuildDeviceInfoRoundTrip(t *testing.T) {
	real, err := ParseDeviceInfo(realDeviceInfo(t))
	if err != nil {
		t.Fatal(err)
	}
	built, err := BuildDeviceInfo(real.ServerIP, real.Serial,
		real.DeviceDescriptor, real.ConfigDescriptor)
	if err != nil {
		t.Fatal(err)
	}
	// The header constants and descriptor regions must reproduce
	// the captured packet byte-for-byte.
	raw := realDeviceInfo(t)
	for _, r := range [][2]int{{0, 0x14}, {0x30, 0x40}, {0x40, 0x52}, {0x80, 0xae}} {
		if !bytes.Equal(built[r[0]:r[1]], raw[r[0]:r[1]]) {
			t.Errorf("bytes [%#x:%#x] differ: built % x, real % x",
				r[0], r[1], built[r[0]:r[1]], raw[r[0]:r[1]])
		}
	}
	again, err := ParseDeviceInfo(built)
	if err != nil {
		t.Fatal(err)
	}
	if again.Serial != real.Serial || again.VID != real.VID || again.PID != real.PID ||
		!bytes.Equal(again.ConfigDescriptor, real.ConfigDescriptor) {
		t.Errorf("round trip mismatch: %+v", again)
	}
}

func TestParseDeviceInfoRejects(t *testing.T) {
	if _, err := ParseDeviceInfo(make([]byte, 520)); err == nil {
		t.Error("520-byte datagram accepted as device-info")
	}
	bad := realDeviceInfo(t)
	bad[0] = 0x28
	if _, err := ParseDeviceInfo(bad); err == nil {
		t.Error("bad magic accepted as device-info")
	}
	if IsDeviceInfoPacket(make([]byte, DeviceInfoLen)) {
		t.Error("all-zero 1024 bytes recognized as device-info")
	}
}

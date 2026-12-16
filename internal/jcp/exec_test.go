package jcp

import (
	"bytes"
	"net"
	"testing"
)

// capturedScannerArgs are the arguments the official client used in
// both connect captures: server WN-G300TVGR (192.0.2.199), client
// 192.0.2.24, device dev-001/005/0, keep-alive port 49235.
func capturedScannerArgs() ScannerArgs {
	return ScannerArgs{
		ServerMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		ClientIP:      net.IPv4(192, 0, 2, 24),
		DevicePath:    "dev-001/005/0",
		KeepAlivePort: 49235,
	}
}

// TestBuildScannerConnectMatchesCapture: the frames we build must be
// byte-identical to the official client's EXEC SCANNER CONNECT:
// frames (connect_events.txt [4] and [6]).
func TestBuildScannerConnectMatchesCapture(t *testing.T) {
	args := capturedScannerArgs()
	got1, err := BuildScannerConnect(TypeDeviceListFirst, 1, args)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realExecConnectRequestType1Hex); !bytes.Equal(got1, want) {
		t.Fatalf("type-1 CONNECT frame differs from capture:\n got % x\nwant % x", got1, want)
	}
	got3, err := BuildScannerConnect(TypeDeviceListNext, 1, args)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realExecConnectRequestType3Hex); !bytes.Equal(got3, want) {
		t.Fatalf("type-3 CONNECT frame differs from capture:\n got % x\nwant % x", got3, want)
	}
}

// TestBuildScannerDisconnectMatchesCapture: same for the DISCONNECT
// frames (connect2_events.txt [13] and [15]). Note the captured
// DISCONNECT has no "LT" block even though KeepAlivePort is set in
// args; the builder must ignore it.
func TestBuildScannerDisconnectMatchesCapture(t *testing.T) {
	args := capturedScannerArgs()
	got1, err := BuildScannerDisconnect(TypeDeviceListFirst, 1, args)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realExecDisconnectRequestType1Hex); !bytes.Equal(got1, want) {
		t.Fatalf("type-1 DISCONNECT frame differs from capture:\n got % x\nwant % x", got1, want)
	}
	got3, err := BuildScannerDisconnect(TypeDeviceListNext, 1, args)
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(realExecDisconnectRequestType3Hex); !bytes.Equal(got3, want) {
		t.Fatalf("type-3 DISCONNECT frame differs from capture:\n got % x\nwant % x", got3, want)
	}
	if _, err := BuildScannerConnect(7, 1, args); err == nil {
		t.Fatal("expected error for unconfirmed message type")
	}
	bad := capturedScannerArgs()
	bad.ServerMAC = net.HardwareAddr{0x00, 0xa0}
	if _, err := BuildScannerConnect(TypeDeviceListFirst, 1, bad); err == nil {
		t.Fatal("expected error for short MAC")
	}
}

// TestParseScannerResponseRealCapture checks the EXEC responses
// (connect_events.txt [5] and [7]): type 1 carries status "OK" and
// value 3 in Word6; type 3 carries value 3 in Word4 and no status.
func TestParseScannerResponseRealCapture(t *testing.T) {
	resp1, err := ParseResponse(mustHex(realExecConnectResponseType1Hex))
	if err != nil {
		t.Fatal(err)
	}
	res1 := ParseScannerResponse(resp1)
	if res1.Status != "OK" || res1.Value != 3 {
		t.Fatalf("type-1 result = status %q value %d, want \"OK\"/3", res1.Status, res1.Value)
	}
	resp3, err := ParseResponse(mustHex(realExecConnectResponseType3Hex))
	if err != nil {
		t.Fatal(err)
	}
	res3 := ParseScannerResponse(resp3)
	if res3.Status != "" || res3.Value != 3 {
		t.Fatalf("type-3 result = status %q value %d, want \"\"/3", res3.Status, res3.Value)
	}
}

// TestScannerConnectFakeTransport drives the full two-page EXEC
// exchange against the captured responses and checks that the sent
// frames are byte-identical to the capture.
func TestScannerConnectFakeTransport(t *testing.T) {
	ft := &fakeTransport{replies: map[uint16][]byte{
		TypeDeviceListFirst: mustHex(realExecConnectResponseType1Hex),
		TypeDeviceListNext:  mustHex(realExecConnectResponseType3Hex),
	}}
	c := &Client{T: ft}
	res, err := c.ScannerConnect(capturedScannerArgs())
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "OK" {
		t.Fatalf("status = %q, want \"OK\"", res.Status)
	}
	if len(ft.sent) != 2 {
		t.Fatalf("sent %d frames, want 2", len(ft.sent))
	}
	if !bytes.Equal(ft.sent[0], mustHex(realExecConnectRequestType1Hex)) ||
		!bytes.Equal(ft.sent[1], mustHex(realExecConnectRequestType3Hex)) {
		t.Fatal("sent frames differ from capture")
	}

	// DISCONNECT runs the same exchange shape with its own frames.
	ft2 := &fakeTransport{replies: map[uint16][]byte{
		TypeDeviceListFirst: mustHex(realExecConnectResponseType1Hex),
		TypeDeviceListNext:  mustHex(realExecConnectResponseType3Hex),
	}}
	c2 := &Client{T: ft2}
	if _, err := c2.ScannerDisconnect(capturedScannerArgs()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ft2.sent[0], mustHex(realExecDisconnectRequestType1Hex)) ||
		!bytes.Equal(ft2.sent[1], mustHex(realExecDisconnectRequestType3Hex)) {
		t.Fatal("sent DISCONNECT frames differ from capture")
	}
}

// TestDeviceRecordInUseBy: in the connect captures the device-list
// record carries the connected client's IPv4 at +0x38 while the
// device is in use (connect_events.txt [35]) and zeros when free
// (connect_events.txt [1]).
func TestDeviceRecordInUseBy(t *testing.T) {
	resp, err := ParseResponse(mustHex(realJCPResponseType1Hex))
	if err != nil {
		t.Fatal(err)
	}
	dev, err := ParseDeviceRecord(resp.Record)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.InUseBy.Equal(net.IPv4(0, 0, 0, 0)) {
		t.Fatalf("in-use-by = %v, want 0.0.0.0 (device free)", dev.InUseBy)
	}

	// Same record with the in-use client address patched in, as in
	// connect_events.txt [35] (record-relative +0x38 = c0 00 02 18).
	rec := append([]byte(nil), resp.Record...)
	copy(rec[devOffInUseBy:], []byte{192, 0, 2, 24})
	dev, err = ParseDeviceRecord(rec)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.InUseBy.Equal(net.IPv4(192, 0, 2, 24)) {
		t.Fatalf("in-use-by = %v, want 192.0.2.24", dev.InUseBy)
	}
}

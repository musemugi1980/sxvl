package jcp

import (
	"bytes"
	"testing"
)

// The keep-alive frame the official client sent every ~8 s while
// connected (connect_events.txt [26]):
//
//	00 13 4b 41 64 65 76 2d 30 30 31 2f 30 30 35 2f 30 00 00
const realKeepAliveFrameHex = "00134b416465762d3030312f3030352f300000"

// TestBuildKeepAliveFrameMatchesCapture: the frame we build for the
// captured device path must be byte-identical to the real one.
func TestBuildKeepAliveFrameMatchesCapture(t *testing.T) {
	got := BuildKeepAliveFrame("dev-001/005/0")
	want := mustHex(realKeepAliveFrameHex)
	if !bytes.Equal(got, want) {
		t.Fatalf("keep-alive frame differs from capture:\n got % x\nwant % x", got, want)
	}
}

// TestParseKeepAliveFrameRealCapture round-trips the captured frame
// and rejects malformed ones.
func TestParseKeepAliveFrameRealCapture(t *testing.T) {
	path, err := ParseKeepAliveFrame(mustHex(realKeepAliveFrameHex))
	if err != nil {
		t.Fatal(err)
	}
	if path != "dev-001/005/0" {
		t.Fatalf("path = %q, want %q", path, "dev-001/005/0")
	}

	bad := mustHex(realKeepAliveFrameHex)
	bad[1] = 0x14 // length word no longer matches the datagram
	if _, err := ParseKeepAliveFrame(bad); err == nil {
		t.Fatal("expected error for wrong length word")
	}
	bad = mustHex(realKeepAliveFrameHex)
	bad[2] = 'X'
	if _, err := ParseKeepAliveFrame(bad); err == nil {
		t.Fatal("expected error for wrong magic")
	}
	if _, err := ParseKeepAliveFrame([]byte{0x00}); err == nil {
		t.Fatal("expected error for short frame")
	}
}

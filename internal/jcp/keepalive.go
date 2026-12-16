package jcp

// Keep-alive frames, confirmed by the real captures of 2026-12-16
// (capture/CONNECT_FINDINGS.md §4; connect_events.txt [26]-[33]).
//
// While a device is claimed with EXEC SCANNER CONNECT:, the client
// and server exchange a short UDP frame every ~8 seconds:
//
//	00 13 | "KA" | "dev-001/005/0" | 00 00
//
//   - +0x00 u16be is the total frame length itself (0x0013 = 19 for
//     the captured device path).
//   - +0x02 is the ASCII magic "KA", followed by the device path
//     (not NUL-terminated; the frame ends with two zero bytes).
//   - The client sends the frame from an ephemeral UDP port to the
//     server port it announced in the CONNECT "LT" block (49235 in
//     the capture), and the server echoes the identical frame back
//     from that port to the client's source port.

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// KeepAliveMagic is the 2-byte ASCII magic at +0x02 of a keep-alive
// frame.
const KeepAliveMagic = "KA"

// BuildKeepAliveFrame builds the keep-alive frame for a device path,
// byte-identical to the captured official client's for the same
// path: {u16be total length, "KA", path, 0x00, 0x00}.
func BuildKeepAliveFrame(devicePath string) []byte {
	n := 2 + len(KeepAliveMagic) + len(devicePath) + 2
	frame := make([]byte, n)
	binary.BigEndian.PutUint16(frame[0:2], uint16(n))
	copy(frame[2:], KeepAliveMagic)
	copy(frame[2+len(KeepAliveMagic):], devicePath)
	// The last two bytes stay zero.
	return frame
}

// ParseKeepAliveFrame validates a keep-alive frame (length word
// matching the datagram, "KA" magic) and returns its device path.
func ParseKeepAliveFrame(data []byte) (string, error) {
	if len(data) < 2+len(KeepAliveMagic)+2 {
		return "", fmt.Errorf("%w: keep-alive frame needs at least %d bytes, got %d",
			ErrShortFrame, 2+len(KeepAliveMagic)+2, len(data))
	}
	if n := int(binary.BigEndian.Uint16(data[0:2])); n != len(data) {
		return "", fmt.Errorf("jcp: keep-alive length word %d, datagram is %d bytes", n, len(data))
	}
	if !bytes.Equal(data[2:2+len(KeepAliveMagic)], []byte(KeepAliveMagic)) {
		return "", fmt.Errorf("jcp: keep-alive magic %q, want %q", data[2:2+len(KeepAliveMagic)], KeepAliveMagic)
	}
	return string(data[2+len(KeepAliveMagic) : len(data)-2]), nil
}

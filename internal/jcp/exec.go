package jcp

// EXEC SCANNER CONNECT: / DISCONNECT: — the JCP commands that claim
// and release a USB device before/after the TCP SXUPTP session.
// Confirmed by the real captures of 2026-12-16
// (capture/CONNECT_FINDINGS.md §2; connect_events.txt [4]-[7] for
// CONNECT, connect2_events.txt [13]-[19] for DISCONNECT).
//
// Unlike GET USB_DEVICE_LIST, the command string is NOT
// NUL-terminated inside the frame: a binary argument block follows
// the colon immediately:
//
//	+0  0x01                      (constant, uninterpreted)
//	+1  0x06                      (constant; equals the MAC length,
//	                               but that reading is unconfirmed)
//	+2  server MAC (6 bytes)
//	+8  client IPv4 (4 bytes, network order)
//	+12 device path, NUL-terminated ("dev-001/005/0")
//
// CONNECT then appends, right after the path NUL:
//
//	"LT" 0x02  keep-alive UDP port (u16be)
//
// The captured port was 49235 (0xc053), and the server really used
// that port for the keep-alive echo afterwards, so the client is
// telling the server where to run the keep-alive. DISCONNECT has no
// such block; the rest of the frame is zero.
//
// Frame shape differs per type, like the response-value word:
//
//	type 1: 510-byte frame, field at +0x54 = 00 00 02 00
//	type 3:  88-byte frame, field at +0x54 = 00 03 02 00
//
// (The 510-byte length of the type-1 frame is unexplained; the last
// meaningful byte is at +0x56 in every EXEC frame.)
//
// Responses are ordinary 520-byte JCP responses:
//
//	type 1: header {1, 0, 0, 3}, record starts with "OK\0"
//	type 3: header {3, 0, 3, 0}, record all zero
//
// The value 3 sits in the same per-type word as the GET responses'
// 0x58 (Word6 for type 1, Word4 for type 3); its meaning is
// uninterpreted (CONNECT_FINDINGS.md §5).

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// Command strings for the scanner connect/disconnect EXECs, from
// Sxuptp.dll's vocabulary (see Commands), with the framing confirmed
// by the captures.
const (
	CmdExecScannerConnect    = "EXEC SCANNER CONNECT:"
	CmdExecScannerDisconnect = "EXEC SCANNER DISCONNECT:"
)

// ExecFrameLen is the fixed length of a type-1 EXEC request frame
// (510 bytes; the type-3 frame uses the usual FrameLen = 88).
const ExecFrameLen = 510

// execFieldAt54 is the 4-byte field at +0x54 of an EXEC request
// frame, per message type, reproduced from the capture. The last two
// bytes (02 00) match the GET frames; the byte at +0x55 differs
// (0x00 for type 1, 0x03 for type 3) and is uninterpreted.
var execFieldAt54 = map[uint16][4]byte{
	TypeDeviceListFirst: {0x00, 0x00, 0x02, 0x00},
	TypeDeviceListNext:  {0x00, 0x03, 0x02, 0x00},
}

// ScannerArgs are the binary arguments of an EXEC SCANNER
// CONNECT:/DISCONNECT: frame.
type ScannerArgs struct {
	ServerMAC     net.HardwareAddr // server's MAC (6 bytes)
	ClientIP      net.IP           // client's IPv4 (4 bytes)
	DevicePath    string           // e.g. "dev-001/005/0"
	KeepAlivePort uint16           // CONNECT only; ignored for DISCONNECT
}

// buildScannerFrame builds one EXEC SCANNER request frame. connect
// selects the command string and whether the "LT" keep-alive block
// is appended.
func buildScannerFrame(msgType, seq uint16, connect bool, args ScannerArgs) ([]byte, error) {
	field, ok := execFieldAt54[msgType]
	if !ok {
		return nil, fmt.Errorf("%w %d", ErrUnknownType, msgType)
	}
	if len(args.ServerMAC) != 6 {
		return nil, fmt.Errorf("jcp: server MAC must be 6 bytes, got %d", len(args.ServerMAC))
	}
	ip4 := args.ClientIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("jcp: client IP must be IPv4, got %v", args.ClientIP)
	}
	if args.DevicePath == "" {
		return nil, errors.New("jcp: device path is empty")
	}

	cmd := CmdExecScannerDisconnect
	frameLen := FrameLen
	if msgType == TypeDeviceListFirst {
		frameLen = ExecFrameLen
	}
	if connect {
		cmd = CmdExecScannerConnect
	}

	// Argument block, laid out right after the command's colon.
	var arg []byte
	arg = append(arg, 0x01, 0x06) // constants, uninterpreted
	arg = append(arg, args.ServerMAC...)
	arg = append(arg, ip4...)
	arg = append(arg, args.DevicePath...)
	arg = append(arg, 0x00)
	if connect {
		arg = append(arg, 'L', 'T', 0x02)
		arg = append(arg, byte(args.KeepAlivePort>>8), byte(args.KeepAlivePort))
	}
	if 4+len(cmd)+len(arg) > offTrailer {
		return nil, fmt.Errorf("jcp: EXEC arguments too long: %d bytes", len(cmd)+len(arg))
	}

	frame := make([]byte, frameLen)
	binary.BigEndian.PutUint16(frame[0:2], msgType)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	copy(frame[4:], cmd)
	copy(frame[4+len(cmd):], arg)
	copy(frame[offTrailer:], field[:])
	return frame, nil
}

// BuildScannerConnect builds one EXEC SCANNER CONNECT: frame
// (type 1: 510 bytes, type 3: 88 bytes), byte-identical to the
// captured official client's for the same arguments.
func BuildScannerConnect(msgType, seq uint16, args ScannerArgs) ([]byte, error) {
	return buildScannerFrame(msgType, seq, true, args)
}

// BuildScannerDisconnect builds one EXEC SCANNER DISCONNECT: frame.
// args.KeepAlivePort is ignored (the captured frame has no "LT"
// block).
func BuildScannerDisconnect(msgType, seq uint16, args ScannerArgs) ([]byte, error) {
	return buildScannerFrame(msgType, seq, false, args)
}

// ScannerResult is the parsed outcome of one EXEC SCANNER exchange.
type ScannerResult struct {
	Type uint16 // message type of the response (1 or 3)
	// Status is the NUL-terminated string at the start of the
	// type-1 response record ("OK" in the capture). The type-3
	// record is all zero, so Status is empty there.
	Status string
	// Value is the per-type value word: Word6 for type 1, Word4
	// for type 3 (3 for EXEC, 0x58 for GET type 1). Uninterpreted.
	Value uint16
	Raw   *Response
}

// ParseScannerResponse interprets a JCP response as an EXEC SCANNER
// result. It does not check the status; see ScannerConnect.
func ParseScannerResponse(resp *Response) *ScannerResult {
	res := &ScannerResult{Type: resp.Type, Raw: resp}
	switch resp.Type {
	case TypeDeviceListFirst:
		res.Value = resp.Word6
		res.Status = cstr(resp.Record, 0, len(resp.Record))
	case TypeDeviceListNext:
		res.Value = resp.Word4
	}
	return res
}

// scannerExec runs the two-page EXEC exchange (type 1, then type 3)
// the way the official client does and checks the type-1 status.
func (c *Client) scannerExec(connect bool, args ScannerArgs) (*ScannerResult, error) {
	build := BuildScannerDisconnect
	if connect {
		build = BuildScannerConnect
	}
	var first *ScannerResult
	for _, msgType := range []uint16{TypeDeviceListFirst, TypeDeviceListNext} {
		frame, err := build(msgType, c.seq(), args)
		if err != nil {
			return nil, err
		}
		resp, err := c.roundTripFrame(frame, msgType)
		if err != nil {
			return nil, err
		}
		res := ParseScannerResponse(resp)
		if msgType == TypeDeviceListFirst {
			if res.Status != "OK" {
				return res, fmt.Errorf("jcp: EXEC SCANNER status %q, want \"OK\"", res.Status)
			}
			first = res
		}
	}
	return first, nil
}

// ScannerConnect claims the device with EXEC SCANNER CONNECT:
// (type 1, then type 3), as captured. On success the server sends
// its 1024-byte device-info packet and accepts the TCP SXUPTP
// session (see internal/session); this method only performs the
// JCP exchange itself.
func (c *Client) ScannerConnect(args ScannerArgs) (*ScannerResult, error) {
	return c.scannerExec(true, args)
}

// ScannerDisconnect releases the device with EXEC SCANNER
// DISCONNECT: (type 1, then type 3), as captured; the TCP session
// is closed by the client right after.
func (c *Client) ScannerDisconnect(args ScannerArgs) (*ScannerResult, error) {
	return c.scannerExec(false, args)
}

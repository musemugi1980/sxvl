// Package session implements the TCP SXUPTP session framing spoken
// by the WN-G300TVGR on TCP port 19540 after a device has been
// claimed with JCP EXEC SCANNER CONNECT: (see internal/jcp and
// capture/CONNECT_FINDINGS.md §6). Only the control-transfer framing
// is confirmed so far: the real capture of 2026-12-16
// (capture/connect_events.txt [12]-[24]) contains the six
// GET_DESCRIPTOR exchanges of a USB enumeration, and nothing else.
//
// Control request (22 bytes, fixed):
//
//	+0x00 u16be type = 1
//	+0x02 u16be sequence number (starts at 0, increments per request)
//	+0x04 u16be 1 in requests, 0 in responses (request/response flag)
//	+0x06 u16be 0x0500 in requests, 0 in responses — constant,
//	      UNINTERPRETED
//	+0x08 u16be 0x0201 in requests — constant, UNINTERPRETED;
//	      in responses this word is the data length instead
//	+0x0a u16be 8 (setup packet length) — requests only
//	+0x0c 8-byte USB setup packet, transformed: bmRequestType and
//	      bRequest verbatim, wValue and wIndex stored BIG-ENDIAN
//	      (word-swapped vs USB), wLength zeroed
//	+0x14 u16be the real wLength, moved out of the setup packet
//
// Control response (10-byte header + data):
//
//	+0x00 u16be type = 1, +0x02 u16be seq echo, +0x04 u16be 0,
//	+0x06 u16be 0, +0x08 u16be data length, then the data in
//
// genuine USB byte order (no transformation). The data may be
// shorter than the requested wLength (e.g. string descriptors).
package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// DefaultPort is the TCP port of the SXUPTP session (19540, the
// same number as the UDP discovery/JCP port).
const DefaultPort = 19540

const (
	// TypeControl is the message type of a control transfer frame.
	TypeControl = 1

	// RequestLen is the fixed control-request frame length.
	RequestLen = 22
	// ResponseHeaderLen is the fixed control-response header length;
	// the data follows it.
	ResponseHeaderLen = 10

	// reqWord6 is the uninterpreted constant at +0x06 of a request.
	reqWord6 = 0x0500
	// reqWord8 is the uninterpreted constant at +0x08 of a request.
	reqWord8 = 0x0201
	// setupLen is the value at +0x0a of a request: the USB setup
	// packet is always 8 bytes.
	setupLen = 8

	offSetup  = 0x0c // setup packet inside a request frame
	offLength = 0x14 // real wLength inside a request frame
)

// ErrShortFrame is returned when a frame is too short.
var ErrShortFrame = errors.New("session: frame too short")

// Setup is one USB control-transfer setup packet, in host terms:
// Value, Index and Length are the semantic (USB) values. The wire
// transformation (big-endian wValue/wIndex, wLength moved to the
// frame tail) is applied by BuildControlRequest and undone by
// ParseControlRequest.
type Setup struct {
	RequestType uint8 // bmRequestType
	Request     uint8 // bRequest
	Value       uint16
	Index       uint16
	Length      uint16 // wLength
}

// BuildControlRequest builds the 22-byte control-request frame for
// one control transfer, byte-identical to the captured official
// client's frames for the same setup packet.
func BuildControlRequest(seq uint16, s Setup) []byte {
	frame := make([]byte, RequestLen)
	binary.BigEndian.PutUint16(frame[0:2], TypeControl)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	binary.BigEndian.PutUint16(frame[4:6], 1) // request flag
	binary.BigEndian.PutUint16(frame[6:8], reqWord6)
	binary.BigEndian.PutUint16(frame[8:10], reqWord8)
	binary.BigEndian.PutUint16(frame[10:12], setupLen)
	frame[offSetup] = s.RequestType
	frame[offSetup+1] = s.Request
	// wValue and wIndex are stored big-endian on the wire (USB
	// itself is little-endian); wLength is zeroed here and carried
	// at the frame tail instead.
	binary.BigEndian.PutUint16(frame[offSetup+2:offSetup+4], s.Value)
	binary.BigEndian.PutUint16(frame[offSetup+4:offSetup+6], s.Index)
	// frame[offSetup+6:offSetup+8] stays zero (the swallowed wLength).
	binary.BigEndian.PutUint16(frame[offLength:offLength+2], s.Length)
	return frame
}

// ParseControlRequest parses a 22-byte control-request frame back
// into its sequence number and semantic setup packet.
func ParseControlRequest(frame []byte) (seq uint16, s Setup, err error) {
	if len(frame) < RequestLen {
		return 0, s, fmt.Errorf("%w: need %d bytes, got %d", ErrShortFrame, RequestLen, len(frame))
	}
	if typ := binary.BigEndian.Uint16(frame[0:2]); typ != TypeControl {
		return 0, s, fmt.Errorf("session: request type %d, want %d", typ, TypeControl)
	}
	seq = binary.BigEndian.Uint16(frame[2:4])
	s.RequestType = frame[offSetup]
	s.Request = frame[offSetup+1]
	s.Value = binary.BigEndian.Uint16(frame[offSetup+2 : offSetup+4])
	s.Index = binary.BigEndian.Uint16(frame[offSetup+4 : offSetup+6])
	s.Length = binary.BigEndian.Uint16(frame[offLength : offLength+2])
	return seq, s, nil
}

// ControlResponse is one parsed control-transfer response.
type ControlResponse struct {
	Seq  uint16 // +0x02, echo of the request's sequence number
	Data []byte // descriptor/transfer data, genuine USB byte order
	Raw  []byte // full frame as received
}

// ParseControlResponse parses a response frame (10-byte header +
// data). The header's data-length word is authoritative; extra
// trailing bytes are kept in Raw but not in Data.
func ParseControlResponse(frame []byte) (*ControlResponse, error) {
	if len(frame) < ResponseHeaderLen {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrShortFrame, ResponseHeaderLen, len(frame))
	}
	if typ := binary.BigEndian.Uint16(frame[0:2]); typ != TypeControl {
		return nil, fmt.Errorf("session: response type %d, want %d", typ, TypeControl)
	}
	n := int(binary.BigEndian.Uint16(frame[8:10]))
	if len(frame)-ResponseHeaderLen < n {
		return nil, fmt.Errorf("%w: header promises %d data bytes, frame has %d",
			ErrShortFrame, n, len(frame)-ResponseHeaderLen)
	}
	resp := &ControlResponse{
		Seq: binary.BigEndian.Uint16(frame[2:4]),
		Raw: append([]byte(nil), frame...),
	}
	resp.Data = append([]byte(nil), frame[ResponseHeaderLen:ResponseHeaderLen+n]...)
	return resp, nil
}

// BuildControlResponse builds a response frame for seq carrying
// data, reproducing the captured header pattern (used by fake
// servers in tests).
func BuildControlResponse(seq uint16, data []byte) []byte {
	frame := make([]byte, ResponseHeaderLen+len(data))
	binary.BigEndian.PutUint16(frame[0:2], TypeControl)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	// +0x04 and +0x06 stay zero, as in the capture.
	binary.BigEndian.PutUint16(frame[8:10], uint16(len(data)))
	copy(frame[ResponseHeaderLen:], data)
	return frame
}

// Conn is one TCP SXUPTP session to a device server. The zero value
// is not usable; call Dial. A Conn is not safe for concurrent use:
// the framing is a strict request/response ping-pong, as in the
// capture.
type Conn struct {
	conn net.Conn
	seq  uint16
}

// Dial opens the TCP session to the device server at addr
// ("IP:port"; port is DefaultPort in practice). Claiming the device
// first (JCP EXEC SCANNER CONNECT:) is the caller's job.
func Dial(addr string, timeout time.Duration) (*Conn, error) {
	conn, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return nil, err
	}
	return &Conn{conn: conn}, nil
}

// Close closes the session. In the capture the official client
// closes the TCP connection right after JCP EXEC SCANNER
// DISCONNECT:, with no in-band goodbye message.
func (c *Conn) Close() error { return c.conn.Close() }

// ControlTransfer performs one control transfer and returns the
// response data (which may be shorter than setup.Length). The
// sequence number is managed internally, starting at 0 like the
// captured client.
func (c *Conn) ControlTransfer(setup Setup) ([]byte, error) {
	seq := c.seq
	if _, err := c.conn.Write(BuildControlRequest(seq, setup)); err != nil {
		return nil, fmt.Errorf("session: write request: %w", err)
	}
	c.seq++

	header := make([]byte, ResponseHeaderLen)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, fmt.Errorf("session: read response header: %w", err)
	}
	// Reassemble the full frame so ParseControlResponse stays the
	// single place that interprets the header.
	n := int(binary.BigEndian.Uint16(header[8:10]))
	frame := append(header, make([]byte, n)...)
	if _, err := io.ReadFull(c.conn, frame[ResponseHeaderLen:]); err != nil {
		return nil, fmt.Errorf("session: read response data: %w", err)
	}
	resp, err := ParseControlResponse(frame)
	if err != nil {
		return nil, err
	}
	if resp.Seq != seq {
		return nil, fmt.Errorf("session: response seq %d, want %d", resp.Seq, seq)
	}
	return resp.Data, nil
}

// GetDescriptor issues the standard USB GET_DESCRIPTOR control
// transfer (bmRequestType 0x80, bRequest 0x06) for the given
// descriptor type and index — the only transfer the capture
// contains, and the whole of the enumeration sequence.
func (c *Conn) GetDescriptor(descType, index uint8, langID, length uint16) ([]byte, error) {
	return c.ControlTransfer(Setup{
		RequestType: 0x80,
		Request:     0x06,
		Value:       uint16(descType)<<8 | uint16(index),
		Index:       langID,
		Length:      length,
	})
}

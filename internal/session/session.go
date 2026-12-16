// Package session implements the TCP SXUPTP session framing spoken
// by the WN-G300TVGR on TCP port 19540 after a device has been
// claimed with JCP EXEC SCANNER CONNECT: (see internal/jcp and
// capture/CONNECT_FINDINGS.md §6). The control-transfer framing was
// confirmed by the capture of 2026-12-16
// (capture/connect_events.txt [12]-[24], the six GET_DESCRIPTOR
// exchanges of a USB enumeration); the bulk/interrupt framing and
// the cancel frame were confirmed by the recording capture of
// 2026-12-17 (capture/BULK_FINDINGS.md, bulk.go).
//
// All transfers share one TCP connection and one sequence counter.
// The type word is a base type (1 control, 2 interrupt, 3 bulk)
// OR'd with 0x8000 for OUT transfers (host to device) and 0x4000
// for cancels. Responses echo the request's type and sequence
// number and always use the 10-byte header below.
//
// Request header words common to every transfer:
//
//	+0x02 u16be sequence number (one counter for all types)
//	+0x04 u16be 1 in requests, 0 in responses (request/response flag)
//	+0x06 u16be {device address, endpoint address} in requests,
//	      0 in responses. The device address is the middle
//	      component of the JCP device path (5 for dev-001/005/0,
//	      14 for dev-001/014/0 — correlation from two captures,
//	      see capture/BULK_FINDINGS.md §3); the endpoint address
//	      is 0x00 for control, else the USB endpoint address.
//	+0x08 u16be 0x0201 in requests — constant, UNINTERPRETED;
//	      in responses this word is the data length instead
//
// Control request (22 bytes, fixed):
//
//	+0x00 u16be type = 1 (IN) or 0x8001 (OUT)
//	+0x0a u16be 8 (setup packet length) — requests only
//	+0x0c 8-byte USB setup packet, transformed: bmRequestType and
//	      bRequest verbatim, wValue and wIndex stored BIG-ENDIAN
//	      (word-swapped vs USB), wLength zeroed
//	+0x14 u16be the real wLength, moved out of the setup packet
//
// For OUT control transfers (type 0x8001) the OUT data (wLength
// bytes) follows the 22-byte frame; the response carries no data.
//
// Response (10-byte header + data):
//
//	+0x00 u16be type (echo of the request), +0x02 u16be seq echo,
//	+0x04 u16be 0, +0x06 u16be 0, +0x08 u16be data length, then
//
// the data in genuine USB byte order (no transformation). The data
// may be shorter than the requested length (e.g. string
// descriptors, interrupt packets).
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
	// TypeControl is the message type of a control IN transfer
	// frame; TypeControlOut is a control transfer with an OUT data
	// stage. The remaining transfer types are in bulk.go.
	TypeControl    = 1
	TypeControlOut = 0x8001

	// RequestLen is the fixed control-request frame length.
	RequestLen = 22
	// ResponseHeaderLen is the fixed response header length of
	// every transfer type; the data follows it.
	ResponseHeaderLen = 10

	// reqWord8 is the uninterpreted constant at +0x08 of a request.
	reqWord8 = 0x0201
	// setupLen is the value at +0x0a of a control request: the USB
	// setup packet is always 8 bytes.
	setupLen = 8

	// defaultDeviceAddress is the device-address byte used in the
	// +0x06 request word by the package-level frame builders and
	// by a freshly Dialed Conn: 5, the address of the device in
	// the 2026-12-16 enumeration capture (dev-001/005/0). Use
	// Conn.SetDeviceAddress for devices at other addresses (the
	// 2026-12-17 recording capture's device sat at 14).
	defaultDeviceAddress = 5

	offSetup  = 0x0c // setup packet inside a request frame
	offLength = 0x14 // real wLength inside a request frame
)

// word6 composes the +0x06 request word: the device address in
// the high byte, the endpoint address in the low byte (0x00 for
// control transfers). See the package documentation for the
// evidence behind the device-address byte.
func word6(devAddr, endpoint uint8) uint16 {
	return uint16(devAddr)<<8 | uint16(endpoint)
}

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

// BuildControlRequest builds the 22-byte control IN request frame
// for one control transfer, byte-identical to the captured official
// client's frames for the same setup packet. The device-address
// byte is defaultDeviceAddress; use buildControlRequest (or a
// Conn) for a device at another address.
func BuildControlRequest(seq uint16, s Setup) []byte {
	return buildControlRequest(seq, TypeControl, s, defaultDeviceAddress)
}

// buildControlRequest builds a control-request frame of the given
// type (TypeControl or TypeControlOut) for a device at devAddr.
// The frame is the same 22 bytes for both directions; an OUT
// transfer's data follows it on the wire (see Conn.ControlOut).
func buildControlRequest(seq, typ uint16, s Setup, devAddr uint8) []byte {
	frame := make([]byte, RequestLen)
	binary.BigEndian.PutUint16(frame[0:2], typ)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	binary.BigEndian.PutUint16(frame[4:6], 1) // request flag
	binary.BigEndian.PutUint16(frame[6:8], word6(devAddr, 0))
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

// Response is one parsed transfer response of any type: the
// 10-byte header is shared by control, bulk and interrupt
// transfers, and the type and sequence number echo the request's.
type Response struct {
	Type uint16 // +0x00, echo of the request's type
	Seq  uint16 // +0x02, echo of the request's sequence number
	Data []byte // transfer data, genuine USB byte order
	Raw  []byte // full frame as received
}

// ParseResponse parses a response frame (10-byte header + data)
// of any transfer type. The header's data-length word is
// authoritative; extra trailing bytes are kept in Raw but not in
// Data.
func ParseResponse(frame []byte) (*Response, error) {
	if len(frame) < ResponseHeaderLen {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrShortFrame, ResponseHeaderLen, len(frame))
	}
	n := int(binary.BigEndian.Uint16(frame[8:10]))
	if len(frame)-ResponseHeaderLen < n {
		return nil, fmt.Errorf("%w: header promises %d data bytes, frame has %d",
			ErrShortFrame, n, len(frame)-ResponseHeaderLen)
	}
	resp := &Response{
		Type: binary.BigEndian.Uint16(frame[0:2]),
		Seq:  binary.BigEndian.Uint16(frame[2:4]),
		Raw:  append([]byte(nil), frame...),
	}
	resp.Data = append([]byte(nil), frame[ResponseHeaderLen:ResponseHeaderLen+n]...)
	return resp, nil
}

// BuildResponse builds a response frame of the given type for
// seq carrying data, reproducing the captured header pattern
// (used by fake servers in tests).
func BuildResponse(typ, seq uint16, data []byte) []byte {
	frame := make([]byte, ResponseHeaderLen+len(data))
	binary.BigEndian.PutUint16(frame[0:2], typ)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	// +0x04 and +0x06 stay zero, as in the capture.
	binary.BigEndian.PutUint16(frame[8:10], uint16(len(data)))
	copy(frame[ResponseHeaderLen:], data)
	return frame
}

// ControlResponse is one parsed control-transfer response.
type ControlResponse struct {
	Seq  uint16 // +0x02, echo of the request's sequence number
	Data []byte // descriptor/transfer data, genuine USB byte order
	Raw  []byte // full frame as received
}

// ParseControlResponse parses a control-transfer response frame
// (10-byte header + data); see ParseResponse for the framing.
func ParseControlResponse(frame []byte) (*ControlResponse, error) {
	resp, err := ParseResponse(frame)
	if err != nil {
		return nil, err
	}
	if resp.Type != TypeControl {
		return nil, fmt.Errorf("session: response type %d, want %d", resp.Type, TypeControl)
	}
	return &ControlResponse{Seq: resp.Seq, Data: resp.Data, Raw: resp.Raw}, nil
}

// BuildControlResponse builds a control response frame for seq
// carrying data (see BuildResponse).
func BuildControlResponse(seq uint16, data []byte) []byte {
	return BuildResponse(TypeControl, seq, data)
}

// Conn is one TCP SXUPTP session to a device server. The zero value
// is not usable; call Dial. A Conn is not safe for concurrent use:
// its methods run one transfer at a time, waiting for each
// response before returning. (The protocol itself allows several
// outstanding transfers — the captured official client keeps an
// interrupt read pending across other traffic and matches
// responses by sequence number — but this client does not rely on
// that; see capture/BULK_FINDINGS.md §5.3.)
type Conn struct {
	conn    net.Conn
	seq     uint16
	devAddr uint8
}

// Dial opens the TCP session to the device server at addr
// ("IP:port"; port is DefaultPort in practice). Claiming the device
// first (JCP EXEC SCANNER CONNECT:) is the caller's job.
func Dial(addr string, timeout time.Duration) (*Conn, error) {
	conn, err := dialTCP(addr, timeout, 0)
	if err != nil {
		return nil, err
	}
	return &Conn{conn: conn, devAddr: defaultDeviceAddress}, nil
}

// dialRetryInterval is the pause between TCP dial attempts in
// dialTCP's retry mode.
const dialRetryInterval = 200 * time.Millisecond

// dialTCP dials addr once, or — when budget > 0 — keeps retrying
// every dialRetryInterval until the budget elapses. The retry mode
// exists because the WN-G300TVGR does not listen on TCP 19540
// until it has processed an EXEC SCANNER CONNECT: and sent its
// device-info packet (about 300 ms later, capture/
// CONNECT_FINDINGS.md §1): a dial issued the moment the EXEC
// returns is refused even though the claim succeeded. timeout is
// the per-attempt dial timeout.
func dialTCP(addr string, timeout time.Duration, budget time.Duration) (net.Conn, error) {
	if budget <= 0 {
		return net.DialTimeout("tcp4", addr, timeout)
	}
	deadline := time.Now().Add(budget)
	var lastErr error
	attempts := 0
	for {
		attempts++
		conn, err := net.DialTimeout("tcp4", addr, timeout)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		remain := time.Until(deadline)
		if remain <= 0 {
			break
		}
		if remain > dialRetryInterval {
			remain = dialRetryInterval
		}
		time.Sleep(remain)
	}
	return nil, fmt.Errorf("session: dial %s: still failing after %d attempt(s) over %s: %w",
		addr, attempts, budget, lastErr)
}

// DialRetry is like Dial, but retries a refused connection for up
// to budget before giving up (see dialTCP for why). Use it right
// after claiming a device, when the server's TCP listener may not
// be up yet.
func DialRetry(addr string, timeout time.Duration, budget time.Duration) (*Conn, error) {
	conn, err := dialTCP(addr, timeout, budget)
	if err != nil {
		return nil, err
	}
	return &Conn{conn: conn, devAddr: defaultDeviceAddress}, nil
}

// SetDeviceAddress sets the device-address byte used in request
// frames (+0x06 high byte): the middle component of the device
// path the session's device was claimed under (e.g. 14 for
// dev-001/014/0). The default is defaultDeviceAddress, matching
// the enumeration capture's device.
func (c *Conn) SetDeviceAddress(addr uint8) { c.devAddr = addr }

// Close closes the session. In the capture the official client
// closes the TCP connection right after JCP EXEC SCANNER
// DISCONNECT:, with no in-band goodbye message.
func (c *Conn) Close() error { return c.conn.Close() }

// nextSeq allocates the next sequence number. Every new transfer
// (of any type) consumes one; cancels do not (see Conn.Cancel).
func (c *Conn) nextSeq() uint16 {
	seq := c.seq
	c.seq++
	return seq
}

// readResponse reads one response frame and checks that its type
// and sequence number echo the request identified by wantType and
// wantSeq.
func (c *Conn) readResponse(wantType, wantSeq uint16) (*Response, error) {
	header := make([]byte, ResponseHeaderLen)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return nil, fmt.Errorf("session: read response header: %w", err)
	}
	// Reassemble the full frame so ParseResponse stays the
	// single place that interprets the header.
	n := int(binary.BigEndian.Uint16(header[8:10]))
	frame := append(header, make([]byte, n)...)
	if _, err := io.ReadFull(c.conn, frame[ResponseHeaderLen:]); err != nil {
		return nil, fmt.Errorf("session: read response data: %w", err)
	}
	resp, err := ParseResponse(frame)
	if err != nil {
		return nil, err
	}
	if resp.Type != wantType {
		return nil, fmt.Errorf("session: response type %#04x, want %#04x", resp.Type, wantType)
	}
	if resp.Seq != wantSeq {
		return nil, fmt.Errorf("session: response seq %d, want %d", resp.Seq, wantSeq)
	}
	return resp, nil
}

// ControlTransfer performs one control IN transfer and returns
// the response data (which may be shorter than setup.Length). The
// sequence number is managed internally, starting at 0 like the
// captured client.
func (c *Conn) ControlTransfer(setup Setup) ([]byte, error) {
	seq := c.nextSeq()
	if _, err := c.conn.Write(buildControlRequest(seq, TypeControl, setup, c.devAddr)); err != nil {
		return nil, fmt.Errorf("session: write request: %w", err)
	}
	resp, err := c.readResponse(TypeControl, seq)
	if err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// ControlOut performs one control OUT transfer: the request frame
// (type 0x8001) followed by the OUT data stage, whose length must
// equal setup.Length. The server acknowledges with a response
// carrying no data in every captured sample; any data received is
// returned anyway.
func (c *Conn) ControlOut(setup Setup, data []byte) ([]byte, error) {
	if len(data) != int(setup.Length) {
		return nil, fmt.Errorf("session: OUT data is %d bytes, setup wLength is %d",
			len(data), setup.Length)
	}
	seq := c.nextSeq()
	frame := buildControlRequest(seq, TypeControlOut, setup, c.devAddr)
	frame = append(frame, data...)
	if _, err := c.conn.Write(frame); err != nil {
		return nil, fmt.Errorf("session: write request: %w", err)
	}
	resp, err := c.readResponse(TypeControlOut, seq)
	if err != nil {
		return nil, err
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

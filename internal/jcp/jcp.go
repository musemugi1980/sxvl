// Package jcp implements the JCP text-command control protocol as
// actually spoken by the WN-G300TVGR, confirmed by the real capture
// of 2026-12-16 (capture/FINDINGS.md, capture/events.txt [7]-[11]).
//
// Wire format (all on UDP port 19540 — the IANA JCP port 19541 is
// closed on the WN-G300TVGR and was not used):
//
//   - Request: a fixed 88-byte frame {u16be type, u16be seq} with the
//     NUL-terminated command string at +0x04, zeros elsewhere, and a
//     type-specific 4-byte trailer at +0x54..+0x57 reproduced verbatim
//     from the capture (its meaning is uninterpreted):
//     type 1 -> 00 00 02 00, type 3 -> 00 58 02 00.
//   - Response: a single 520-byte datagram: an 8-byte header
//     {u16be type, u16be, u16be, u16be} followed by a 512-byte record.
//     The three header words after the type are uninterpreted; in the
//     capture the value 0x0058 appears at +0x06 in the type-1 response
//     and at +0x04 in the type-3 response.
//
// "GET USB_DEVICE_LIST" is fetched in two pages: type 1 returns the
// first device record, type 3 the continuation (all-zero = no more
// devices). Whether further page types exist is unconfirmed.
//
// The command vocabulary (Commands) comes from Sxuptp.dll's .data
// section; only GET USB_DEVICE_LIST has a confirmed framing so far.
package jcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// DefaultPort is the port JCP actually runs on for the WN-G300TVGR:
// UDP 19540, shared with SXUPTP discovery. (IANA registers jcp =
// 19541, but that port is closed on this device.)
const DefaultPort = 19540

const (
	// FrameLen is the fixed JCP request frame length (0x58 = 88).
	FrameLen = 88
	// ResponseLen is the fixed JCP response datagram length (520).
	ResponseLen = 520
	// HeaderLen is the response header length; the device record
	// follows it.
	HeaderLen = 8
	// RecordLen is the device record length (512).
	RecordLen = ResponseLen - HeaderLen

	// TypeDeviceListFirst requests the first USB device list page.
	TypeDeviceListFirst = 1
	// TypeDeviceListNext requests the next USB device list page.
	TypeDeviceListNext = 3

	// CmdGetUSBDeviceList is the confirmed command string.
	CmdGetUSBDeviceList = "GET USB_DEVICE_LIST"

	offTrailer = 0x54 // request trailer offset (+0x54..+0x57)
)

// Request trailers at +0x54..+0x57, reproduced byte-for-byte from the
// capture (events.txt [7] and [10]). Their meaning is UNINTERPRETED;
// do not "fix" them. Note 0x58 (=88, the frame length) appears in the
// type-3 trailer, and 0x02 in both.
var trailers = map[uint16][4]byte{
	TypeDeviceListFirst: {0x00, 0x00, 0x02, 0x00},
	TypeDeviceListNext:  {0x00, 0x58, 0x02, 0x00},
}

// ErrShortFrame is returned when a datagram is too short.
var ErrShortFrame = errors.New("jcp: frame too short")

// ErrUnknownType is returned for message types whose trailer is not
// confirmed by a capture.
var ErrUnknownType = errors.New("jcp: no confirmed trailer for message type")

// Commands is the JCP command vocabulary found in Sxuptp.dll's .data
// section (VA 0x1000f070 onward, offsets from the strings dump).
// Entries ending in ':' take an argument after the colon in the
// official client's usage; entries with %s are format templates from
// the DLL, kept verbatim. This list is evidence of the vocabulary,
// not of the wire framing (only GET USB_DEVICE_LIST is confirmed).
var Commands = []string{
	"GET USB_DEVICE_LIST",        // 0x1000f078
	"GET SCANNER_STATUS:%s",      // 0x1000f08c
	"GET SCANNER PORT_NAME",      // 0x1000f0a8
	"SET PSDS_MODE:",             // 0x1000f214
	"SET PWSAVING TIMER:",        // 0x1000f224
	"EXEC POWER SAVING:",         // 0x1000f238
	"EXEC SXACV:",                // 0x1000f24c
	"CHK PASSWORD:",              // 0x1000f258
	"CHK PASSWORD",               // 0x1000f7c4
	"GET PICT_LOGLIST:",          // 0x1000f268
	"GET PICT_USERLIST:",         // 0x1000f27c
	"EXEC UPLOAD PICTJOB:",       // 0x1000f290
	"EXEC CANCEL PICTJOB:",       // 0x1000f2a8
	"EXEC DEL PICTJOB:",          // 0x1000f2c0
	"SET PICT_OPTION:",           // 0x1000f2d4
	"GET PICT_OPTION",            // 0x1000f2e8
	"SET PICT_JOB:",              // 0x1000f2f8
	"GET PICTJOB_INFO:",          // 0x1000f308
	"GET PICTJOB_LIST",           // 0x1000f31c
	"SET WAN_OPTION:",            // 0x1000f330
	"GET WAN_OPTION",             // 0x1000f340
	"EXEC UPLOAD WANJOB:",        // 0x1000f350
	"EXEC CANCEL WANJOB:",        // 0x1000f364
	"EXEC DEL WANJOB:",           // 0x1000f378
	"SET WAN_JOB:",               // 0x1000f38c
	"GET WANJOB_INFO:",           // 0x1000f39c
	"GET WANJOB_LIST",            // 0x1000f3b0
	"EXEC SAFE REMOVE:",          // 0x1000f3c0
	"GET STORAGE_INFO:",          // 0x1000f3d4
	"GET STORAGE_LIST",           // 0x1000f3e8
	"GET USBDS_CONNECTINFO:",     // 0x1000f3fc
	"EXEC SET ADDRESS:",          // 0x1000f414
	"EXEC PHYSICAL PORT RESET:",  // 0x1000f428
	"GET PHYSICAL_PORT_STATUS",   // 0x1000f444
	"GET WNETWORK_LIST",          // 0x1000f460
	"EXEC WNETWORK_SCAN:",        // 0x1000f474
	"GET DOCK_STATUS",            // 0x1000f488
	"GET HTTP_PORT_NUM",          // 0x1000f498
	"GET WPA_STATUS",             // 0x1000f4ac
	"EXEC WPA REQUEST:",          // 0x1000f4d0
	"GET USB_PORT_NAME",          // 0x1000f4f8
	"GET LABEL NAME",             // 0x1000f50c
	"SET LABEL NAME",             // 0x1000f51c
	"GET ALL PORT_NAME",          // 0x1000f52c
	"GET STORAGE_STATUS:",        // 0x1000f540
	"GET STORAGE PORT_NAME",      // 0x1000f554
	"EXEC SSL REQUEST:",          // 0x1000f56c
	"GET SSL_STATUS:",            // 0x1000f580
	"GET PORT_NAME_EX",           // 0x1000f67c
	"EXEC RESTART WIRELESS:",     // 0x1000f690
	"EXEC CONFIG WIRELESS_DATA:", // 0x1000f6a8
	"GET PRINTER_LIST",           // 0x1000f6c4
	"GET SCANNER_STATUS:",        // 0x1000f6d8
	"EXEC SCANNER DISCONNECT:",   // 0x1000f6ec
	"EXEC SCANNER CONNECT:",      // 0x1000f708
	"EXEC CLEAR EEP_DATA:",       // 0x1000f720
	"EXEC PRINT CONFIGDATA:",     // 0x1000f738
	"EXEC PRINT DIAGNOSTIC:",     // 0x1000f750
	"EXEC REBOOT LOADER:",        // 0x1000f768
	"EXEC REBOOT SYSTEM:",        // 0x1000f77c
	"SET IP_ADDR:",               // 0x1000f790
	"SAVE EEP_DATA",              // 0x1000f7a0
	"SET DEFAULT_DATA",           // 0x1000f7b0
	"POLLING",                    // 0x1000f7d4
	"GET STATUS:",                // 0x1000f7dc
	"GET PORT_NAME",              // 0x1000f7e8
	"GET EEP_DATA",               // 0x1000f7f8
	"GET ENUM_DATA",              // 0x1000f808
	"GET MENU_DATA",              // 0x1000f818
	"GET CONTEXT",                // 0x1000f828
}

// BuildRequest builds an 88-byte JCP request frame exactly as
// captured: {u16be type, u16be seq}, the NUL-terminated command at
// +0x04, zeros elsewhere, and the type's captured trailer at +0x54.
// Only types with a confirmed trailer (1 and 3) can be built.
func BuildRequest(msgType, seq uint16, command string) ([]byte, error) {
	trailer, ok := trailers[msgType]
	if !ok {
		return nil, fmt.Errorf("%w %d", ErrUnknownType, msgType)
	}
	if len(command)+1 > offTrailer-4 {
		return nil, fmt.Errorf("jcp: command too long: %d bytes", len(command))
	}
	frame := make([]byte, FrameLen)
	binary.BigEndian.PutUint16(frame[0:2], msgType)
	binary.BigEndian.PutUint16(frame[2:4], seq)
	copy(frame[4:], command) // NUL terminator is the zero byte after it
	copy(frame[offTrailer:], trailer[:])
	return frame, nil
}

// Response is one parsed 520-byte JCP response datagram.
type Response struct {
	Type   uint16 // +0x00
	Word2  uint16 // +0x02, uninterpreted (0 in the capture)
	Word4  uint16 // +0x04, uninterpreted (0x0058 in the type-3 response)
	Word6  uint16 // +0x06, uninterpreted (0x0058 in the type-1 response)
	Record []byte // 512-byte device record (HeaderLen..ResponseLen)
	Raw    []byte // full datagram as received
}

// ParseResponse parses a 520-byte response datagram. The three header
// words after the type are carried verbatim but not interpreted.
func ParseResponse(data []byte) (*Response, error) {
	if len(data) < ResponseLen {
		return nil, fmt.Errorf("%w: need %d bytes, got %d", ErrShortFrame, ResponseLen, len(data))
	}
	resp := &Response{
		Type:  binary.BigEndian.Uint16(data[0:2]),
		Word2: binary.BigEndian.Uint16(data[2:4]),
		Word4: binary.BigEndian.Uint16(data[4:6]),
		Word6: binary.BigEndian.Uint16(data[6:8]),
	}
	resp.Record = append([]byte(nil), data[HeaderLen:ResponseLen]...)
	resp.Raw = append([]byte(nil), data[:ResponseLen]...)
	return resp, nil
}

// BuildResponse builds a 520-byte response datagram reproducing the
// captured header pattern (type 1: word6 = 0x0058; type 3: word4 =
// 0x0058), for use against fake servers in tests. Only types 1 and 3
// are confirmed.
func BuildResponse(msgType uint16, record []byte) ([]byte, error) {
	if len(record) != RecordLen {
		return nil, fmt.Errorf("jcp: record must be %d bytes, got %d", RecordLen, len(record))
	}
	out := make([]byte, ResponseLen)
	binary.BigEndian.PutUint16(out[0:2], msgType)
	switch msgType {
	case TypeDeviceListFirst:
		binary.BigEndian.PutUint16(out[6:8], 0x0058)
	case TypeDeviceListNext:
		binary.BigEndian.PutUint16(out[4:6], 0x0058)
	default:
		return nil, fmt.Errorf("%w %d", ErrUnknownType, msgType)
	}
	copy(out[HeaderLen:], record)
	return out, nil
}

// Device record field offsets (relative to the record start).
const (
	devOffFlag      = 0x00 // 1 byte (0x01 in the capture)
	devOffPath      = 0x01 // NUL-terminated, e.g. "dev-001/005/0"
	devOffName      = 0x0f // NUL-terminated device name
	devOffInUseBy   = 0x38 // 4 bytes: IPv4 of the client using the device
	devOffUnknown3C = 0x3c // 2 bytes, uninterpreted (80 83 in the capture)
	devOffVID       = 0x3e // u16be
	devOffPID       = 0x40 // u16be
	devOffSerial    = 0x42 // NUL-terminated ("H11" in the capture)
	devOffByte53    = 0x53 // 1 byte, uninterpreted (0xff in the capture)
)

// Device is one USB device parsed from a 512-byte device-list record
// (capture/events.txt [9], offsets relative to the record start).
type Device struct {
	Flag      byte    // +0x00 (0x01 in the capture; meaning unconfirmed)
	Path      string  // +0x01, e.g. "dev-001/005/0"
	Name      string  // +0x0f, e.g. "I-O DATA DEVICE, INC. I-O DATA GV-DTX051"
	Unknown3C [2]byte // +0x3c, uninterpreted (80 83 in the capture)
	VID       uint16  // +0x3e, big-endian u16 (0x04bb in the capture)
	PID       uint16  // +0x40, big-endian u16 (0x053d in the capture)
	Serial    string  // +0x42, serial-number candidate ("H11" in the capture)
	Byte53    byte    // +0x53, uninterpreted (0xff in the capture)
	// InUseBy is the IPv4 address at +0x38 of the client currently
	// using the device, or 0.0.0.0 when free. Confirmed by the
	// connect/disconnect captures (capture/CONNECT_FINDINGS.md §7):
	// it held the official client's address while connected and was
	// zero before connect and after disconnect, in all 7 samples.
	InUseBy net.IP
	Raw     []byte // the full 512-byte record
}

// Empty reports whether the record is the all-zero page the server
// returns when there are no (more) devices.
func (d *Device) Empty() bool {
	for _, b := range d.Raw {
		if b != 0 {
			return false
		}
	}
	return true
}

// ParseDeviceRecord parses one 512-byte device record. VID/PID note:
// the capture holds the byte sequence 04 bb 05 3d at +0x3e; read as
// two big-endian u16 values they are exactly VID 0x04bb / PID 0x053d.
// (capture/FINDINGS.md calls the pair little-endian, but the byte
// order that reproduces the known IDs is big-endian per u16.)
func ParseDeviceRecord(rec []byte) (*Device, error) {
	if len(rec) < RecordLen {
		return nil, fmt.Errorf("%w: record needs %d bytes, got %d", ErrShortFrame, RecordLen, len(rec))
	}
	dev := &Device{Raw: append([]byte(nil), rec[:RecordLen]...)}
	dev.Flag = rec[devOffFlag]
	dev.Path = cstr(rec, devOffPath, devOffName)
	dev.Name = cstr(rec, devOffName, devOffUnknown3C)
	copy(dev.Unknown3C[:], rec[devOffUnknown3C:devOffUnknown3C+2])
	dev.VID = binary.BigEndian.Uint16(rec[devOffVID : devOffVID+2])
	dev.PID = binary.BigEndian.Uint16(rec[devOffPID : devOffPID+2])
	dev.Serial = cstr(rec, devOffSerial, RecordLen)
	dev.Byte53 = rec[devOffByte53]
	dev.InUseBy = net.IPv4(rec[devOffInUseBy], rec[devOffInUseBy+1],
		rec[devOffInUseBy+2], rec[devOffInUseBy+3])
	return dev, nil
}

// cstr reads a NUL-terminated string from b[start:end].
func cstr(b []byte, start, end int) string {
	if start >= len(b) {
		return ""
	}
	if end > len(b) {
		end = len(b)
	}
	s := b[start:end]
	if i := bytes.IndexByte(s, 0); i >= 0 {
		s = s[:i]
	}
	return string(s)
}

// Transport is the byte pipe a JCP client talks over. Implementations
// exist for connected UDP and TCP; tests substitute fakes.
type Transport interface {
	Send([]byte) error
	// Receive returns one chunk of response data (one datagram for
	// UDP; one read for TCP).
	Receive() ([]byte, error)
	Close() error
}

// Client is a minimal JCP client speaking the confirmed framing.
type Client struct {
	T Transport
	// Seq is the sequence number placed in request frames. The
	// captured official client used 1 for both device-list pages;
	// zero selects 1.
	Seq uint16
}

func (c *Client) seq() uint16 {
	if c.Seq == 0 {
		return 1
	}
	return c.Seq
}

// Do sends one command with the given message type and parses the
// single response datagram.
func (c *Client) Do(msgType uint16, command string) (*Response, error) {
	frame, err := BuildRequest(msgType, c.seq(), command)
	if err != nil {
		return nil, err
	}
	return c.roundTripFrame(frame, msgType)
}

// roundTripFrame sends one pre-built frame and parses the single
// response datagram, checking its type word.
func (c *Client) roundTripFrame(frame []byte, msgType uint16) (*Response, error) {
	if err := c.T.Send(frame); err != nil {
		return nil, fmt.Errorf("jcp: send: %w", err)
	}
	raw, err := c.T.Receive()
	if err != nil {
		return nil, fmt.Errorf("jcp: receive: %w", err)
	}
	resp, err := ParseResponse(raw)
	if err != nil {
		return nil, fmt.Errorf("jcp: parse response: %w", err)
	}
	if resp.Type != msgType {
		return nil, fmt.Errorf("jcp: response type %d, want %d", resp.Type, msgType)
	}
	return resp, nil
}

// GetUSBDeviceList fetches the USB device list the way the official
// client does: page type 1, then page type 3, stopping at the first
// all-zero (empty) record. Whether page types beyond 3 exist is
// unconfirmed, so at most these two pages are read.
func (c *Client) GetUSBDeviceList() ([]*Device, error) {
	var out []*Device
	for _, pageType := range []uint16{TypeDeviceListFirst, TypeDeviceListNext} {
		resp, err := c.Do(pageType, CmdGetUSBDeviceList)
		if err != nil {
			return out, err
		}
		dev, err := ParseDeviceRecord(resp.Record)
		if err != nil {
			return out, err
		}
		if dev.Empty() {
			break
		}
		out = append(out, dev)
	}
	return out, nil
}

// udpTransport is a connected-UDP Transport.
type udpTransport struct {
	conn    *net.UDPConn
	timeout time.Duration
}

func (t *udpTransport) Send(b []byte) error {
	_, err := t.conn.Write(b)
	return err
}

func (t *udpTransport) Receive() ([]byte, error) {
	if t.timeout > 0 {
		_ = t.conn.SetReadDeadline(time.Now().Add(t.timeout))
	}
	buf := make([]byte, 4096)
	n, err := t.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (t *udpTransport) Close() error { return t.conn.Close() }

// DialUDP opens a connected UDP transport to addr ("IP:port").
func DialUDP(addr string, timeout time.Duration) (Transport, error) {
	ra, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp4", nil, ra)
	if err != nil {
		return nil, err
	}
	return &udpTransport{conn: conn, timeout: timeout}, nil
}

// tcpTransport is a TCP Transport. No TCP JCP traffic was observed on
// the WN-G300TVGR; this is kept as generic plumbing only.
type tcpTransport struct {
	conn    net.Conn
	timeout time.Duration
}

func (t *tcpTransport) Send(b []byte) error {
	_, err := t.conn.Write(b)
	return err
}

func (t *tcpTransport) Receive() ([]byte, error) {
	if t.timeout > 0 {
		_ = t.conn.SetReadDeadline(time.Now().Add(t.timeout))
	}
	buf := make([]byte, 4096)
	n, err := t.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (t *tcpTransport) Close() error { return t.conn.Close() }

// DialTCP opens a TCP transport to addr ("IP:port").
func DialTCP(addr string, timeout time.Duration) (Transport, error) {
	conn, err := net.DialTimeout("tcp4", addr, timeout)
	if err != nil {
		return nil, err
	}
	return &tcpTransport{conn: conn, timeout: timeout}, nil
}

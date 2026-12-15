// Package discovery implements the SXUPTP (SX Virtual Link) device-server
// discovery protocol, milestone M1 of the SXVL project.
//
// What is known comes from static analysis of Sxuptp.dll (IVL bundle) in the
// original I-O DATA WN-G300TVGR package. See DESIGN.md section 2.3 and
// analysis/request_fields.md for the evidence (instruction addresses).
//
// Confirmed:
//   - Request: 88 bytes fixed length, sent by UDP. Bytes +0..+1 are the
//     big-endian type 4, bytes +2..+3 are the big-endian SrchRuleCookie.
//   - The send path in the DLL writes ONLY those 4 bytes. Bytes +4..+87 are
//     never written anywhere on the discovery path; their real content is
//     UNVERIFIED. BuildRequest therefore takes them as a replaceable tail
//     and defaults to zeros. Do not treat the zero tail as genuine.
//   - Destination port is 19540 (immediate 0x4c54 written by the callers).
//     The source port is ephemeral (the DLL binds port 0).
//   - A response is accepted only if its type (big-endian u16 at +0) is 2
//     and the cookie at +2 matches. The first 66 bytes starting at +6 are
//     stored as the payload of a 72-byte server record.
//   - Record checksum (locally computed, not transmitted): the signed-byte
//     sum of response[0x24:0x34] plus the unsigned-byte sum of
//     response[0x38:0x3e], truncated to 16 bits when stored.
//   - Retries: per round the receive timeout starts at a caller-chosen
//     value (EnumDeviceServers: 1000 ms, 2 rounds) and grows by 500 ms per
//     round, capped at 5000 ms.
package discovery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

const (
	// RequestLen is the fixed discovery request length (0x58).
	RequestLen = 88
	// ResponseHeaderLen is the number of leading response bytes skipped
	// before the stored payload begins (payload starts at +6).
	ResponseHeaderLen = 6
	// PayloadLen is the number of response bytes copied into a record (66).
	PayloadLen = 66
	// RecordLen is the size of one stored server record (0x48 = 72):
	// {u32 flag, u16 checksum, 66-byte payload}.
	RecordLen = 72
	// MinResponseLen is the shortest response that can yield a record.
	MinResponseLen = ResponseHeaderLen + PayloadLen

	TypeRequest  = 4 // request type at +0 (big-endian u16)
	TypeResponse = 2 // response type at +0 (big-endian u16)

	// DefaultPort is the SXUPTP discovery destination port.
	DefaultPort = 19540
	// DefaultCookie is the SrchRuleCookie used when the caller does not
	// specify one. The value the official client (ivl.exe) passes is
	// UNVERIFIED (0x04bb, the USB VID, is only a circumstantial guess),
	// so this default is arbitrary and replaceable.
	DefaultCookie = 0

	broadcastAddr = "255.255.255.255"
)

// ErrNotResponse is returned when a datagram's type field is not 2.
var ErrNotResponse = errors.New("discovery: not a response (type != 2)")

// ErrCookieMismatch is returned when a response's cookie does not match
// the cookie we sent. The DLL silently discards such datagrams.
var ErrCookieMismatch = errors.New("discovery: cookie mismatch")

// ErrShortResponse is returned when a datagram is too short to hold a record.
var ErrShortResponse = errors.New("discovery: response too short")

// BuildRequest builds the 88-byte discovery request.
//
// Bytes +0..+3 are the only fields the DLL send path writes (type 4 and
// the cookie, both big-endian). tail supplies bytes +4..+87; it may be
// nil (all zeros) or up to 84 bytes. The real content of the tail is
// UNVERIFIED — see the package documentation.
func BuildRequest(cookie uint16, tail []byte) ([]byte, error) {
	if len(tail) > RequestLen-4 {
		return nil, fmt.Errorf("discovery: tail too long: %d > %d", len(tail), RequestLen-4)
	}
	req := make([]byte, RequestLen)
	binary.BigEndian.PutUint16(req[0:2], TypeRequest)
	binary.BigEndian.PutUint16(req[2:4], cookie)
	copy(req[4:], tail)
	return req, nil
}

// Checksum computes the server-record checksum exactly as function
// 0x10002e50 in Sxuptp.dll does: the signed-byte sum of
// resp[0x24:0x34] (16 bytes, movsx) plus the unsigned-byte sum of
// resp[0x38:0x3e] (6 bytes, movzx), truncated to 16 bits (it is stored
// as a u16 in the record). The checksum is computed locally by the
// client; it is not a field transmitted in the response.
func Checksum(resp []byte) (uint16, error) {
	if len(resp) < 0x3e {
		return 0, fmt.Errorf("%w: need at least %#x bytes, got %d", ErrShortResponse, 0x3e, len(resp))
	}
	sum := 0
	for _, b := range resp[0x24:0x34] {
		sum += int(int8(b))
	}
	for _, b := range resp[0x38:0x3e] {
		sum += int(b)
	}
	return uint16(sum), nil
}

// ServerRecord is one discovered device server, mirroring the DLL's
// 72-byte record: {u32 flag=1, u16 checksum, 66-byte payload} where the
// payload is response bytes +6..+71.
type ServerRecord struct {
	Flag     uint32 // always 1 for an occupied record slot
	Checksum uint16
	Payload  [PayloadLen]byte // response[6:72]
	Raw      []byte           // full response datagram as received
	From     *net.UDPAddr     // sender, if received over the network
}

// MarshalRecord renders the record in the DLL's 72-byte layout.
func (r *ServerRecord) MarshalRecord() []byte {
	out := make([]byte, RecordLen)
	binary.LittleEndian.PutUint32(out[0:4], r.Flag)
	binary.LittleEndian.PutUint16(out[4:6], r.Checksum)
	copy(out[6:], r.Payload[:])
	return out
}

// Field24 returns response bytes +0x24..+0x33 (16 bytes), the first
// checksum input. Its meaning is UNVERIFIED; it is some identifier field
// (the output conversion reads a u32 at +0x26 as an IPv4 address).
func (r *ServerRecord) Field24() []byte { return r.bytes(0x24, 0x34) }

// Field38 returns response bytes +0x38..+0x3d (6 bytes), the second
// checksum input. By length this is the MAC-address-like field, but that
// identification is UNVERIFIED.
func (r *ServerRecord) Field38() []byte { return r.bytes(0x38, 0x3e) }

// IPGuess returns the 4 bytes at response +0x26 interpreted as an IPv4
// address, following the DLL's output conversion (which formats the u32
// at +0x26 with "%d.%d.%d.%d"). UNVERIFIED as a semantic claim.
func (r *ServerRecord) IPGuess() net.IP {
	b := r.bytes(0x26, 0x2a)
	if b == nil {
		return nil
	}
	return net.IPv4(b[0], b[1], b[2], b[3])
}

// U32At returns the little-endian u32 at the given response offset, or 0
// if out of range. The DLL output conversion reads u32 values at +0x3a
// and +0x44 and a u16 at +0x3e; their meanings are UNVERIFIED.
func (r *ServerRecord) U32At(off int) uint32 {
	b := r.bytes(off, off+4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

// U16At is the little-endian u16 variant of U32At.
func (r *ServerRecord) U16At(off int) uint16 {
	b := r.bytes(off, off+2)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint16(b)
}

func (r *ServerRecord) bytes(lo, hi int) []byte {
	// Payload[i] corresponds to response byte 6+i.
	if lo < ResponseHeaderLen || hi > MinResponseLen || lo > hi {
		return nil
	}
	return r.Payload[lo-ResponseHeaderLen : hi-ResponseHeaderLen]
}

// ParseResponse validates a datagram the way the DLL does (type == 2,
// cookie match) and converts it into a ServerRecord.
func ParseResponse(data []byte, cookie uint16) (*ServerRecord, error) {
	if len(data) < 4 {
		return nil, fmt.Errorf("%w: %d bytes", ErrShortResponse, len(data))
	}
	if t := binary.BigEndian.Uint16(data[0:2]); t != TypeResponse {
		return nil, fmt.Errorf("%w (got type %d)", ErrNotResponse, t)
	}
	if c := binary.BigEndian.Uint16(data[2:4]); c != cookie {
		return nil, fmt.Errorf("%w (got %#04x, want %#04x)", ErrCookieMismatch, c, cookie)
	}
	if len(data) < MinResponseLen {
		return nil, fmt.Errorf("%w: need at least %d bytes, got %d", ErrShortResponse, MinResponseLen, len(data))
	}
	csum, err := Checksum(data)
	if err != nil {
		return nil, err
	}
	rec := &ServerRecord{Flag: 1, Checksum: csum}
	copy(rec.Payload[:], data[ResponseHeaderLen:MinResponseLen])
	rec.Raw = append([]byte(nil), data...)
	return rec, nil
}

// RawPacket is one received datagram kept verbatim (for --dump /
// later diffing against real hardware traffic).
type RawPacket struct {
	From *net.UDPAddr
	Data []byte
}

// Options controls a discovery run.
type Options struct {
	// Cookie is the SrchRuleCookie placed in the request and required
	// in responses. See DefaultCookie for the caveat about its value.
	Cookie uint16
	// Tail replaces request bytes +4..+87 (at most 84 bytes). The real
	// content is UNVERIFIED; nil means all zeros.
	Tail []byte
	// Port is the destination port. Default DefaultPort (19540).
	Port int
	// Targets, if non-empty, are unicast destinations ("IP" or "IP:port")
	// mirroring the DLL's caller-supplied address list. If empty, the
	// request is broadcast to 255.255.255.255.
	Targets []string
	// Rounds is the number of send/collect rounds. Default 2
	// (the EnumDeviceServers value).
	Rounds int
	// InitialTimeout is the first round's collect timeout.
	// Default 1000 ms (the EnumDeviceServers value).
	InitialTimeout time.Duration
	// TimeoutStep is added per round. Default 500 ms.
	TimeoutStep time.Duration
	// MaxTimeout caps the per-round timeout. Default 5000 ms.
	MaxTimeout time.Duration
}

func (o *Options) withDefaults() {
	if o.Port == 0 {
		o.Port = DefaultPort
	}
	if o.Rounds == 0 {
		o.Rounds = 2
	}
	if o.InitialTimeout == 0 {
		o.InitialTimeout = 1000 * time.Millisecond
	}
	if o.TimeoutStep == 0 {
		o.TimeoutStep = 500 * time.Millisecond
	}
	if o.MaxTimeout == 0 {
		o.MaxTimeout = 5000 * time.Millisecond
	}
}

// Result is the outcome of a discovery run.
type Result struct {
	Records []*ServerRecord // deduplicated, in arrival order
	Raw     []RawPacket     // every datagram received, verbatim
	Dropped int             // datagrams discarded (wrong type/cookie/short)
}

// Discover sends the discovery request and collects responses,
// following the DLL's retry shape: Rounds rounds, the collect timeout
// growing by TimeoutStep each round up to MaxTimeout. Responses are
// deduplicated by (checksum, payload), mirroring the DLL's duplicate
// check in function 0x10002ec0.
func Discover(ctx context.Context, opts Options) (*Result, error) {
	opts.withDefaults()
	req, err := BuildRequest(opts.Cookie, opts.Tail)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("discovery: listen: %w", err)
	}
	defer conn.Close()

	dests, err := resolveDests(opts)
	if err != nil {
		return nil, err
	}

	res := &Result{}
	timeout := opts.InitialTimeout
	buf := make([]byte, 2048)
	for round := 0; round < opts.Rounds; round++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		for _, d := range dests {
			if _, err := conn.WriteToUDP(req, d); err != nil {
				return res, fmt.Errorf("discovery: send to %v: %w", d, err)
			}
		}
		deadline := time.Now().Add(timeout)
		for {
			_ = conn.SetReadDeadline(deadline)
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					break // round over
				}
				if ctx.Err() != nil {
					return res, ctx.Err()
				}
				// Mirror the DLL, which ignores WSAECONNRESET and
				// keeps receiving (e.g. ICMP port-unreachable after
				// a broadcast on some stacks).
				if time.Now().After(deadline) {
					break
				}
				continue
			}
			data := append([]byte(nil), buf[:n]...)
			res.Raw = append(res.Raw, RawPacket{From: from, Data: data})
			rec, err := ParseResponse(data, opts.Cookie)
			if err != nil {
				res.Dropped++
				continue
			}
			rec.From = from
			if !containsRecord(res.Records, rec) {
				res.Records = append(res.Records, rec)
			}
		}
		timeout += opts.TimeoutStep
		if timeout > opts.MaxTimeout {
			timeout = opts.MaxTimeout
		}
	}
	return res, nil
}

func resolveDests(opts Options) ([]*net.UDPAddr, error) {
	if len(opts.Targets) == 0 {
		return []*net.UDPAddr{{IP: net.ParseIP(broadcastAddr), Port: opts.Port}}, nil
	}
	var out []*net.UDPAddr
	for _, t := range opts.Targets {
		a, err := net.ResolveUDPAddr("udp4", addPort(t, opts.Port))
		if err != nil {
			return nil, fmt.Errorf("discovery: target %q: %w", t, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func addPort(host string, port int) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, fmt.Sprint(port))
}

func containsRecord(list []*ServerRecord, rec *ServerRecord) bool {
	for _, r := range list {
		if r.Checksum == rec.Checksum && r.Payload == rec.Payload {
			return true
		}
	}
	return false
}

// BuildFakeResponse builds a response datagram that ParseResponse
// accepts, for testing the parser and the client. This is a synthetic
// test fixture shaped by the parser's known offsets; it is NOT a
// reproduction of a real device server's response.
func BuildFakeResponse(cookie uint16, field24 []byte, mac []byte, ip net.IP) []byte {
	resp := make([]byte, MinResponseLen)
	binary.BigEndian.PutUint16(resp[0:2], TypeResponse)
	binary.BigEndian.PutUint16(resp[2:4], cookie)
	copy(resp[0x24:0x34], field24)
	if ip != nil {
		copy(resp[0x26:0x2a], ip.To4())
	}
	copy(resp[0x38:0x3e], mac)
	return resp
}

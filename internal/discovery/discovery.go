// Package discovery implements the SXUPTP (SX Virtual Link) device-server
// discovery protocol, milestone M1 of the SXVL project.
//
// The wire format was first recovered by static analysis of Sxuptp.dll
// (IVL bundle) from the original I-O DATA WN-G300TVGR package (see
// DESIGN.md section 2.3 and analysis/request_fields.md), and then
// CONFIRMED and corrected against a real capture from a WN-G300TVGR
// (192.0.2.199) taken 2026-12-16 with the official SX Virtual Link
// 5.2.1 client. See capture/FINDINGS.md and capture/events.txt.
//
// Confirmed on the wire:
//   - Request: 88 bytes fixed length, sent by UDP to port 19540.
//     Bytes +0..+1 are the big-endian type 4 (IPv4; the official client
//     also sends a type 5 variant over IPv6 multicast ff02::9506),
//     bytes +2..+3 are the big-endian SrchRuleCookie 0x9506, and bytes
//     +4..+87 are all zero (events.txt [0]: the zero tail the DLL
//     analysis predicted is exactly what the real client sends).
//   - The cookie is validated by the server: with any other cookie the
//     WN-G300TVGR stays silent (verified on hardware 2026-12-16).
//     Destination may be broadcast or unicast; the source port is
//     ephemeral. Broadcast discovery sends from every usable IPv4
//     interface (one bound socket per interface address, to the
//     subnet-directed broadcast and to 255.255.255.255), because a
//     single wildcard socket only broadcasts on the default-route
//     interface and misses servers on other segments of a
//     multi-homed machine.
//   - Response: a single 164-byte datagram, type 2 at +0, cookie echoed
//     at +2, then NUL-terminated string fields and fixed fields:
//     server name at +0x24, MAC at +0x38, IPv4 at +0x42, firmware
//     version string at +0x48, an uninterpreted 2-byte field at +0x52,
//     manufacturer string at +0x54, model name at +0x74; everything
//     else is zero.
//   - There is NO checksum field on the wire: every byte of the real
//     response outside the fields above is zero. The checksum computed
//     by Checksum is a client-local value the DLL uses to deduplicate
//     records; it cannot be verified against the response itself.
package discovery

import (
	"bytes"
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
	// ResponseLen is the real discovery response length: a single
	// 164-byte datagram (capture/events.txt [2]).
	ResponseLen = 164
	// MinResponseLen is the shortest response ParseResponse accepts.
	MinResponseLen = ResponseLen

	TypeRequest  = 4 // request type at +0 (big-endian u16), IPv4
	TypeRequest6 = 5 // request type of the IPv6 multicast variant
	TypeResponse = 2 // response type at +0 (big-endian u16)

	// DefaultPort is the SXUPTP discovery destination port.
	DefaultPort = 19540
	// DefaultCookie is the SrchRuleCookie. The value 0x9506 was taken
	// from the real capture (events.txt [0]) and verified on hardware:
	// the WN-G300TVGR answers only when the request carries it.
	DefaultCookie = 0x9506

	broadcastAddr = "255.255.255.255"
)

// Field offsets in the 164-byte discovery response (see package doc).
const (
	offName         = 0x24 // NUL-terminated, field extends to offMAC
	offMAC          = 0x38 // 6 bytes
	offIP           = 0x42 // 4 bytes
	offVersion      = 0x48 // NUL-terminated, field extends to offUnknown52
	offUnknown52    = 0x52 // 2 bytes, uninterpreted (80 83 in the capture)
	offManufacturer = 0x54 // NUL-terminated, field extends to offModel
	offModel        = 0x74 // NUL-terminated, field extends to ResponseLen
)

// ErrNotResponse is returned when a datagram's type field is not 2.
var ErrNotResponse = errors.New("discovery: not a response (type != 2)")

// ErrCookieMismatch is returned when a response's cookie does not match
// the cookie we sent. The DLL silently discards such datagrams.
var ErrCookieMismatch = errors.New("discovery: cookie mismatch")

// ErrShortResponse is returned when a datagram is too short.
var ErrShortResponse = errors.New("discovery: response too short")

// BuildRequest builds the 88-byte discovery request.
//
// Bytes +0..+3 are {u16be type=4, u16be cookie}; tail supplies bytes
// +4..+87 (nil = all zeros). The captured official client sends an
// all-zero tail (events.txt [0]), so zeros are the genuine content;
// the parameter remains for experiments.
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

// Checksum computes the DLL's server-record checksum exactly as
// function 0x10002e50 in Sxuptp.dll does: the signed-byte sum of
// resp[0x24:0x34] (16 bytes, movsx) plus the unsigned-byte sum of
// resp[0x38:0x3e] (6 bytes, movzx), truncated to 16 bits.
//
// This is a client-local deduplication hash, NOT a wire field: the
// real 164-byte response contains no checksum (all bytes outside the
// documented fields are zero), so it cannot be checked against the
// datagram. Over the WN-G300TVGR response fixture in this repository
// (events.txt [2], with its IP/MAC replaced by documentation-range
// values) it yields 0x03ee.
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

// ServerRecord is one discovered device server, parsed from the real
// 164-byte response layout (capture/events.txt [2]).
type ServerRecord struct {
	Name         string           // +0x24, e.g. "WN-G300TVGR"
	MAC          net.HardwareAddr // +0x38, 6 bytes
	IP           net.IP           // +0x42, IPv4
	Version      string           // +0x48, e.g. "Ver 2.2.0"
	Unknown52    [2]byte          // +0x52, uninterpreted (80 83 in the capture)
	Manufacturer string           // +0x54, e.g. "I-O DATA DEVICE, INC. I-O DATA "
	Model        string           // +0x74, e.g. "WN-G300TVGR"
	Checksum     uint16           // DLL-local dedup hash; not a wire field
	Raw          []byte           // full response datagram as received
	From         *net.UDPAddr     // sender, if received over the network
	// ViaInterface and ViaIP identify the local interface a broadcast
	// response arrived on (interface name and our own address on it).
	// They are empty for unicast discovery, where a single wildcard
	// socket is used and the receiving interface is not tracked.
	ViaInterface string
	ViaIP        net.IP
}

// cstr reads a NUL-terminated string from data[start:end], clipped to
// the datagram length. The captured strings keep any trailing spaces;
// only the NUL (and anything past it) is stripped.
func cstr(data []byte, start, end int) string {
	if start >= len(data) {
		return ""
	}
	if end > len(data) {
		end = len(data)
	}
	b := data[start:end]
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// ParseResponse validates a datagram (type == 2, cookie match, full
// 164-byte layout) and parses it into a ServerRecord.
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
	rec := &ServerRecord{Checksum: csum}
	rec.Name = cstr(data, offName, offMAC)
	rec.MAC = net.HardwareAddr(append([]byte(nil), data[offMAC:offMAC+6]...))
	rec.IP = net.IPv4(data[offIP], data[offIP+1], data[offIP+2], data[offIP+3])
	rec.Version = cstr(data, offVersion, offUnknown52)
	copy(rec.Unknown52[:], data[offUnknown52:offUnknown52+2])
	rec.Manufacturer = cstr(data, offManufacturer, offModel)
	rec.Model = cstr(data, offModel, ResponseLen)
	rec.Raw = append([]byte(nil), data...)
	return rec, nil
}

// RawPacket is one received datagram kept verbatim (for --dump /
// later diffing against real hardware traffic).
type RawPacket struct {
	From *net.UDPAddr
	Data []byte
	// ViaInterface / ViaIP: see ServerRecord. Empty for unicast.
	ViaInterface string
	ViaIP        net.IP
}

// Options controls a discovery run.
type Options struct {
	// Cookie is the SrchRuleCookie placed in the request and required
	// in responses. Zero selects DefaultCookie (0x9506): a real server
	// never answers cookie 0 (verified on hardware), so 0 cannot be a
	// meaningful explicit choice.
	Cookie uint16
	// Tail replaces request bytes +4..+87 (at most 84 bytes). The real
	// client sends all zeros; nil means all zeros.
	Tail []byte
	// Port is the destination port. Default DefaultPort (19540).
	Port int
	// Targets, if non-empty, are unicast destinations ("IP" or "IP:port")
	// mirroring the DLL's caller-supplied address list. If empty, the
	// request is broadcast from EVERY usable IPv4 interface (see
	// ListIPv4Interfaces): one socket per interface address, sending
	// to that subnet's directed broadcast and to 255.255.255.255, so
	// servers on any attached segment are found even on multi-homed
	// machines. Records then carry the receiving interface in their
	// ViaInterface/ViaIP fields.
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
	if o.Cookie == 0 {
		o.Cookie = DefaultCookie
	}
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
// deduplicated by server identity (see sameServer); the DLL
// deduplicates its records by its locally computed checksum over the
// payload.
//
// With Options.Targets set, a single wildcard socket unicasts to the
// targets (the DLL's caller-supplied address list mode). Without
// targets, discovery broadcasts from every usable IPv4 interface
// (discoverBroadcast), so multi-homed machines are fully covered.
func Discover(ctx context.Context, opts Options) (*Result, error) {
	opts.withDefaults()
	req, err := BuildRequest(opts.Cookie, opts.Tail)
	if err != nil {
		return nil, err
	}
	if len(opts.Targets) > 0 {
		return discoverUnicast(ctx, opts, req)
	}
	return discoverBroadcast(ctx, opts, req)
}

// discoverUnicast is the original single-socket path used when
// explicit targets are given.
func discoverUnicast(ctx context.Context, opts Options, req []byte) (*Result, error) {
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

// broadcastSocket is one sending/receiving socket of a broadcast
// discovery run, bound to one interface address so the request
// provably leaves on that interface and its responses come back to
// the same socket.
type broadcastSocket struct {
	conn  *net.UDPConn
	name  string // interface name ("" on the wildcard fallback socket)
	local net.IP // our address on that interface (nil on the fallback)
	dests []*net.UDPAddr
}

// openBroadcastSockets opens one UDP socket per usable IPv4 interface
// address, each with its subnet's directed broadcast (when known)
// plus the global broadcast as destinations. An interface whose
// socket cannot be opened is skipped; only if no interface socket
// could be opened at all does it fall back to the pre-multi-interface
// behaviour, a single wildcard socket sending to 255.255.255.255.
func openBroadcastSockets(opts Options) ([]*broadcastSocket, error) {
	global := &net.UDPAddr{IP: net.ParseIP(broadcastAddr), Port: opts.Port}
	var socks []*broadcastSocket
	if ifaces, err := ListIPv4Interfaces(); err == nil {
		for _, ia := range ifaces {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ia.IP, Port: 0})
			if err != nil {
				continue
			}
			s := &broadcastSocket{conn: conn, name: ia.Name, local: ia.IP}
			if db := DirectedBroadcast(ia.Network); db != nil && !db.Equal(global.IP) {
				s.dests = append(s.dests, &net.UDPAddr{IP: db, Port: opts.Port})
			}
			s.dests = append(s.dests, global)
			socks = append(socks, s)
		}
	}
	if len(socks) == 0 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, fmt.Errorf("discovery: listen: %w", err)
		}
		socks = append(socks, &broadcastSocket{conn: conn, dests: []*net.UDPAddr{global}})
	}
	return socks, nil
}

// incoming is one datagram received on a broadcastSocket, tagged
// with the interface it arrived on.
type incoming struct {
	data []byte
	from *net.UDPAddr
	via  *broadcastSocket
}

// discoverBroadcast broadcasts the request from every usable IPv4
// interface and collects the responses, tagging each record with the
// interface it arrived on. Per-destination send errors are tolerated
// (one unreachable segment must not sink the whole run); an error is
// returned only if not a single send succeeded.
func discoverBroadcast(ctx context.Context, opts Options, req []byte) (*Result, error) {
	socks, err := openBroadcastSockets(opts)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	defer close(done)
	for _, s := range socks {
		defer s.conn.Close()
	}
	ch := make(chan incoming, 256)
	for _, s := range socks {
		go func(s *broadcastSocket) {
			buf := make([]byte, 2048)
			for {
				n, from, err := s.conn.ReadFromUDP(buf)
				if err != nil {
					return // socket closed
				}
				pkt := incoming{data: append([]byte(nil), buf[:n]...), from: from, via: s}
				select {
				case ch <- pkt:
				case <-done:
					return
				}
			}
		}(s)
	}

	res := &Result{}
	sent := 0
	var lastSendErr error
	timeout := opts.InitialTimeout
	for round := 0; round < opts.Rounds; round++ {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		for _, s := range socks {
			for _, d := range s.dests {
				if _, err := s.conn.WriteToUDP(req, d); err != nil {
					lastSendErr = err
					continue
				}
				sent++
			}
		}
		timer := time.NewTimer(timeout)
	collect:
		for {
			select {
			case pkt := <-ch:
				res.Raw = append(res.Raw, RawPacket{
					From:         pkt.from,
					Data:         pkt.data,
					ViaInterface: pkt.via.name,
					ViaIP:        pkt.via.local,
				})
				rec, err := ParseResponse(pkt.data, opts.Cookie)
				if err != nil {
					res.Dropped++
					continue
				}
				rec.From = pkt.from
				rec.ViaInterface = pkt.via.name
				rec.ViaIP = pkt.via.local
				if !containsRecord(res.Records, rec) {
					res.Records = append(res.Records, rec)
				}
			case <-timer.C:
				break collect
			case <-ctx.Done():
				timer.Stop()
				return res, ctx.Err()
			}
		}
		timeout += opts.TimeoutStep
		if timeout > opts.MaxTimeout {
			timeout = opts.MaxTimeout
		}
	}
	if sent == 0 && lastSendErr != nil {
		return res, fmt.Errorf("discovery: broadcast send failed on every interface: %w", lastSendErr)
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

// sameServer reports whether two records describe the same device
// server. A server that answers the same request several times —
// multiple rounds, or the same broadcast heard on two interfaces of
// a multi-homed machine — must collapse into one record. Identity is
// the server's own coordinates: equal advertised IPv4 addresses, or
// equal MAC addresses, mean the same server. The historical fallback
// (equal DLL checksum over an identical raw datagram) is kept for
// records whose parsed fields are somehow incomplete.
func sameServer(a, b *ServerRecord) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.IP != nil && b.IP != nil && a.IP.Equal(b.IP) {
		return true
	}
	if len(a.MAC) > 0 && len(b.MAC) > 0 && bytes.Equal(a.MAC, b.MAC) {
		return true
	}
	return a.Checksum == b.Checksum && bytes.Equal(a.Raw, b.Raw)
}

func containsRecord(list []*ServerRecord, rec *ServerRecord) bool {
	for _, r := range list {
		if sameServer(r, rec) {
			return true
		}
	}
	return false
}

// BuildFakeResponse builds a 164-byte response datagram in the real
// layout that ParseResponse accepts, for testing the parser and the
// client. The field VALUES are synthetic; only the layout follows the
// captured WN-G300TVGR response.
func BuildFakeResponse(cookie uint16, name string, mac net.HardwareAddr, ip net.IP, version, manufacturer, model string) []byte {
	resp := make([]byte, ResponseLen)
	binary.BigEndian.PutUint16(resp[0:2], TypeResponse)
	binary.BigEndian.PutUint16(resp[2:4], cookie)
	putStr(resp, offName, offMAC, name)
	if len(mac) == 6 {
		copy(resp[offMAC:offMAC+6], mac)
	}
	if ip4 := ip.To4(); ip4 != nil {
		copy(resp[offIP:offIP+4], ip4)
	}
	putStr(resp, offVersion, offUnknown52, version)
	resp[offUnknown52] = 0x80
	resp[offUnknown52+1] = 0x83
	putStr(resp, offManufacturer, offModel, manufacturer)
	putStr(resp, offModel, ResponseLen, model)
	return resp
}

// putStr copies s into data[start:end], leaving a NUL terminator.
func putStr(data []byte, start, end int, s string) {
	copy(data[start:end-1], s)
}

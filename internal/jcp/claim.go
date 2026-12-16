package jcp

// The connect posture of the official SX Virtual Link client,
// reproduced from capture/CONNECT_FINDINGS.md §1: it holds a
// socket bound to the client's own UDP 19540 for the whole claim.
// The server sends the 1024-byte device-info packet to that port
// (from an ephemeral port of its own) after EXEC SCANNER CONNECT:,
// and opens the TCP session right after. A client bound only to an
// ephemeral port never sees the packet — and its OS answers the
// delivery attempt with an ICMP port-unreachable — so DialClaim
// binds UDP 19540 first, runs the JCP exchange (device list, EXEC)
// over that same socket, and WaitDeviceInfo collects the packet
// before the caller dials TCP.
//
// The socket is deliberately left unconnected: the info packet's
// source port is ephemeral, so a connected socket would filter it
// out. Datagrams are matched by source address instead.

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// Claim is a JCP client session bound to the local UDP 19540, as
// the official client holds it. Use DialClaim, run the device list
// and EXEC exchanges through Client, then WaitDeviceInfo.
type Claim struct {
	// Client is the JCP client speaking over the bound socket.
	Client *Client

	clientIP net.IP
	server   *net.UDPAddr
	conn     *net.UDPConn
	trans    *claimTransport
}

// DialClaim binds the local UDP 19540 (on the interface facing the
// server) and prepares a JCP client for the server at
// serverIP:port. It fails with a descriptive error when UDP 19540
// is already taken — most likely by another SX Virtual Link client
// (e.g. the official one) running on this machine.
func DialClaim(serverIP net.IP, port int, timeout time.Duration) (*Claim, error) {
	return dialClaim(serverIP, port, DefaultPort, timeout)
}

// dialClaim is DialClaim with an explicit local port, for tests.
func dialClaim(serverIP net.IP, port, localPort int, timeout time.Duration) (*Claim, error) {
	ip4 := serverIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("jcp: server IP must be IPv4, got %v", serverIP)
	}
	// The local address to bind (and to put in the EXEC arguments)
	// is the source address of the route to the server.
	probe, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ip4, Port: port})
	if err != nil {
		return nil, fmt.Errorf("jcp: route probe to %v: %w", serverIP, err)
	}
	clientIP := probe.LocalAddr().(*net.UDPAddr).IP
	_ = probe.Close()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: clientIP, Port: localPort})
	if err != nil {
		return nil, fmt.Errorf("jcp: cannot bind local UDP %d (another SX Virtual Link client may already be using it): %w", localPort, err)
	}
	server := &net.UDPAddr{IP: ip4, Port: port}
	t := &claimTransport{conn: conn, server: server, timeout: timeout}
	return &Claim{
		Client:   &Client{T: t},
		clientIP: clientIP,
		server:   server,
		conn:     conn,
		trans:    t,
	}, nil
}

// ClientIP is the local IPv4 the claim is bound to — the address
// EXEC SCANNER arguments must carry as the client IPv4.
func (c *Claim) ClientIP() net.IP { return c.clientIP }

// ServerAddr is the server's JCP endpoint the claim talks to.
func (c *Claim) ServerAddr() *net.UDPAddr { return c.server }

// WaitDeviceInfo waits up to timeout for the server's device-info
// packet (see deviceinfo.go). It returns (nil, nil) when none
// arrives in time: the packet is expected, but its absence is not
// fatal — callers proceed to the TCP dial either way and can log
// which case they were in. A packet that arrives but does not
// parse yields the parse error.
//
// A packet that was diverted out of a JCP exchange already in
// progress (the transport buffers those) is returned first.
//
// Call it only while no JCP exchange is in flight on Client: it
// reads from the same socket, and non-info datagrams arriving
// during the wait are discarded.
func (c *Claim) WaitDeviceInfo(timeout time.Duration) (*DeviceInfo, error) {
	if pkt := c.trans.takeInfo(); pkt != nil {
		return ParseDeviceInfo(pkt)
	}
	if timeout <= 0 {
		return nil, nil
	}
	deadline := time.Now().Add(timeout)
	buf := make([]byte, 4096)
	for {
		remain := time.Until(deadline)
		if remain <= 0 {
			return nil, nil
		}
		_ = c.conn.SetReadDeadline(time.Now().Add(remain))
		n, from, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			var nerr net.Error
			if errors.As(err, &nerr) && nerr.Timeout() {
				return nil, nil
			}
			return nil, fmt.Errorf("jcp: wait for device-info packet: %w", err)
		}
		data := buf[:n]
		if from.IP.Equal(c.server.IP) && IsDeviceInfoPacket(data) {
			_ = c.conn.SetReadDeadline(time.Time{})
			return ParseDeviceInfo(append([]byte(nil), data...))
		}
		// Anything else (a stray JCP response, another sender):
		// ignore it and keep waiting until the deadline.
	}
}

// Close closes the bound socket.
func (c *Claim) Close() error { return c.conn.Close() }

// claimTransport is the JCP Transport over the claim's bound,
// unconnected socket. Receive returns only datagrams from the
// server's JCP endpoint; device-info packets from the server (any
// source port) are diverted into a buffer for WaitDeviceInfo, and
// anything else is ignored.
type claimTransport struct {
	conn    *net.UDPConn
	server  *net.UDPAddr
	timeout time.Duration

	mu   sync.Mutex
	info [][]byte
}

func (t *claimTransport) Send(b []byte) error {
	_, err := t.conn.WriteToUDP(b, t.server)
	return err
}

func (t *claimTransport) Receive() ([]byte, error) {
	buf := make([]byte, 4096)
	for {
		if t.timeout > 0 {
			_ = t.conn.SetReadDeadline(time.Now().Add(t.timeout))
		}
		n, from, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			return nil, err
		}
		data := buf[:n]
		if from.IP.Equal(t.server.IP) && IsDeviceInfoPacket(data) {
			t.mu.Lock()
			t.info = append(t.info, append([]byte(nil), data...))
			t.mu.Unlock()
			continue
		}
		if from.IP.Equal(t.server.IP) && from.Port == t.server.Port {
			return append([]byte(nil), data...), nil
		}
		// Not from the server's JCP endpoint: ignore and keep
		// waiting (the deadline restarts, as with udpTransport).
	}
}

func (t *claimTransport) Close() error { return t.conn.Close() }

// takeInfo pops one buffered device-info packet, if any.
func (t *claimTransport) takeInfo() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.info) == 0 {
		return nil
	}
	pkt := t.info[0]
	t.info = t.info[1:]
	return pkt
}

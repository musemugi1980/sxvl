// Package jcp is a skeleton client for JCP, the text-command control
// protocol used by Silex device servers (IANA: jcp = 19541 tcp/udp;
// some sources associate the same command set with UDP 19540 — the
// assignment is UNVERIFIED, so the port and transport are parameters).
//
// What is confirmed from static analysis of Sxuptp.dll:
//   - JCP is text-command based. The command vocabulary below is copied
//     from the DLL's .data section (VA 0x1000f070 onward).
//   - SxuptpRebootDeviceServer addresses port 19541.
//
// What is NOT confirmed (do not treat this package as a specification):
//   - The exact framing: whether commands are terminated (LF / CRLF /
//     none), whether a binary header precedes the command text (a
//     12-byte-header message builder exists in the DLL's C++ layer but
//     could not be tied to JCP), and the response format.
//   - Which port/transport a given server generation actually uses.
//
// For that reason the client is deliberately thin: a Transport
// interface, a configurable Framing, and no hard-coded response
// parsing. Tests run against fake servers only.
package jcp

import (
	"fmt"
	"net"
	"time"
)

// DefaultPort is the IANA-registered JCP port (19541).
// The SXUPTP port 19540 is the alternative reported by CVE write-ups
// for some models; both are UNVERIFIED for WN-G300TVGR.
const DefaultPort = 19541

// Commands is the JCP command vocabulary found in Sxuptp.dll's .data
// section (VA 0x1000f070 onward, offsets from the strings dump).
// Entries ending in ':' take an argument after the colon in the
// official client's usage; entries with %s are format templates from
// the DLL, kept verbatim. This list is evidence of the vocabulary,
// not of the wire framing.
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

// Framing selects how a command string is terminated on the wire.
// The real framing is UNVERIFIED; FramingNone is the conservative
// default (send the command bytes exactly as given).
type Framing int

const (
	FramingNone Framing = iota // send as-is
	FramingLF                  // append '\n'
	FramingCRLF                // append '\r\n'
)

func (f Framing) apply(cmd string) []byte {
	switch f {
	case FramingLF:
		return []byte(cmd + "\n")
	case FramingCRLF:
		return []byte(cmd + "\r\n")
	default:
		return []byte(cmd)
	}
}

// Transport is the byte pipe a JCP client talks over. Implementations
// exist for connected UDP and TCP; tests substitute fakes.
type Transport interface {
	Send([]byte) error
	// Receive returns one chunk of response data (one datagram for
	// UDP; one read for TCP). Response framing is UNVERIFIED, so no
	// completeness guarantee is implied.
	Receive() ([]byte, error)
	Close() error
}

// Client is a minimal JCP client: send one command, read one chunk.
type Client struct {
	T Transport
	// Framing applied to outgoing commands. Default FramingNone.
	Framing Framing
}

// Do sends cmd (with the configured framing) and returns the raw
// response chunk as a string. No response parsing is attempted:
// the real response format is UNVERIFIED.
func (c *Client) Do(cmd string) (string, error) {
	if err := c.T.Send(c.Framing.apply(cmd)); err != nil {
		return "", fmt.Errorf("jcp: send: %w", err)
	}
	resp, err := c.T.Receive()
	if err != nil {
		return "", fmt.Errorf("jcp: receive: %w", err)
	}
	return string(resp), nil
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

// tcpTransport is a TCP Transport.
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

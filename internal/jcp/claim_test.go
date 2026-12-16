package jcp

// Tests for the Claim connect posture (UDP 19540 bind + device-info
// wait) against an in-process fake server on loopback. The fake
// mimics the real server's one awkward trait: the device-info
// packet is sent from a separate ephemeral UDP socket, not from
// the JCP endpoint, exactly as in capture/connect_events.txt [8].
//
// The claim socket is an unconnected ListenUDP socket, whose sends
// some sandboxes forbid outright (EPERM on the Muse VM); the tests
// skip there, like the other UDP round-trip tests in this package.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// skipIfUnconnectedUDPBlocked probes whether an unconnected UDP
// socket may send at all in this environment.
func skipIfUnconnectedUDPBlocked(t *testing.T) {
	t.Helper()
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer dst.Close()
	src, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer src.Close()
	if _, err := src.WriteToUDP([]byte("probe"), dst.LocalAddr().(*net.UDPAddr)); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("unconnected UDP send unavailable in this environment: %v", err)
		}
		t.Skipf("unconnected UDP send unavailable in this environment: %v", err)
	}
}

func claimDeviceRecord() []byte {
	rec := make([]byte, RecordLen)
	rec[0] = 0x01
	copy(rec[1:], "dev-001/005/0")
	copy(rec[0x0f:], "I-O DATA DEVICE, INC. I-O DATA GV-DTX051")
	binary.BigEndian.PutUint16(rec[0x3e:], 0x04bb)
	binary.BigEndian.PutUint16(rec[0x40:], 0x053d)
	copy(rec[0x42:], "H11")
	rec[0x53] = 0xff
	return rec
}

var claimDeviceDesc = []byte{
	0x12, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40,
	0xbb, 0x04, 0x3d, 0x05, 0x00, 0x01, 0x01, 0x02, 0x00, 0x01,
}

var claimConfigDesc = []byte{
	0x09, 0x02, 0x2e, 0x00, 0x01, 0x01, 0x00, 0x80, 0xfa,
	0x09, 0x04, 0x00, 0x00, 0x04, 0xff, 0xff, 0xff, 0x00,
	0x07, 0x05, 0x81, 0x02, 0x00, 0x02, 0x00,
	0x07, 0x05, 0x02, 0x02, 0x00, 0x02, 0x00,
	0x07, 0x05, 0x83, 0x03, 0x40, 0x00, 0x01,
	0x07, 0x05, 0x84, 0x02, 0x00, 0x02, 0x00,
}

// fakeClaimServer answers JCP on one UDP socket and, when sendInfo
// is set, delivers the device-info packet after EXEC CONNECT from a
// second, ephemeral socket — the real server's behavior.
type fakeClaimServer struct {
	conn     *net.UDPConn
	port     int
	sendInfo bool
}

func startFakeClaimServer(t *testing.T, sendInfo bool) *fakeClaimServer {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeClaimServer{
		conn:     conn,
		port:     conn.LocalAddr().(*net.UDPAddr).Port,
		sendInfo: sendInfo,
	}
	t.Cleanup(func() { conn.Close() })
	go s.serve()
	return s
}

func (s *fakeClaimServer) serve() {
	buf := make([]byte, 4096)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := append([]byte(nil), buf[:n]...)
		if len(data) < 4 {
			continue
		}
		typ := binary.BigEndian.Uint16(data[0:2])
		cmd := data[4:]
		if i := bytes.IndexByte(cmd, 0); i >= 0 {
			cmd = cmd[:i]
		}
		var record []byte
		switch {
		case string(cmd) == CmdGetUSBDeviceList:
			if typ == TypeDeviceListFirst {
				record = claimDeviceRecord()
			} else {
				record = make([]byte, RecordLen)
			}
		case strings.HasPrefix(string(cmd), CmdExecScannerConnect):
			if typ == TypeDeviceListFirst {
				record = make([]byte, RecordLen)
				copy(record, "OK")
			} else {
				record = make([]byte, RecordLen)
			}
		default:
			continue
		}
		resp, err := BuildResponse(typ, record)
		if err != nil {
			continue
		}
		// EXEC responses carry the value word 3, not the GET 0x58
		// pattern BuildResponse reproduces; patch it the way the
		// real server does (CONNECT_FINDINGS.md §2.2).
		if strings.HasPrefix(string(cmd), "EXEC ") {
			if typ == TypeDeviceListFirst {
				binary.BigEndian.PutUint16(resp[6:8], 3)
			} else {
				binary.BigEndian.PutUint16(resp[4:6], 3)
			}
		}
		if _, err := s.conn.WriteToUDP(resp, from); err != nil {
			return
		}
		if s.sendInfo && typ == TypeDeviceListNext &&
			strings.HasPrefix(string(cmd), CmdExecScannerConnect) {
			s.sendInfoPacket(from)
		}
	}
}

// sendInfoPacket delivers the device-info packet from a fresh
// ephemeral socket, like the real server (source port 32832 in the
// capture, destination = the client's bound port).
func (s *fakeClaimServer) sendInfoPacket(to *net.UDPAddr) {
	pkt, err := BuildDeviceInfo(net.IPv4(127, 0, 0, 1), "H11", claimDeviceDesc, claimConfigDesc)
	if err != nil {
		return
	}
	ephemeral, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return
	}
	defer ephemeral.Close()
	_, _ = ephemeral.WriteToUDP(pkt, to)
}

func TestClaimConnectAndDeviceInfo(t *testing.T) {
	skipIfUnconnectedUDPBlocked(t)
	srv := startFakeClaimServer(t, true)

	claim, err := dialClaim(net.IPv4(127, 0, 0, 1), srv.port, 0, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer claim.Close()
	if !claim.ClientIP().Equal(net.IPv4(127, 0, 0, 1)) {
		t.Errorf("ClientIP = %v, want 127.0.0.1", claim.ClientIP())
	}

	devices, err := claim.Client.GetUSBDeviceList()
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Path != "dev-001/005/0" {
		t.Fatalf("devices = %v", devices)
	}

	res, err := claim.Client.ScannerConnect(ScannerArgs{
		ServerMAC:     net.HardwareAddr{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		ClientIP:      claim.ClientIP(),
		DevicePath:    devices[0].Path,
		KeepAlivePort: 49235,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "OK" {
		t.Fatalf("connect status = %q, want OK", res.Status)
	}

	info, err := claim.WaitDeviceInfo(3 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if info == nil {
		t.Fatal("no device-info packet arrived")
	}
	if info.Serial != "H11" || info.VID != 0x04bb || info.PID != 0x053d {
		t.Errorf("info = serial %q, %04x:%04x", info.Serial, info.VID, info.PID)
	}
	if !bytes.Equal(info.ConfigDescriptor, claimConfigDesc) {
		t.Errorf("info config descriptor differs from the fake's")
	}
}

func TestClaimWaitDeviceInfoTimeout(t *testing.T) {
	skipIfUnconnectedUDPBlocked(t)
	srv := startFakeClaimServer(t, false) // never sends the packet

	claim, err := dialClaim(net.IPv4(127, 0, 0, 1), srv.port, 0, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer claim.Close()

	start := time.Now()
	info, err := claim.WaitDeviceInfo(300 * time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if info != nil {
		t.Fatalf("info = %+v, want nil on timeout", info)
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond || elapsed > 2*time.Second {
		t.Errorf("WaitDeviceInfo returned after %s, want ~300ms", elapsed)
	}
}

func TestDialClaimBindConflict(t *testing.T) {
	// No sends are involved, so this runs even where unconnected
	// UDP sends are blocked.
	// Occupy a local port, then try to claim with the same one: the
	// error must say plainly that the local UDP port is taken.
	hold, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	taken := hold.LocalAddr().(*net.UDPAddr).Port

	_, err = dialClaim(net.IPv4(127, 0, 0, 1), taken, taken, time.Second)
	if err == nil {
		t.Fatal("dialClaim succeeded with the local port already taken")
	}
	if !strings.Contains(err.Error(), "cannot bind local UDP") {
		t.Errorf("error = %v, want a bind-conflict explanation", err)
	}
}

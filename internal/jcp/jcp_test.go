package jcp

import (
	"net"
	"strings"
	"testing"
	"time"
)

// fakeTransport records what was sent and replies with a canned chunk.
type fakeTransport struct {
	sent  []byte
	reply []byte
}

func (f *fakeTransport) Send(b []byte) error {
	f.sent = append([]byte(nil), b...)
	return nil
}
func (f *fakeTransport) Receive() ([]byte, error) { return f.reply, nil }
func (f *fakeTransport) Close() error             { return nil }

func TestVocabulary(t *testing.T) {
	// Spot-check the commands the SXVL project cares about, copied
	// from Sxuptp.dll .data.
	for _, want := range []string{"GET USB_DEVICE_LIST", "GET EEP_DATA", "EXEC REBOOT SYSTEM:", "POLLING", "GET STATUS:"} {
		found := false
		for _, c := range Commands {
			if c == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("vocabulary missing %q", want)
		}
	}
}

func TestDoFramingNone(t *testing.T) {
	ft := &fakeTransport{reply: []byte("OK")}
	c := &Client{T: ft} // FramingNone default
	resp, err := c.Do("GET USB_DEVICE_LIST")
	if err != nil {
		t.Fatal(err)
	}
	if string(ft.sent) != "GET USB_DEVICE_LIST" {
		t.Fatalf("sent = %q, want command as-is", ft.sent)
	}
	if resp != "OK" {
		t.Fatalf("resp = %q, want OK", resp)
	}
}

func TestDoFramingCRLF(t *testing.T) {
	ft := &fakeTransport{reply: []byte("OK")}
	c := &Client{T: ft, Framing: FramingCRLF}
	if _, err := c.Do("POLLING"); err != nil {
		t.Fatal(err)
	}
	if string(ft.sent) != "POLLING\r\n" {
		t.Fatalf("sent = %q, want CRLF-terminated", ft.sent)
	}
}

// TestAgainstFakeTCPServer exercises DialTCP against an in-process
// fake server. The fake's "OK: <cmd>" response format is invented for
// the test; the real JCP response format is UNVERIFIED.
func TestAgainstFakeTCPServer(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte("OK: " + strings.TrimSpace(string(buf[:n]))))
			}(conn)
		}
	}()

	tr, err := DialTCP(ln.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c := &Client{T: tr}
	resp, err := c.Do("GET USB_DEVICE_LIST")
	if err != nil {
		t.Fatal(err)
	}
	if resp != "OK: GET USB_DEVICE_LIST" {
		t.Fatalf("resp = %q", resp)
	}
}

// TestAgainstFakeUDPServer exercises DialUDP against an in-process
// fake server (same caveat as the TCP test). It skips when the sandbox
// forbids UDP sends entirely (observed on the Muse VM: loopback
// sendto returns EPERM).
func TestAgainstFakeUDPServer(t *testing.T) {
	// Round-trip probe against the fake server below is done inside
	// the test body setup order, so first check with a throwaway
	// echo listener whether UDP round-trips work at all here.
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Skipf("UDP listen unavailable: %v", err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(buf[:n], from)
		}
	}()
	probe, err := DialUDP(echo.LocalAddr().String(), 2*time.Second)
	if err != nil {
		t.Skipf("UDP dial unavailable: %v", err)
	}
	defer probe.Close()
	if err := probe.Send([]byte("probe")); err != nil {
		t.Skipf("UDP send unavailable in this environment: %v", err)
	}
	if _, err := probe.Receive(); err != nil {
		t.Skipf("UDP round-trip unavailable in this environment: %v", err)
	}
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, from, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = srv.WriteToUDP([]byte("OK: "+string(buf[:n])), from)
		}
	}()

	tr, err := DialUDP(srv.LocalAddr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	c := &Client{T: tr}
	resp, err := c.Do("POLLING")
	if err != nil {
		t.Fatal(err)
	}
	if resp != "OK: POLLING" {
		t.Fatalf("resp = %q", resp)
	}
}

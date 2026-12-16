package session

// Tests for DialRetry: the server's TCP listener appears only
// after the JCP claim (and its device-info packet), so the first
// dial attempts are refused and a later one succeeds.

import (
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// freePort returns a currently-unused loopback TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestDialRetryLateListener(t *testing.T) {
	port := freePort(t)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	// The listener shows up 600 ms late, as the real server's does
	// (on its own ~300 ms scale) after the claim.
	go func() {
		time.Sleep(600 * time.Millisecond)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			return
		}
		defer ln.Close()
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	start := time.Now()
	conn, err := DialRetry(addr, 500*time.Millisecond, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("DialRetry succeeded after %s, before the listener existed", elapsed)
	}
}

func TestDialRetryGivesUp(t *testing.T) {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(freePort(t)))

	start := time.Now()
	_, err := DialRetry(addr, 200*time.Millisecond, 600*time.Millisecond)
	if err == nil {
		t.Fatal("DialRetry succeeded with no listener at all")
	}
	if !strings.Contains(err.Error(), "still failing") {
		t.Errorf("error = %v, want a retry-exhaustion message", err)
	}
	if elapsed := time.Since(start); elapsed < 550*time.Millisecond || elapsed > 3*time.Second {
		t.Errorf("DialRetry gave up after %s, want ~600ms", elapsed)
	}
}

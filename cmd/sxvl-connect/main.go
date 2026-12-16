// Command sxvl-connect claims and releases a USB device on a SXUPTP
// (SX Virtual Link) device server, using the JCP EXEC SCANNER
// CONNECT:/DISCONNECT: exchange confirmed against a WN-G300TVGR
// capture (see internal/jcp and capture/CONNECT_FINDINGS.md).
//
//	sxvl-connect connect    --target 192.0.2.199 [--device dev-001/005/0]
//	sxvl-connect disconnect --target 192.0.2.199 [--device dev-001/005/0]
//
// connect sends EXEC SCANNER CONNECT:, then keeps the claim alive by
// exchanging the 19-byte "KA" keep-alive frame with the server every
// --ka-interval (about 8 s in the official client) until interrupted;
// on Ctrl+C / SIGTERM it sends EXEC SCANNER DISCONNECT: and exits.
//
// disconnect only sends EXEC SCANNER DISCONNECT:, as a recovery path
// for a claim held by a client on this same machine (the server keys
// the claim to the client IPv4 in the EXEC arguments).
//
// Note: this claims the device at the JCP level only. The TCP SXUPTP
// session and USB enumeration the official client performs next live
// in internal/session and are not driven by this command.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"sxvl/internal/discovery"
	"sxvl/internal/jcp"
)

// defaultKeepAlivePort is the server-side keep-alive UDP port the
// official client announced in its CONNECT "LT" block in the
// capture (49235 = 0xc053). The server echoes keep-alive frames
// from this port.
const defaultKeepAlivePort = 49235

type options struct {
	target     string
	port       int
	timeout    time.Duration
	devicePath string
	kaPort     int
	kaInterval time.Duration
	kaDelay    time.Duration
}

func main() {
	if len(os.Args) < 2 || (os.Args[1] != "connect" && os.Args[1] != "disconnect") {
		fmt.Fprintln(os.Stderr, "usage: sxvl-connect <connect|disconnect> --target IP [--device PATH]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	// Rebase os.Args so the standard flag package parses the
	// subcommand's arguments (same style as the other sxvl CLIs).
	os.Args = append([]string{os.Args[0]}, os.Args[2:]...)

	var o options
	flag.StringVar(&o.target, "target", "", "device server IP (or IP:port); may also be given as the positional argument")
	flag.IntVar(&o.port, "port", jcp.DefaultPort, "destination UDP port (discovery and JCP share it)")
	flag.DurationVar(&o.timeout, "timeout", 3*time.Second, "per-request response timeout")
	flag.StringVar(&o.devicePath, "device", "", "device path to claim/release (default: first device in the server's list)")
	flag.IntVar(&o.kaPort, "ka-port", defaultKeepAlivePort, "server keep-alive UDP port announced in the CONNECT \"LT\" block (connect only)")
	flag.DurationVar(&o.kaInterval, "ka-interval", 8*time.Second, "keep-alive interval (connect only)")
	flag.DurationVar(&o.kaDelay, "ka-delay", 1*time.Second, "delay before the first keep-alive frame (connect only)")
	flag.Parse()

	host := o.target
	if flag.NArg() > 0 {
		if host != "" {
			fatal("target given both as --target and as argument")
		}
		host = flag.Arg(0)
	}
	if host == "" {
		fmt.Fprintln(os.Stderr, "usage: sxvl-connect <connect|disconnect> [--target IP] [IP]")
		os.Exit(2)
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h // an explicit port in the target is ignored; --port rules
	}

	var err error
	if cmd == "connect" {
		err = runConnect(host, &o)
	} else {
		err = runDisconnect(host, &o)
	}
	if err != nil {
		fatal("%v", err)
	}
}

// serverInfo is everything an EXEC SCANNER exchange needs, gathered
// from discovery, the JCP device list and the local routing table.
type serverInfo struct {
	serverIP net.IP
	mac      net.HardwareAddr
	clientIP net.IP
	device   *jcp.Device
	client   *jcp.Client
	close    func()
}

// gather resolves the server (discovery for its MAC), learns the
// local IPv4 from the route to the server, and picks the target
// device from the server's JCP device list.
func gather(host string, o *options) (*serverInfo, error) {
	serverIP := net.ParseIP(host)
	if serverIP == nil {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("cannot resolve server %q", host)
		}
		serverIP = ips[0]
	}
	if serverIP.To4() == nil {
		return nil, fmt.Errorf("server %q is not an IPv4 address", host)
	}
	serverIP = serverIP.To4()

	// Discovery (unicast) for the server's MAC.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := discovery.Discover(ctx, discovery.Options{
		Targets: []string{serverIP.String()},
		Port:    o.port,
	})
	if err != nil {
		return nil, fmt.Errorf("discover %v: %w", serverIP, err)
	}
	var rec *discovery.ServerRecord
	for _, r := range res.Records {
		if r.IP.Equal(serverIP) {
			rec = r
			break
		}
		if rec == nil {
			rec = r
		}
	}
	if rec == nil {
		return nil, fmt.Errorf("no discovery response from %v (port %d)", serverIP, o.port)
	}
	fmt.Printf("server: %s (%s, %s, %s) mac %v\n", rec.Name, rec.Model, rec.Version, rec.IP, rec.MAC)

	// The client IPv4 for the EXEC arguments is the source address
	// of the route to the server.
	probe, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: serverIP, Port: o.port})
	if err != nil {
		return nil, fmt.Errorf("route probe to %v: %w", serverIP, err)
	}
	clientIP := probe.LocalAddr().(*net.UDPAddr).IP
	_ = probe.Close()

	transport, err := jcp.DialUDP(net.JoinHostPort(serverIP.String(), fmt.Sprint(o.port)), o.timeout)
	if err != nil {
		return nil, fmt.Errorf("dial JCP %v: %w", serverIP, err)
	}
	info := &serverInfo{
		serverIP: serverIP,
		mac:      rec.MAC,
		clientIP: clientIP,
		client:   &jcp.Client{T: transport},
		close:    func() { _ = transport.Close() },
	}

	devices, err := info.client.GetUSBDeviceList()
	if err != nil {
		info.close()
		return nil, fmt.Errorf("GET USB_DEVICE_LIST from %v: %w", serverIP, err)
	}
	for _, dev := range devices {
		if o.devicePath == "" || dev.Path == o.devicePath {
			info.device = dev
			break
		}
	}
	if info.device == nil {
		info.close()
		if o.devicePath != "" {
			return nil, fmt.Errorf("device %q not found on %v (%d device(s) listed)", o.devicePath, serverIP, len(devices))
		}
		return nil, fmt.Errorf("no devices listed by %v", serverIP)
	}
	fmt.Printf("device: %s %q vid/pid %04x:%04x serial %q (in use by %v)\n",
		info.device.Path, info.device.Name, info.device.VID, info.device.PID,
		info.device.Serial, info.device.InUseBy)
	return info, nil
}

func (info *serverInfo) scannerArgs(kaPort uint16) jcp.ScannerArgs {
	return jcp.ScannerArgs{
		ServerMAC:     info.mac,
		ClientIP:      info.clientIP,
		DevicePath:    info.device.Path,
		KeepAlivePort: kaPort,
	}
}

func runDisconnect(host string, o *options) error {
	info, err := gather(host, o)
	if err != nil {
		return err
	}
	defer info.close()

	res, err := info.client.ScannerDisconnect(info.scannerArgs(0))
	if err != nil {
		return fmt.Errorf("EXEC SCANNER DISCONNECT to %v: %w", info.serverIP, err)
	}
	fmt.Printf("=== disconnected %s on %v (status %q)\n", info.device.Path, info.serverIP, res.Status)
	return nil
}

func runConnect(host string, o *options) error {
	info, err := gather(host, o)
	if err != nil {
		return err
	}
	defer info.close()

	// The keep-alive socket: we send from an ephemeral port (54060 in
	// the capture) to the server port announced in the "LT" block,
	// and the server echoes back to our source port.
	kaConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return fmt.Errorf("keep-alive socket: %w", err)
	}
	defer kaConn.Close()
	kaDest := &net.UDPAddr{IP: info.serverIP, Port: o.kaPort}

	res, err := info.client.ScannerConnect(info.scannerArgs(uint16(o.kaPort)))
	if err != nil {
		return fmt.Errorf("EXEC SCANNER CONNECT to %v: %w", info.serverIP, err)
	}
	fmt.Printf("=== connected %s on %v (status %q); keep-alive to %v every %s; Ctrl+C to disconnect\n",
		info.device.Path, info.serverIP, res.Status, kaDest, o.kaInterval)

	// Echo receiver: log what the server sends back.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := kaConn.ReadFromUDP(buf)
			if err != nil {
				return // socket closed during shutdown
			}
			data := append([]byte(nil), buf[:n]...)
			if path, err := jcp.ParseKeepAliveFrame(data); err == nil {
				fmt.Printf("keep-alive echo from %v (device %s, %d bytes)\n", from, path, n)
			} else {
				fmt.Printf("keep-alive: %d unexpected bytes from %v\n", n, from)
			}
		}
	}()

	frame := jcp.BuildKeepAliveFrame(info.device.Path)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sig)

	send := func() {
		if _, err := kaConn.WriteToUDP(frame, kaDest); err != nil {
			fmt.Printf("keep-alive send: %v\n", err)
		}
	}
	timer := time.NewTimer(o.kaDelay)
	var ticker *time.Ticker
loop:
	for {
		select {
		case <-sig:
			break loop
		case <-timer.C:
			send()
			ticker = time.NewTicker(o.kaInterval)
		case <-tickChan(ticker):
			send()
		}
	}
	if ticker != nil {
		ticker.Stop()
	}

	fmt.Println("disconnecting...")
	dres, err := info.client.ScannerDisconnect(info.scannerArgs(0))
	if err != nil {
		return fmt.Errorf("EXEC SCANNER DISCONNECT to %v: %w", info.serverIP, err)
	}
	fmt.Printf("=== disconnected %s on %v (status %q)\n", info.device.Path, info.serverIP, dres.Status)
	return nil
}

func tickChan(t *time.Ticker) <-chan time.Time {
	if t == nil {
		return nil
	}
	return t.C
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sxvl-connect: "+format+"\n", args...)
	os.Exit(1)
}

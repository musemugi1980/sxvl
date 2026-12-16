// Command sxvl-devices lists the USB devices a SXUPTP (SX Virtual
// Link) device server exposes, using the JCP framing confirmed
// against a WN-G300TVGR capture: GET USB_DEVICE_LIST pages (type 1,
// then type 3) over UDP 19540 (see internal/jcp and
// capture/FINDINGS.md).
//
// Usage:
//
//	sxvl-devices --target 192.0.2.199
//	sxvl-devices 192.0.2.199
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"sxvl/internal/jcp"
)

func main() {
	var (
		target  = flag.String("target", "", "device server IP (or IP:port); may also be given as the positional argument")
		port    = flag.Int("port", jcp.DefaultPort, "destination UDP port")
		timeout = flag.Duration("timeout", 3*time.Second, "per-request response timeout")
	)
	flag.Parse()

	host := *target
	if flag.NArg() > 0 {
		if host != "" {
			fatal("target given both as --target and as argument")
		}
		host = flag.Arg(0)
	}
	if host == "" {
		fmt.Fprintln(os.Stderr, "usage: sxvl-devices [--target IP] [IP]")
		os.Exit(2)
	}
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, fmt.Sprint(*port))
	}

	transport, err := jcp.DialUDP(addr, *timeout)
	if err != nil {
		fatal("dial %s: %v", addr, err)
	}
	defer transport.Close()

	client := &jcp.Client{T: transport}
	devices, err := client.GetUSBDeviceList()
	if err != nil {
		fatal("GET USB_DEVICE_LIST to %s: %v", addr, err)
	}

	for i, dev := range devices {
		fmt.Printf("[%d] path   : %s\n", i, dev.Path)
		fmt.Printf("    name   : %q\n", dev.Name)
		fmt.Printf("    vid/pid: %04x:%04x\n", dev.VID, dev.PID)
		fmt.Printf("    serial : %q\n", dev.Serial)
	}
	fmt.Printf("=== %d device(s) from %s\n", len(devices), addr)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "sxvl-devices: "+format+"\n", args...)
	os.Exit(1)
}

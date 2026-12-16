package jcp

// The 1024-byte device-info packet the server sends once after a
// successful EXEC SCANNER CONNECT: (capture/CONNECT_FINDINGS.md §3;
// connect_events.txt [8]). It comes from an ephemeral server UDP
// port to the client's UDP 19540 — NOT from the JCP port — about
// 300 ms after the EXEC, and in the capture the client opens the
// TCP session about 1 ms after it arrives. Whether the server
// gates the TCP listener on this packet (or on the ~300 ms) is
// unconfirmed, but a client that is not bound to UDP 19540 never
// receives it (its OS answers with an ICMP port-unreachable), so
// the connect flow in claim.go reproduces the official client's
// posture: bind UDP 19540, wait for this packet, then dial TCP.
//
// Layout (offsets from CONNECT_FINDINGS.md §3):
//
//	+0x00  29 08            (uninterpreted)
//	+0x02  01 05            (uninterpreted)
//	+0x04  server IPv4 (4 bytes)
//	+0x08  ASCII "0201"     (uninterpreted)
//	+0x10  u32le 1          (device count? uninterpreted)
//	+0x30  serial string, NUL-padded ("H11")
//	+0x40  USB device descriptor, 18 bytes, u16 fields word-swapped
//	+0x80  configuration descriptor set, u16 fields word-swapped
//
// "Word-swapped" means every 16-bit field is stored big-endian
// where USB descriptors are little-endian (bcdUSB, idVendor,
// idProduct, bcdDevice in the device descriptor; wTotalLength and
// wMaxPacketSize in the configuration set). Single-byte fields are
// stored as-is. ParseDeviceInfo converts both descriptors back to
// the canonical USB (little-endian) form, so the results are
// byte-identical to what GET_DESCRIPTOR returns over the TCP
// session (confirmed in CONNECT_FINDINGS.md §3).

import (
	"encoding/binary"
	"fmt"
	"net"
)

// DeviceInfoLen is the fixed length of the device-info packet.
const DeviceInfoLen = 1024

const (
	infoOffServerIP = 0x04
	infoOffSerial   = 0x30
	infoOffDevice   = 0x40
	infoOffConfig   = 0x80
	infoDeviceLen   = 18 // USB device descriptor length
)

// IsDeviceInfoPacket reports whether a datagram has the device-info
// packet's signature: exactly 1024 bytes starting with 29 08. The
// JCP stream never carries this shape (responses are 520 bytes), so
// it is safe to divert matching datagrams out of a JCP exchange.
func IsDeviceInfoPacket(data []byte) bool {
	return len(data) == DeviceInfoLen && data[0] == 0x29 && data[1] == 0x08
}

// DeviceInfo is one parsed device-info packet. The descriptors are
// in canonical USB form (see the package comment above).
type DeviceInfo struct {
	ServerIP         net.IP // +0x04
	Serial           string // +0x30
	DeviceDescriptor []byte // 18 bytes at +0x40, un-swapped
	ConfigDescriptor []byte // wTotalLength bytes at +0x80, un-swapped
	VID, PID         uint16 // from the device descriptor
	Raw              []byte // the full datagram as received
}

// ParseDeviceInfo parses a 1024-byte device-info packet.
func ParseDeviceInfo(data []byte) (*DeviceInfo, error) {
	if !IsDeviceInfoPacket(data) {
		return nil, fmt.Errorf("jcp: not a device-info packet (%d bytes)", len(data))
	}
	info := &DeviceInfo{Raw: append([]byte(nil), data...)}
	info.ServerIP = net.IPv4(data[infoOffServerIP], data[infoOffServerIP+1],
		data[infoOffServerIP+2], data[infoOffServerIP+3])
	info.Serial = cstr(data, infoOffSerial, infoOffDevice)

	dev := append([]byte(nil), data[infoOffDevice:infoOffDevice+infoDeviceLen]...)
	unswapDeviceDescriptor(dev)
	info.DeviceDescriptor = dev
	info.VID = binary.LittleEndian.Uint16(dev[8:10])
	info.PID = binary.LittleEndian.Uint16(dev[10:12])

	// The configuration set's total length is its first u16 field,
	// stored big-endian (word-swapped) like the rest.
	total := int(binary.BigEndian.Uint16(data[infoOffConfig+2 : infoOffConfig+4]))
	if total < 9 || infoOffConfig+total > len(data) {
		return nil, fmt.Errorf("jcp: device-info config length %d out of range", total)
	}
	cfg := append([]byte(nil), data[infoOffConfig:infoOffConfig+total]...)
	unswapConfigDescriptors(cfg)
	info.ConfigDescriptor = cfg
	return info, nil
}

// unswapDeviceDescriptor converts the 18-byte device descriptor's
// 16-bit fields (bcdUSB +2, idVendor +8, idProduct +10,
// bcdDevice +12) from the packet's big-endian storage to USB
// little-endian, in place.
func unswapDeviceDescriptor(b []byte) {
	for _, off := range []int{2, 8, 10, 12} {
		b[off], b[off+1] = b[off+1], b[off]
	}
}

// unswapConfigDescriptors converts the 16-bit fields of a
// configuration descriptor set (wTotalLength in the configuration
// descriptor, wMaxPacketSize in endpoint descriptors) from
// big-endian storage to USB little-endian, in place, walking the
// set by bLength.
func unswapConfigDescriptors(b []byte) {
	for off := 0; off+2 <= len(b); {
		l := int(b[off])
		if l < 2 || off+l > len(b) {
			return
		}
		switch b[off+1] {
		case 2: // configuration: wTotalLength at +2
			if l >= 4 {
				b[off+2], b[off+3] = b[off+3], b[off+2]
			}
		case 5: // endpoint: wMaxPacketSize at +4
			if l >= 6 {
				b[off+4], b[off+5] = b[off+5], b[off+4]
			}
		}
		off += l
	}
}

// swapDeviceDescriptor / swapConfigDescriptors apply the packet's
// word swap to canonical descriptors (the inverse of the unswap
// helpers; swapping is an involution, so they share the code).

// BuildDeviceInfo builds a 1024-byte device-info packet from
// canonical (little-endian) descriptors, reproducing the captured
// layout including the header bytes 29 08 / 01 05 / "0201" and the
// u32le 1 at +0x10. For use against fake servers in tests.
func BuildDeviceInfo(serverIP net.IP, serial string, deviceDesc, configDesc []byte) ([]byte, error) {
	ip4 := serverIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("jcp: server IP must be IPv4, got %v", serverIP)
	}
	if len(deviceDesc) != infoDeviceLen {
		return nil, fmt.Errorf("jcp: device descriptor must be %d bytes, got %d", infoDeviceLen, len(deviceDesc))
	}
	if len(configDesc) < 9 || infoOffConfig+len(configDesc) > DeviceInfoLen {
		return nil, fmt.Errorf("jcp: config descriptor length %d out of range", len(configDesc))
	}
	out := make([]byte, DeviceInfoLen)
	out[0], out[1] = 0x29, 0x08
	out[2], out[3] = 0x01, 0x05
	copy(out[infoOffServerIP:], ip4)
	copy(out[0x08:], "0201")
	binary.LittleEndian.PutUint32(out[0x10:], 1)
	copy(out[infoOffSerial:], serial)

	dev := append([]byte(nil), deviceDesc...)
	unswapDeviceDescriptor(dev) // swapping is symmetric
	copy(out[infoOffDevice:], dev)

	cfg := append([]byte(nil), configDesc...)
	unswapConfigDescriptors(cfg)
	copy(out[infoOffConfig:], cfg)
	return out, nil
}

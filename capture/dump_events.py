#!/usr/bin/env python3
"""Dump full payloads of all SXUPTP events in the capture."""
import sys
import socket

import dpkt

TARGET_IP = "192.0.2.199"
PORTS = (19540, 19541)


def ip_str(b):
    return socket.inet_ntoa(b)


def ascii_of(b):
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def main(path):
    with open(path, "rb") as f:
        reader = dpkt.pcapng.Reader(f)
        linktype = reader.datalink()
        events = []
        for ts, buf in reader:
            try:
                if linktype == dpkt.pcap.DLT_EN10MB:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                else:
                    ip = dpkt.ip.IP(buf)
            except Exception:
                continue
            if isinstance(ip, dpkt.ip.IP):
                seg = ip.data
                if not isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    continue
                src, dst = ip_str(ip.src), ip_str(ip.dst)
                if not (src == TARGET_IP or dst == TARGET_IP or
                        seg.sport in PORTS or seg.dport in PORTS):
                    continue
                proto = "UDP" if isinstance(seg, dpkt.udp.UDP) else "TCP"
                events.append((ts, src, seg.sport, dst, seg.dport, proto,
                               bytes(seg.data)))
            elif isinstance(ip, dpkt.ip6.IP6):
                seg = ip.data
                if not isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    continue
                if not (seg.sport in PORTS or seg.dport in PORTS):
                    continue
                src = socket.inet_ntop(socket.AF_INET6, ip.src)
                dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
                proto = "UDP" if isinstance(seg, dpkt.udp.UDP) else "TCP"
                events.append((ts, src, seg.sport, dst, seg.dport, proto,
                               bytes(seg.data)))
        base = events[0][0] if events else 0
        for i, (ts, src, sport, dst, dport, proto, payload) in \
                enumerate(events):
            print(f"\n### [{i}] +{ts-base:.3f}s {src}:{sport} -> "
                  f"{dst}:{dport} {proto} len={len(payload)}")
            for off in range(0, len(payload), 16):
                chunk = payload[off:off+16]
                print(f"{off:04x}: {chunk.hex(' '):47s}  {ascii_of(chunk)}")


if __name__ == "__main__":
    main(sys.argv[1])

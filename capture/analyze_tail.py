#!/usr/bin/env python3
"""Tail-focused extraction for both SXUPTP captures.

For each capture, print:
- capture span (first/last packet time)
- all TCP flag events (SYN/FIN/RST) on the 19540 session
- all UDP datagrams involving the server (time, dir, ports, len,
  JCP command string if decodable) after a cutoff time
Times are relative to the first packet of the capture.
"""
import socket
import struct
import sys

import dpkt

SERVER = "192.0.2.199"


def ip_str(b):
    return socket.inet_ntoa(b)


def jcp_cmd(payload):
    """Extract printable command from a JCP frame, if any."""
    if len(payload) < 5:
        return ""
    body = payload[4:]
    out = []
    for ch in body:
        if 32 <= ch < 127:
            out.append(chr(ch))
        else:
            break
    s = "".join(out)
    return s if len(s) >= 4 else ""


def run(path, cutoff):
    print(f"===== {path} (events after +{cutoff}s) =====")
    first_ts = None
    last_ts = None
    seen_udp = set()
    with open(path, "rb") as f:
        if path.endswith(".pcapng"):
            reader = dpkt.pcapng.Reader(f)
        else:
            reader = dpkt.pcap.Reader(f)
        linktype = reader.datalink()
        for ts, buf in reader:
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            rel = ts - first_ts
            try:
                if linktype == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif linktype == dpkt.pcap.DLT_LINUX_SLL:
                    ip = dpkt.sll.SLL(buf).data
                else:
                    ip = dpkt.ip.IP(buf)
            except Exception:
                continue
            if not isinstance(ip, dpkt.ip.IP):
                continue
            src, dst = ip_str(ip.src), ip_str(ip.dst)
            if SERVER not in (src, dst):
                continue
            seg = ip.data
            if isinstance(seg, dpkt.tcp.TCP):
                if seg.dport != 19540 and seg.sport != 19540:
                    continue
                flags = []
                if seg.flags & dpkt.tcp.TH_SYN:
                    flags.append("SYN")
                if seg.flags & dpkt.tcp.TH_FIN:
                    flags.append("FIN")
                if seg.flags & dpkt.tcp.TH_RST:
                    flags.append("RST")
                if flags and rel >= cutoff:
                    print(f"+{rel:9.3f}s TCP {src}:{seg.sport} -> "
                          f"{dst}:{seg.dport} {'/'.join(flags)}")
            elif isinstance(seg, dpkt.udp.UDP):
                key = (src, seg.sport, dst, seg.dport,
                       bytes(seg.data))
                dup = key in seen_udp
                seen_udp.add(key)
                if rel >= cutoff and not dup:
                    cmd = jcp_cmd(bytes(seg.data))
                    extra = f" cmd={cmd!r}" if cmd else ""
                    print(f"+{rel:9.3f}s UDP {src}:{seg.sport} -> "
                          f"{dst}:{seg.dport} len={len(seg.data)}{extra}")
    print(f"span: 0 .. {last_ts - first_ts:.3f}s")


if __name__ == "__main__":
    run(sys.argv[1], float(sys.argv[2]))

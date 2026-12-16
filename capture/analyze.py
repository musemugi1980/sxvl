#!/usr/bin/env python3
"""Summarize an SX Virtual Link capture (pcapng) taken on the Windows PC.

Focus: all traffic touching 192.0.2.199 or ports 19540/19541.
Prints a flow listing and full payloads of the first discovery
request/response pair.
"""
import sys
import socket
from collections import Counter

import dpkt

TARGET_IP = "192.0.2.199"
PORTS = (19540, 19541)


def ip_str(b):
    return socket.inet_ntoa(b)


def main(path):
    with open(path, "rb") as f:
        reader = dpkt.pcapng.Reader(f)
        linktype = reader.datalink()
        print(f"linktype={linktype}")
        flows = Counter()
        events = []
        n_total = 0
        n_match = 0
        first_req = None
        first_resp = None
        for ts, buf in reader:
            n_total += 1
            try:
                if linktype == dpkt.pcap.DLT_EN10MB:
                    eth = dpkt.ethernet.Ethernet(buf)
                    ip = eth.data
                else:
                    ip = dpkt.ip.IP(buf)
                    eth = None
            except Exception:
                continue
            if isinstance(ip, dpkt.ip.IP):
                proto = "TCP" if ip.p == dpkt.ip.IP_PROTO_TCP else \
                        "UDP" if ip.p == dpkt.ip.IP_PROTO_UDP else f"IP{ip.p}"
                src, dst = ip_str(ip.src), ip_str(ip.dst)
                seg = ip.data
                sport = dport = None
                payload = b""
                if isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    sport, dport = seg.sport, seg.dport
                    payload = bytes(seg.data)
                if not (src == TARGET_IP or dst == TARGET_IP or
                        sport in PORTS or dport in PORTS):
                    continue
                n_match += 1
                key = (src, sport, dst, dport, proto)
                flows[key] += 1
                events.append((ts, src, sport, dst, dport, proto, payload))
                if first_req is None and dport == 19540 and proto == "UDP" \
                        and dst != TARGET_IP:
                    first_req = (ts, src, sport, dst, dport, payload)
                if first_resp is None and src == TARGET_IP and proto == "UDP":
                    first_resp = (ts, src, sport, dst, dport, payload)
            elif isinstance(ip, dpkt.ip6.IP6):
                src = socket.inet_ntop(socket.AF_INET6, ip.src)
                dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
                seg = ip.data
                sport = dport = None
                payload = b""
                proto = f"IP6-{ip.nxt}"
                if isinstance(seg, (dpkt.udp.UDP, dpkt.tcp.TCP)):
                    sport, dport = seg.sport, seg.dport
                    payload = bytes(seg.data)
                    proto = "UDP" if isinstance(seg, dpkt.udp.UDP) else "TCP"
                if not (sport in PORTS or dport in PORTS):
                    continue
                n_match += 1
                key = (src, sport, dst, dport, proto)
                flows[key] += 1
                events.append((ts, src, sport, dst, dport, proto, payload))

        print(f"total={n_total} matched={n_match}")
        print("\n== flows (src:sport -> dst:dport proto : count) ==")
        for (src, sport, dst, dport, proto), c in flows.most_common():
            print(f"{src}:{sport} -> {dst}:{dport} {proto} : {c}")

        print("\n== first events (up to 60) ==")
        base = events[0][0] if events else 0
        for ts, src, sport, dst, dport, proto, payload in events[:60]:
            head = payload[:16].hex(" ")
            print(f"+{ts-base:8.3f}s {src}:{sport} -> {dst}:{dport} {proto} "
                  f"len={len(payload)} head={head}")

        if first_req:
            ts, src, sport, dst, dport, payload = first_req
            print(f"\n== first discovery request {src}:{sport} -> {dst}:{dport} "
                  f"len={len(payload)} ==")
            print(payload.hex(" "))
        if first_resp:
            ts, src, sport, dst, dport, payload = first_resp
            print(f"\n== first UDP payload from {TARGET_IP} "
                  f"{src}:{sport} -> {dst}:{dport} len={len(payload)} ==")
            print(payload.hex(" "))


if __name__ == "__main__":
    main(sys.argv[1])

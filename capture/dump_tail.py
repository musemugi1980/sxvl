#!/usr/bin/env python3
"""Dump ALL frames (both directions interleaved by seq) in a seq range:
control IN with response data, control OUT with data, xfer submits,
cancels. For tail-sequence comparison."""
import socket
import struct
import sys

import dpkt

SERVER = "192.0.2.199"
SPORT = 19540


def ip_str(b):
    return socket.inet_ntoa(b)


def u16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def u32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def collect(path):
    flows = {}
    first_ts = None
    with open(path, "rb") as f:
        if path.endswith(".pcapng"):
            reader = dpkt.pcapng.Reader(f)
        else:
            reader = dpkt.pcap.Reader(f)
        lt = reader.datalink()
        for ts, buf in reader:
            if first_ts is None:
                first_ts = ts
            try:
                if lt == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif lt == 276:
                    ip = dpkt.sll2.SLL2(buf).data
                elif lt == 113:
                    ip = dpkt.sll.SLL(buf).data
                else:
                    ip = dpkt.ip.IP(buf)
            except Exception:
                continue
            if not isinstance(ip, dpkt.ip.IP):
                continue
            seg = ip.data
            if not isinstance(seg, dpkt.tcp.TCP):
                continue
            src, dst = ip_str(ip.src), ip_str(ip.dst)
            if not ((src == SERVER and seg.sport == SPORT) or
                    (dst == SERVER and seg.dport == SPORT)):
                continue
            flows.setdefault((src, seg.sport), []).append(
                (seg.seq, ts, bytes(seg.data)))
    return flows, first_ts


def reassemble(segs):
    segs = sorted(segs, key=lambda s: s[0])
    out = bytearray()
    marks = []
    base = next(s[0] for s in segs if s[2])
    for seq, ts, payload in segs:
        if not payload:
            continue
        off = seq - base
        if off > len(out):
            out.extend(b"\x00" * (off - len(out)))
        if off + len(payload) > len(out):
            start = len(out) - off
            marks.append((len(out), ts))
            out.extend(payload[start:])
        else:
            out[off:off + len(payload)] = payload
    return bytes(out), marks


def ts_at(marks, off, first_ts):
    t = first_ts
    for mo, mt in marks:
        if mo <= off:
            t = mt
        else:
            break
    return t - first_ts


def main(path, seq_lo, seq_hi, start_off=0):
    flows, first_ts = collect(path)
    c2s_key = next(k for k in flows if k[0] != SERVER)
    s2c_key = next(k for k in flows if k[0] == SERVER)
    c2s, cmarks = reassemble(flows[c2s_key])
    s2c, smarks = reassemble(flows[s2c_key])
    # parse responses: (type, seq) -> (off, len)
    resp = {}
    off = 0
    while off + 10 <= len(s2c):
        typ = u16(s2c, off)
        seq = u16(s2c, off + 2)
        ln = u16(s2c, off + 8)
        resp[(typ, seq)] = (off, ln, ts_at(smarks, off, first_ts))
        off += 10 + ln
    off = start_off
    while off + 12 <= len(c2s):
        typ = u16(c2s, off)
        seq = u16(c2s, off + 2)
        base = typ & 0x3FFF
        t = ts_at(cmarks, off, first_ts)
        if base == 1:
            wlen = u16(c2s, off + 20)
            total = 22 + (wlen if typ & 0x8000 else 0)
            if seq_lo <= seq <= seq_hi:
                setup = c2s[off + 12:off + 20]
                r = resp.get((typ, seq))
                if typ & 0x8000:
                    data = c2s[off + 22:off + 22 + wlen]
                    print(f"+{t:8.3f} seq={seq} CTRL-OUT setup={setup.hex(' ')} "
                          f"data[{wlen}]={data.hex(' ')} resp={'OK' if r else 'NONE'}")
                else:
                    rd = ""
                    if r:
                        roff, rln, _ = r
                        rd = s2c[roff + 10:roff + 10 + min(rln, 16)].hex(' ')
                    print(f"+{t:8.3f} seq={seq} CTRL-IN  setup={setup.hex(' ')} "
                          f"want={wlen} resp={rd}{'...' if r and r[1] > 16 else ''}")
            off += total
        elif base in (2, 3):
            if typ & 0x4000:
                total = 18
                if seq_lo <= seq <= seq_hi:
                    print(f"+{t:8.3f} seq={seq} CANCEL type={typ:#06x}")
            else:
                ln = u32(c2s, off + 14)
                total = 18 + (ln if typ & 0x8000 else 0)
                if seq_lo <= seq <= seq_hi:
                    r = resp.get((typ, seq))
                    print(f"+{t:8.3f} seq={seq} XFER type={typ:#06x} len={ln} "
                          f"resp={'len=' + str(r[1]) if r else 'NONE'}")
            off += total
        else:
            print(f"desync at off={off} type={typ:#x} seq={seq}")
            break


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]),
         int(sys.argv[4]) if len(sys.argv) > 4 else 0)

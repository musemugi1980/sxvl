#!/usr/bin/env python3
"""Analyze the bulk-transfer capture (2026-12-17, GV-DTX051 recording
over SX Virtual Link) and write capture/bulk_events.txt.

Reassembles the single TCP 19540 session in both directions, walks
the SXUPTP frames (see BULK_FINDINGS.md), cross-checks requests
against responses, timestamps frames from the segment marks, and
emits: full hexdumps of the session head (setup + firmware upload),
then a one-line-per-frame log of the whole session.

Known capture defect: one 22-byte client->server segment (request
seq 3176) was dropped while capturing; the reassembled stream has a
zero-filled gap there. It is reported, not hidden.
"""
import socket
import struct
import sys
from collections import Counter, defaultdict

import dpkt

SERVER = "192.0.2.199"
SPORT = 19540
OUT = "/home/hatch/workspace/sxvl/capture/bulk_events.txt"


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
        reader = dpkt.pcapng.Reader(f)
        linktype = reader.datalink()
        for ts, buf in reader:
            if first_ts is None:
                first_ts = ts
            try:
                if linktype == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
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
    """-> (bytes, gaps, marks) marks: [(stream_off, ts)] at seg starts."""
    segs = sorted(segs, key=lambda s: s[0])
    out = bytearray()
    marks = []
    gaps = []
    base = segs[0][0]
    for seq, ts, payload in segs:
        if not payload:
            continue
        off = seq - base
        if off > len(out):
            gaps.append((len(out), off - len(out)))
            out.extend(b"\x00" * (off - len(out)))
        if off + len(payload) > len(out):
            start = len(out) - off
            marks.append((len(out), ts))
            out.extend(payload[start:])
    return bytes(out), gaps, marks


def ts_at(marks, off):
    t = marks[0][1]
    for mo, mt in marks:
        if mo > off:
            break
        t = mt
    return t


def parse_c2s(data):
    frames = []
    off = 0
    next_seq = None
    while off + 12 <= len(data):
        typ, seq, flag, w6, w8, wa = struct.unpack_from(">6H", data, off)
        if next_seq is None:
            next_seq = seq
        if flag != 1 or w8 != 0x0201:
            frames.append((off, "GAP", next_seq, 0, 22, None))
            off += 22
            next_seq += 1
            continue
        if typ & 0x4000:
            # cancel: reuses the target request's seq
            assert seq < next_seq, (off, seq, next_seq)
            f12, ln = u16(data, off + 12), u32(data, off + 14)
            frames.append((off, typ, seq, w6, 18, ("xfer", f12, ln)))
            off += 18
            continue
        assert seq == next_seq, (off, seq, next_seq)
        if typ == 0x0001:
            n, extra = 22, ("setup", data[off + 12:off + 20],
                            u16(data, off + 20))
        elif typ == 0x8001:
            ln = u16(data, off + 0x14)
            n, extra = 22 + ln, ("setup+data", data[off + 12:off + 20], ln)
        elif typ in (0x8003, 0x0002, 0x0003, 0x4002):
            f12, ln = u16(data, off + 12), u32(data, off + 14)
            n = 18 + (ln if typ == 0x8003 else 0)
            extra = ("xfer", f12, ln)
            if typ == 0x4002:
                frames.append((off, typ, seq, w6, n, extra))
                off += n
                continue  # cancel: does not consume a seq
        else:
            raise ValueError(f"unknown type {typ:#x} at {off}")
        frames.append((off, typ, seq, w6, n, extra))
        off += n
        next_seq += 1
    assert off == len(data), (off, len(data))
    return frames


def parse_s2c(data):
    frames = []
    off = 0
    while off + 10 <= len(data):
        typ, seq, w4, w6, ln = struct.unpack_from(">5H", data, off)
        assert w4 == 0 and w6 == 0
        frames.append((off, typ, seq, ln))
        off += 10 + ln
    assert off == len(data)
    return frames


def hexdump(b, base=0):
    lines = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        lines.append(f"{base + i:04x}: {chunk.hex(' '):47s}  {asc}")
    return lines


def main(path):
    flows, t0 = collect(path)
    streams = {}
    for key, segs in flows.items():
        data, gaps, marks = reassemble(segs)
        streams[key] = (data, gaps, marks)
    (cdata, cgaps, cmarks), (sdata, sgaps, smarks) = (
        streams[("192.0.2.24", 63217)], streams[(SERVER, SPORT)])
    cf = parse_c2s(cdata)
    sf = parse_s2c(sdata)

    out = open(OUT, "w")
    w = out.write
    w("# SXUPTP bulk-capture event dump (2026-12-17)\n")
    w("# source: aaa_0_cdp5.zip / aaa.pcapng, client 192.0.2.24:63217,"
      " server 192.0.2.199:19540\n")
    w(f"# c2s {len(cdata)} bytes, gaps={cgaps}; s2c {len(sdata)} bytes,"
      f" gaps={sgaps}\n")
    w(f"# frames: {len(cf)} requests (incl. cancels), "
      f"{len(sf)} responses\n\n")

    # Full hexdump of everything up to the end of the firmware upload
    # (first bulk OUT frame + its data is too big: dump head/tail).
    w("== c2s session head (full hex, first 400 bytes) ==\n")
    for ln in hexdump(cdata[:400]):
        w(ln + "\n")
    first_out = next(f for f in cf if f[1] == 0x8003)
    w(f"\n== first bulk OUT frame @{first_out[0]} (header 18B + "
      f"first 64B data) ==\n")
    for ln in hexdump(cdata[first_out[0]:first_out[0] + 18 + 64],
                      first_out[0]):
        w(ln + "\n")

    w("\n== frame log (one line per frame) ==\n")
    resp_by_seq = {f[2]: f for f in sf}
    for off, typ, seq, w6, n, extra in cf:
        t = ts_at(cmarks, off) - t0
        if typ == "GAP":
            w(f"@{off:8d} +{t:8.3f}s C->S GAP (capture loss, "
              f"inferred request seq={seq})\n")
            continue
        r = resp_by_seq.get(seq)
        rtxt = (f"resp type={r[1]:#06x} len={r[3]}"
                if r and not (isinstance(typ, int) and typ & 0x4000)
                else "no response")
        w(f"@{off:8d} +{t:8.3f}s C->S type={typ:#06x} seq={seq} "
          f"w6={w6:#06x} framelen={n} {extra} -> {rtxt}\n")
    out.close()

    # ---- console summary ----
    print(f"c2s frames {len(cf)}, s2c frames {len(sf)}, gaps {cgaps}")
    for typ in sorted({f[1] for f in cf if isinstance(f[1], int)}):
        sub = [f for f in cf if f[1] == typ]
        print(f"c2s type {typ:#06x}: {len(sub)}")
    for typ in sorted({f[1] for f in sf}):
        sub = [f for f in sf if f[1] == typ]
        print(f"s2c type {typ:#06x}: {len(sub)} "
              f"data {sum(f[3] for f in sub)}")
    # bulk timing
    t3 = [(ts_at(smarks, f[0]) - t0, f[2]) for f in sf if f[1] == 0x0003]
    if t3:
        print(f"bulk IN responses: {len(t3)}, first +{t3[0][0]:.3f}s "
              f"last +{t3[-1][0]:.3f}s")
        buckets = Counter(int(t // 10) for t, _ in t3)
        print("bulk IN responses per 10s bucket:",
              sorted(buckets.items()))
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main(sys.argv[1])

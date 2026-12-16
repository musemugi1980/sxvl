#!/usr/bin/env python3
"""Analyze our own SXVL client capture (sxvl-ours.pcap, LINUX_SLL2,
tcpdump -i any so most packets appear twice).

Reassembles the single TCP 19540 session, walks SXUPTP frames with
the same grammar as analyze_bulk.py, cross-checks requests/responses,
and dumps UDP JCP EXEC timing. Writes a full event log.
"""
import socket
import struct
import sys
from collections import Counter, defaultdict

import dpkt

SERVER = "192.0.2.199"
CLIENT = "192.0.2.12"
SPORT = 19540
PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/ours/sxvl-ours.pcap"
OUT = "/home/hatch/workspace/sxvl/capture/ours_events.txt"


def ip_str(b):
    return socket.inet_ntoa(b)


def u16(b, o):
    return struct.unpack_from(">H", b, o)[0]


def u32(b, o):
    return struct.unpack_from(">I", b, o)[0]


def collect(path):
    flows = {}
    udp = []  # (ts, src, sport, dst, dport, payload)
    tcpmeta = []  # (ts, src, flags, seq, len)
    first_ts = None
    with open(path, "rb") as f:
        reader = dpkt.pcap.Reader(f)
        lt = reader.datalink()
        for ts, buf in reader:
            if first_ts is None:
                first_ts = ts
            try:
                if lt == 276:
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
            src, dst = ip_str(ip.src), ip_str(ip.dst)
            if isinstance(seg, dpkt.tcp.TCP):
                if not ((src == SERVER and seg.sport == SPORT) or
                        (dst == SERVER and seg.dport == SPORT)):
                    continue
                flows.setdefault((src, seg.sport), []).append(
                    (seg.seq, ts, bytes(seg.data)))
                if seg.flags & (dpkt.tcp.TH_FIN | dpkt.tcp.TH_RST |
                                dpkt.tcp.TH_SYN):
                    tcpmeta.append((ts, src, seg.flags, len(seg.data)))
            elif isinstance(seg, dpkt.udp.UDP):
                if dst == SERVER or src == SERVER:
                    udp.append((ts, src, seg.sport, dst, seg.dport,
                                bytes(seg.data)))
    return flows, udp, tcpmeta, first_ts


def reassemble(segs):
    segs = sorted(segs, key=lambda s: s[0])
    out = bytearray()
    marks = []
    gaps = []
    base = next(s[0] for s in segs if s[2])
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
            frames.append((off, "BADHDR", seq, w6, 0,
                           (flag, w8, data[off:off + 18].hex())))
            break
        if typ & 0x4000:
            f12, ln = u16(data, off + 12), u32(data, off + 14)
            frames.append((off, typ, seq, w6, 18, ("xfer", f12, ln)))
            off += 18
            continue
        if typ == 0x0001:
            n, extra = 22, ("setup", data[off + 12:off + 20],
                            u16(data, off + 20))
        elif typ == 0x8001:
            ln = u16(data, off + 0x14)
            n, extra = 22 + ln, ("setup+data", data[off + 12:off + 20], ln)
        elif typ in (0x8003, 0x0002, 0x0003):
            f12, ln = u16(data, off + 12), u32(data, off + 14)
            n = 18 + (ln if typ == 0x8003 else 0)
            extra = ("xfer", f12, ln)
        else:
            frames.append((off, "UNKNOWN", seq, w6, 0,
                           (typ, data[off:off + 18].hex())))
            break
        frames.append((off, typ, seq, w6, n, extra, seq == next_seq))
        off += n
        next_seq = (next_seq + 1) & 0xFFFF
    tail = len(data) - off
    return frames, tail


def parse_s2c(data):
    frames = []
    off = 0
    bad = None
    while off + 10 <= len(data):
        typ, seq, w4, w6, ln = struct.unpack_from(">5H", data, off)
        if w4 != 0 or w6 != 0:
            bad = (off, typ, seq, w4, w6, ln, data[off:off + 16].hex())
            break
        frames.append((off, typ, seq, ln))
        off += 10 + ln
    return frames, len(data) - off, bad


def hexdump(b, base=0):
    lines = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in chunk)
        lines.append(f"{base + i:04x}: {chunk.hex(' '):47s}  {asc}")
    return lines


def main():
    flows, udp, tcpmeta, t0 = collect(PATH)
    streams = {}
    for key, segs in flows.items():
        streams[key] = reassemble(segs)
    ckey = next(k for k in streams if k[0] == CLIENT)
    skey = next(k for k in streams if k[0] == SERVER)
    cdata, cgaps, cmarks = streams[ckey]
    sdata, sgaps, smarks = streams[skey]
    print(f"c2s {len(cdata)} bytes gaps={cgaps}")
    print(f"s2c {len(sdata)} bytes gaps={sgaps}")

    cf, ctail = parse_c2s(cdata)
    sf, stail, sbad = parse_s2c(sdata)
    print(f"c2s frames {len(cf)} tail={ctail}")
    print(f"s2c frames {len(sf)} tail={stail} bad={sbad}")

    out = open(OUT, "w")
    w = out.write
    w("# SXUPTP own-client capture event dump (2026-12-17)\n")
    w("# source: sxvl-ours.zip / sxvl-ours.pcap (tcpdump -i any on\n")
    w("# LAN 内のマシン, LINUX_SLL2; most packets appear twice)\n")
    w("# client 192.0.2.12:49418 (recgvmvpfz --sxvl, Linux),\n")
    w("# server 192.0.2.199:19540, device dev-001/017/0\n")
    w(f"# c2s {len(cdata)}B s2c {len(sdata)}B\n\n")
    w("== c2s head 256 ==\n")
    for ln in hexdump(cdata[:256]):
        w(ln + "\n")
    w("\n== c2s tail 256 ==\n")
    for ln in hexdump(cdata[-256:], len(cdata) - 256):
        w(ln + "\n")
    w("\n== s2c head 128 ==\n")
    for ln in hexdump(sdata[:128]):
        w(ln + "\n")
    w("\n== s2c tail 128 ==\n")
    for ln in hexdump(sdata[-128:], len(sdata) - 128):
        w(ln + "\n")

    resp_by_seq = {}
    for f in sf:
        resp_by_seq.setdefault(f[2], []).append(f)

    w("\n== frame log ==\n")
    for fr in cf:
        off, typ, seq, w6, n, extra = fr[:6]
        t = ts_at(cmarks, off) - t0
        seqok = fr[6] if len(fr) > 6 else None
        rs = resp_by_seq.get(seq)
        if isinstance(typ, int) and typ & 0x4000:
            rtxt = "(cancel)"
        elif rs:
            rtxt = "resp " + ",".join(
                f"type={r[1]:#06x} len={r[3]}" for r in rs)
        else:
            rtxt = "NO RESPONSE"
        w(f"@{off:8d} +{t:8.3f}s C->S type={typ} seq={seq} "
          f"w6={w6:#06x} n={n} seqok={seqok} {extra} -> {rtxt}\n")
    out.close()

    # ---- summary ----
    print("\n-- c2s by type --")
    for typ in sorted({f[1] for f in cf if isinstance(f[1], int)}):
        sub = [f for f in cf if f[1] == typ]
        print(f"  {typ:#06x}: {len(sub)}")
    for f in cf:
        if not isinstance(f[1], int):
            print("  anomaly:", f)
    print("-- s2c by type --")
    for typ in sorted({f[1] for f in sf}):
        sub = [f for f in sf if f[1] == typ]
        lens = Counter(f[3] for f in sub)
        print(f"  {typ:#06x}: {len(sub)} data={sum(f[3] for f in sub)} "
              f"lens={lens.most_common(8)}")
    # seq continuity c2s
    seqs = [f[2] for f in cf if isinstance(f[1], int) and not f[1] & 0x4000]
    print(f"c2s seq range {seqs[0]}..{seqs[-1]} count={len(seqs)} "
          f"expected={seqs[-1] - seqs[0] + 1}")
    badseq = [f for f in cf if len(f) > 6 and f[6] is False]
    print(f"c2s seq mismatches: {len(badseq)}")
    # requests without response
    nores = [f for f in cf
             if isinstance(f[1], int) and not f[1] & 0x4000
             and f[2] not in resp_by_seq]
    print(f"requests without response: {len(nores)}")
    for f in nores[:20]:
        print("   nores:", f[1], "seq", f[2], f[5])
    # responses without request
    reqseqs = set(seqs)
    cancel_seqs = {f[2] for f in cf if isinstance(f[1], int) and f[1] & 0x4000}
    orphans = [f for f in sf if f[2] not in reqseqs]
    print(f"responses w/o request: {len(orphans)}")
    # bulk IN detail
    binreq = [f for f in cf if f[1] == 0x0003]
    if binreq:
        print("bulk IN req xferlens:", Counter(f[5][2] for f in binreq))
        times = [ts_at(cmarks, f[0]) - t0 for f in binreq]
        print(f"bulk IN req times: first +{times[0]:.3f} last +{times[-1]:.3f}")
    binresp = [f for f in sf if f[1] == 0x0003]
    if binresp:
        times = [ts_at(smarks, f[0]) - t0 for f in binresp]
        print(f"bulk IN resp times: first +{times[0]:.3f} last +{times[-1]:.3f}")
    # w6 (device addr / EP) distribution
    print("c2s w6 values:", Counter(f[3] for f in cf).most_common(10))
    print("c2s w6 high byte:", Counter(f[3] >> 8 for f in cf).most_common())
    # TCP meta
    print("-- TCP events --")
    for ts, src, flags, ln in tcpmeta:
        fl = []
        if flags & dpkt.tcp.TH_SYN: fl.append("SYN")
        if flags & dpkt.tcp.TH_FIN: fl.append("FIN")
        if flags & dpkt.tcp.TH_RST: fl.append("RST")
        print(f"  +{ts - t0:8.3f}s from {src} {'|'.join(fl)}")
    # UDP JCP strings
    print("-- UDP payloads (unique strings) --")
    seen = set()
    for ts, src, sport, dst, dport, payload in sorted(udp):
        s = "".join(chr(c) if 32 <= c < 127 else " " for c in payload)
        key = (src, sport, dst, dport, s.strip()[:60], len(payload))
        if key in seen:
            continue
        seen.add(key)
        print(f"  +{ts - t0:8.3f}s {src}:{sport} -> {dst}:{dport} "
              f"len={len(payload)} {s.strip()[:70]!r}")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()

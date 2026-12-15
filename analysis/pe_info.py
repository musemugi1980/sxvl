#!/usr/bin/env python3
"""PE exports/imports/sections dump + immediate scan for port constants."""
import pefile, sys, struct

def dump(path):
    pe = pefile.PE(path)
    print(f"=== {path}")
    print(f"machine=0x{pe.FILE_HEADER.Machine:04x} imagebase=0x{pe.OPTIONAL_HEADER.ImageBase:x} entry=0x{pe.OPTIONAL_HEADER.AddressOfEntryPoint:x}")
    for s in pe.sections:
        print(f"  sec {s.Name.decode(errors='replace').strip(chr(0)):8s} va=0x{s.VirtualAddress:06x} vsz=0x{s.Misc_VirtualSize:06x} raw=0x{s.PointerToRawData:06x} rsz=0x{s.SizeOfRawData:06x}")
    if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
        print("  EXPORTS:")
        for e in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = e.name.decode() if e.name else f"ord{e.ordinal}"
            print(f"    0x{e.address:06x} (RVA) {name} ord={e.ordinal} forwarder={e.forwarder}")
    if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
        print("  IMPORTS:")
        for dll in pe.DIRECTORY_ENTRY_IMPORT:
            names = []
            for imp in dll.imports:
                names.append(imp.name.decode() if imp.name else f"ord{imp.ordinal}")
            print(f"    {dll.dll.decode()}: {', '.join(names)}")
    data = open(path,'rb').read()
    # scan for port constants in LE/BE, various widths
    for val, label in [(19540,'19540/0x4C54'),(19541,'19541/0x4C55'),(19542,'19542'),(80,'skip')]:
        if label=='skip': continue
        for fmt, fl in [( '<H','u16le'), ('>H','u16be'), ('<I','u32le'), ('>I','u32be')]:
            pat = struct.pack(fmt, val)
            offs = []
            i = 0
            while True:
                i = data.find(pat, i)
                if i < 0: break
                offs.append(i); i += 1
            if offs:
                print(f"  PAT {label} {fl}: {len(offs)} hits at file offsets {[hex(o) for o in offs[:20]]}")
    return pe

for p in sys.argv[1:]:
    dump(p)

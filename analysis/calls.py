#!/usr/bin/env python3
import pefile, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

path = sys.argv[1]
pe = pefile.PE(path); base = pe.OPTIONAL_HEADER.ImageBase
iat = {}
for dll in getattr(pe,'DIRECTORY_ENTRY_IMPORT',[]):
    for imp in dll.imports:
        if imp.name: iat[imp.address] = imp.name.decode()
# map PLT stubs: jmp dword ptr [iat]
secs = {s.Name.rstrip(b'\0'): s for s in pe.sections}
text = secs[b'.text']; code = text.get_data(); va0 = base+text.VirtualAddress
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
insns = list(md.disasm(code, va0))
stub = {}
for ins in insns:
    if ins.mnemonic=='jmp' and ins.operands and ins.operands[0].type==X86_OP_MEM:
        d = ins.operands[0].mem.disp & 0xffffffff
        if d in iat: stub[ins.address] = iat[d]
want = set(sys.argv[2:]) if len(sys.argv)>2 else None
for ins in insns:
    if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==X86_OP_IMM:
        t = ins.operands[0].imm & 0xffffffff
        name = stub.get(t) or (iat.get(t))
        if name and (want is None or name in want):
            print(f"0x{ins.address:x}: {ins.mnemonic} {name}")

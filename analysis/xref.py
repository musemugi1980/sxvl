#!/usr/bin/env python3
"""Capstone disassembly: find call/jmp sites referencing given IAT VAs, and immediates of interest."""
import pefile, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

path = sys.argv[1]
targets = {}  # va -> name
pe = pefile.PE(path)
base = pe.OPTIONAL_HEADER.ImageBase
for dll in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []):
    for imp in dll.imports:
        if imp.name:
            targets[imp.address] = f"{dll.dll.decode()}!{imp.name.decode()}"
text = None
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        text = s
code = text.get_data()
va0 = base + text.VirtualAddress
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
interesting_imm = {19540,19541,19542,0x4c54,0x4c55}
for ins in md.disasm(code, va0):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
            disp = op.mem.disp & 0xffffffff
            if disp in targets:
                print(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}  -> {targets[disp]}")
        if op.type == X86_OP_IMM and (op.imm & 0xffffffff) in interesting_imm:
            print(f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}  IMM={op.imm & 0xffffffff}")

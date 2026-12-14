#!/usr/bin/env python3
"""Decrypt GeoComplySDK lazily-decrypted string blobs (ObjC selector names, C strings, keys).

iXGuard pattern: `lock; if (!flag) { DEC(buf, len, key[, keylen]); flag = done; } unlock`, where DEC is one
of six decryptor routines (found by call-site shape).  We collect every call site, resolve the constant
arguments (adrp/add/mov/movk back-slice with capstone) and run the decryptor in Unicorn on the
original image; the decrypted buffer is split at NULs into strings keyed by address.

usage: .venv/bin/python -I re/geo/protocol_tools/geo_strdec.py samples/geo/GeoComplySDK out.json
"""
import sys, json, struct, collections
sys.path.insert(0, '/Users/leeksov/Desktop/mvg')
from mvgdeob.macho import MachO, IMPORT_BASE
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_MEM_UNMAPPED
from unicorn.arm64_const import *

m = MachO(sys.argv[1])
cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM); cs.detail = True
t0, t1 = m.text_start, m.text_end
text = m.read(t0, t1 - t0)
# 1. find BL sites
bl = collections.defaultdict(list)
for off in range(0, len(text), 4):
    w = struct.unpack_from('<I', text, off)[0]
    if (w >> 26) == 0b100101:
        imm = w & 0x3ffffff
        if imm & 0x2000000: imm -= 1 << 26
        bl[t0 + off + imm * 4].append(t0 + off)

def regnum(name):
    name = name.lower()
    if name[0] in 'xw' and name[1:].isdigit(): return int(name[1:])
    return None

def args_at(site, nregs=4, back=24):
    vals = {}
    want = set(range(nregs))
    insns = list(cs.disasm(m.read(site - back * 4, back * 4), site - back * 4))
    for ins in reversed(insns):
        if ins.mnemonic in ('b', 'bl', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz') or ins.mnemonic.startswith('b.'):
            break
        ops = ins.operands
        if not ops or ops[0].type != ARM64_OP_REG: continue
        d = regnum(ins.reg_name(ops[0].reg))
        if d is None or d not in want or d in vals: continue
        mn = ins.mnemonic
        try:
            if mn == 'adrp': vals[d] = ('adrp', ops[1].imm)
            elif mn == 'adr': vals[d] = ops[1].imm
            elif mn == 'add' and ops[2].type == ARM64_OP_IMM and regnum(ins.reg_name(ops[1].reg)) == d:
                vals[d] = ('add', ops[2].imm)
            elif mn == 'mov' and ops[1].type == ARM64_OP_IMM: vals[d] = ops[1].imm
            elif mn == 'movk': vals[d] = ('movk', ops[1].imm, ops[1].shift.value)
            else: vals[d] = None
        except Exception:
            vals[d] = None
    # second pass forward to compose adrp+add / mov+movk properly
    out = {}
    for r in range(nregs):
        acc = None
        for ins in insns:
            ops = ins.operands
            if not ops or ops[0].type != ARM64_OP_REG: continue
            if regnum(ins.reg_name(ops[0].reg)) != r: continue
            mn = ins.mnemonic
            if mn in ('b', 'bl'): continue
            if mn == 'adrp': acc = ops[1].imm
            elif mn == 'adr': acc = ops[1].imm
            elif mn == 'add' and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and acc is not None and regnum(ins.reg_name(ops[1].reg)) == r:
                acc += ops[2].imm
            elif mn == 'mov' and ops[1].type == ARM64_OP_IMM: acc = ops[1].imm & 0xffffffffffffffff
            elif mn == 'movk' and acc is not None:
                sh = ops[1].shift.value if ops[1].shift.type else 0
                acc = (acc & ~(0xffff << sh)) | ((ops[1].imm & 0xffff) << sh)
            else: acc = None
        out[r] = acc
    return out

# 2. pick decryptors: callees whose sites mostly have x0 in __DATA + w1 const
dsegs = [s for s in m.segments if s.name.startswith('__DATA')]
def in_data(a): return a is not None and any(s.vmaddr <= a < s.vmaddr + s.vmsize for s in dsegs)
decs = []
for tgt, sites in bl.items():
    if len(sites) < 50: continue
    good = 0
    for s in sites[:40]:
        a = args_at(s, 2)
        if in_data(a[0]) and a[1] is not None and a[1] < 0x100000: good += 1
    if good >= 30: decs.append(tgt)
print('decryptors', [hex(d) for d in decs], file=sys.stderr)

# 3. unicorn
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for s in m.segments:
    if s.name in ('__PAGEZERO', '__LINKEDIT'): continue
    base = s.vmaddr & ~0x3fff; end = (s.vmaddr + s.vmsize + 0x3fff) & ~0x3fff
    uc.mem_map(base, end - base, UC_PROT_ALL)
    uc.mem_write(s.vmaddr, bytes(m.mem[s.name]))
STACK = 0x70000000; uc.mem_map(STACK, 0x100000)
MAGIC = 0x5f000000; uc.mem_map(MAGIC, 0x1000)
uc.mem_write(MAGIC, b'\x1f\x20\x03\xd5' * 1024)
pristine = {s.name: bytes(m.mem[s.name]) for s in m.segments if s.name.startswith('__DATA')}

def run(fn, regs, buf, n):
    for i, v in enumerate(regs): uc.reg_write(UC_ARM64_REG_X0 + i, v & 0xffffffffffffffff)
    uc.reg_write(UC_ARM64_REG_SP, STACK + 0x80000); uc.reg_write(UC_ARM64_REG_X30, MAGIC)
    uc.emu_start(fn, MAGIC, timeout=20_000_000, count=50_000_000)
    return bytes(uc.mem_read(buf, n))

res = {}
done = set(); fails = []
for d in decs:
    nreg = 4
    for s in bl[d]:
        a = args_at(s, nreg)
        if not in_data(a[0]) or a[1] is None: fails.append((hex(s), 'args')); continue
        key = tuple(a[i] for i in range(nreg))
        if key in done: continue
        done.add(key)
        buf, n = a[0], a[1] & 0xffffffff
        # restore pristine bytes of buf (each blob decrypted from original state)
        seg = m.seg_of(buf); orig = pristine[seg.name][buf - seg.vmaddr: buf - seg.vmaddr + n]
        uc.mem_write(buf, orig)
        regs = [a[i] if a[i] is not None else 0 for i in range(nreg)]
        try:
            out = run(d, regs, buf, n)
        except UcError as e:
            fails.append((hex(s), str(e))); continue
        res[hex(buf)] = {'len': n, 'dec': hex(d), 'site': hex(s), 'args': [hex(x) if x is not None else None for x in key],
                         'hex': out.hex()}
print('blobs', len(res), 'fails', len(fails), file=sys.stderr)
strings = {}
for b, r in res.items():
    raw = bytes.fromhex(r['hex']); base = int(b, 16); i = 0
    while i < len(raw):
        j = raw.find(b'\0', i)
        if j < 0: j = len(raw)
        if j > i:
            strings[hex(base + i)] = raw[i:j].decode('latin1')
        i = j + 1
json.dump({'blobs': res, 'strings': strings, 'fails': fails[:200]}, open(sys.argv[2], 'w'), indent=0)

"""Collect constant args (x0..x3) at call sites of the iXGuard string-pool decryptors."""
import sys, struct, json, collections
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
import capstone
from capstone.arm64 import *
DECS = [0x2ec048, 0x4643ac, 0x5ea23c, 0x4854ac, 0x40a6fc]
m = MachO(sys.argv[1])
n, a, sz, off = m.section('__TEXT', '__text')
raw = m.read(a, sz)
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM); md.detail = True
def regno(r):
    name = md.reg_name(r)
    if name[0] in "xw" and name[1:].isdigit(): return int(name[1:]), name[0] == "w"
    return None, None
sites = []
for i in range(0, sz, 4):
    w = struct.unpack_from('<I', raw, i)[0]
    if w >> 26 != 0x25: continue
    imm = w & 0x3ffffff
    if imm & 0x2000000: imm -= 1 << 26
    t = a + i + imm * 4
    if t not in DECS: continue
    pc = a + i
    st = max(0, i - 4 * 24)
    regs = {}
    for ins in md.disasm(raw[st:i], a + st):
        mn = ins.mnemonic; ops = ins.operands
        try:
            if not ops or ops[0].type != ARM64_OP_REG:
                continue
            d, isw = regno(ops[0].reg)
            if d is None: continue
            val = None
            if mn == "adrp": val = ops[1].imm
            elif mn == "adr": val = ops[1].imm
            elif mn == "add" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM:
                s, _ = regno(ops[1].reg)
                if s in regs and regs[s] is not None: val = regs[s] + (ops[2].imm << (ops[2].shift.value if ops[2].shift.type else 0))
            elif mn in ("mov", "movz") and ops[1].type == ARM64_OP_IMM:
                val = ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0)
                if mn == "mov" and val < 0: val &= (1 << 64) - 1
            elif mn == "movn": val = ~(ops[1].imm << (ops[1].shift.value if ops[1].shift.type else 0))
            elif mn == "movk":
                if d in regs and regs[d] is not None:
                    sh = ops[1].shift.value if ops[1].shift.type else 0
                    val = (regs[d] & ~(0xffff << sh)) | (ops[1].imm << sh)
            elif mn == "mov" and ops[1].type == ARM64_OP_REG:
                s, _ = regno(ops[1].reg); val = regs.get(s)
            elif mn == "orr" and len(ops) == 3 and ops[2].type == ARM64_OP_IMM and md.reg_name(ops[1].reg) in ("xzr", "wzr"):
                val = ops[2].imm
            if val is not None and isw: val &= 0xffffffff
            if val is not None: val &= (1 << 64) - 1
            regs[d] = val
            if mn in ("bl", "blr"): regs = {}
        except Exception:
            regs[d] = None
    sites.append({"pc": pc, "dec": t, "args": [regs.get(k) for k in range(4)]})
json.dump(sites, open(sys.argv[2], "w"))
c = collections.Counter((s["dec"], s["args"][0], s["args"][1]) for s in sites)
print(len(sites), "sites;", len(c), "distinct (dec,buf,len);", sum(1 for s in sites if None in s["args"][:3]), "unresolved")
pools = collections.Counter((s["args"][0], s["args"][1]) for s in sites)
print(len(pools), "distinct pools", sum(l or 0 for (b, l) in pools))

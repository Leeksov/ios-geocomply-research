"""Emulate iXGuard string decryptors of GeoComplySDK.
Every protected string use is   lock; if(!flag){ DEC(blob, len, key[, keylen]); flag=done }; unlock;
then the plaintext is read in place from `blob`(+offset).  We collect (DEC, x0..x3) at every call site,
then run each unique call once, in a single unicorn instance holding the image, and record the
decrypted bytes.  usage: strdec.py <binary> <out.json>"""
import sys, json, struct, collections
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
from mvgdeob.cfg import CFG
from mvgdeob.emu import Emulator
from mvgdeob.resolve import Resolver
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
from unicorn.arm64_const import *

DECS = [0x2ec048, 0x4643ac, 0x5ea23c, 0x4854ac, 0x40a6fc, 0x2a3294]
m = MachO(sys.argv[1]); cfg = CFG(m); emu = Emulator(m, cfg); R = Resolver(m, cfg, emu, lambda *a: None)

import capstone
from capstone import arm64_const as A
md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM); md.detail = True
XR = {getattr(A, f"ARM64_REG_X{i}"): i for i in range(31)}
XR.update({getattr(A, f"ARM64_REG_W{i}"): i for i in range(31)})

def getargs(c, back=16):
    """constant propagation over the straight-line window before the call (adrp/add/mov/movk/orr)."""
    regs = {}
    for ins in md.disasm(m.read(c - 4 * back, 4 * back), c - 4 * back):
        ops = ins.operands
        try:
            if ins.id == A.ARM64_INS_ADRP:
                regs[XR[ops[0].reg]] = ops[1].imm
            elif ins.id == A.ARM64_INS_ADR:
                regs[XR[ops[0].reg]] = ops[1].imm
            elif ins.id == A.ARM64_INS_ADD and ops[2].type == A.ARM64_OP_IMM and XR.get(ops[1].reg) in regs:
                regs[XR[ops[0].reg]] = regs[XR[ops[1].reg]] + (ops[2].imm << (ops[2].shift.value if ops[2].shift.type else 0))
            elif ins.id == A.ARM64_INS_MOV and ops[1].type == A.ARM64_OP_IMM:
                regs[XR[ops[0].reg]] = ops[1].imm & ((1 << 64) - 1)
            elif ins.id == A.ARM64_INS_MOVK and XR.get(ops[0].reg) in regs:
                sh = ops[1].shift.value
                r = XR[ops[0].reg]
                regs[r] = (regs[r] & ~(0xFFFF << sh)) | (ops[1].imm << sh)
            elif ins.id == A.ARM64_INS_MOV and ops[1].type == A.ARM64_OP_REG and XR.get(ops[1].reg) in regs:
                regs[XR[ops[0].reg]] = regs[XR[ops[1].reg]]
            else:
                _, wr = ins.regs_access()
                for w in wr:
                    regs.pop(XR.get(w), None)
                if ins.mnemonic.startswith("b") or ins.mnemonic in ("ret", "cbz", "cbnz", "tbz", "tbnz"):
                    if ins.mnemonic not in ("bic",):
                        regs = {k: v for k, v in regs.items()}   # straight window: keep (guards jump over the call)
        except (KeyError, IndexError, capstone.CsError):
            continue
    return [regs.get(i) for i in range(4)]

sites = [(d, c) for d in DECS for c in cfg.callers.get(d, [])]
res = [getargs(c) for d, c in sites]
calls = collections.OrderedDict()
nsites = collections.Counter()
for (d, c), args in zip(sites, res):
    nsites[d] += 1
    if args[0] is None or args[1] is None:
        continue
    if d in (0x2ec048, 0x5ea23c, 0x4854ac, 0x2a3294):
        args[1] &= 0xFFFFFFFF
    key = (d, args[0], args[1], args[2], args[3] if d in (0x4643ac, 0x40a6fc) else None)
    calls.setdefault(key, []).append(c)
# one decryption per blob: prefer the variant whose key arguments are all known, then the most sites
best = {}
for k, v in calls.items():
    d, x0 = k[0], k[1]
    known = (k[3] is not None) + (k[4] is not None or d not in (0x4643ac, 0x40a6fc))
    score = (known, len(v))
    if (d, x0) not in best or score > best[(d, x0)][0]:
        best[(d, x0)] = (score, k)
keep = {k for _s, k in best.values()}
dropped = [(hex(k[0]), hex(k[1]), len(v)) for k, v in calls.items() if k not in keep]
calls = collections.OrderedDict((k, v) for k, v in calls.items() if k in keep)
print("dropped duplicate/partial calls", dropped, file=sys.stderr)
print("sites", dict((hex(k), v) for k, v in nsites.items()), "unique calls", len(calls), file=sys.stderr)

uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
PAGE = 0x1000
for s in m.segments:
    if s.name not in m.mem:
        continue
    base = s.vmaddr & ~(PAGE - 1)
    size = (s.vmaddr + s.vmsize - base + PAGE - 1) & ~(PAGE - 1)
    uc.mem_map(base, size, UC_PROT_ALL)
    uc.mem_write(s.vmaddr, bytes(m.mem[s.name]))
STK = 0x7E0000000000
uc.mem_map(STK, 0x100000, UC_PROT_ALL)
RET = 0x7F0000000000
uc.mem_map(RET, PAGE, UC_PROT_ALL)
uc.mem_write(RET, struct.pack("<I", 0xD4200000))   # brk #0

out = []
for (d, x0, x1, x2, x3), sites in sorted(calls.items(), key=lambda kv: kv[0][1]):
    n = x1 & 0xFFFFFFFF
    if n > 0x100000:
        out.append({"dec": hex(d), "blob": hex(x0), "len": n, "error": "len"})
        continue
    before = bytes(uc.mem_read(x0, n))
    for i, v in enumerate([x0, x1, x2 or 0, x3 or 0]):
        uc.reg_write(UC_ARM64_REG_X0 + i, v)
    uc.reg_write(UC_ARM64_REG_SP, STK + 0x80000)
    uc.reg_write(UC_ARM64_REG_LR, RET)
    err = None
    try:
        uc.emu_start(d, RET, count=50_000_000)
    except UcError as e:
        err = str(e)
    pc = uc.reg_read(UC_ARM64_REG_PC)
    after = bytes(uc.mem_read(x0, n))
    out.append({"dec": hex(d), "blob": hex(x0), "len": n, "key": hex(x2) if x2 is not None else None,
                "keylen": x3, "sites": len(sites), "first_site": hex(sites[0]), "changed": before != after,
                "stopped_at": hex(pc), "error": err, "plain": after.hex()})
    print(hex(d), hex(x0), n, err, hex(pc), after[:60], file=sys.stderr)
json.dump(out, open(sys.argv[2], "w"), indent=1)

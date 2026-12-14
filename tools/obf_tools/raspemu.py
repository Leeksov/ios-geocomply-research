"""Emulate an iXGuard RASP routine, logging every svc (number, args, C-strings) and every
import stub call.  Syscalls 'fail' with ENOENT (x0=2, carry set) unless --ok.
usage: raspemu.py <binary> <start_hex> [max_insn] [--ok]"""
import sys, struct, json
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
from mvgdeob.syscalls import syscall_name
from unicorn import *
from unicorn.arm64_const import *

m = MachO(sys.argv[1]); start = int(sys.argv[2], 16)
maxi = int(sys.argv[3]) if len(sys.argv) > 3 and not sys.argv[3].startswith('-') else 3_000_000
OK = '--ok' in sys.argv
FOPEN_OK = '--fopen' in sys.argv
names = {int(a, 16): n for a, n in json.load(open(sys.argv[-1] if sys.argv[-1].endswith('.json') else '/dev/null'))[0]['res']} if sys.argv[-1].endswith('.json') else {}
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
PAGE = 0x1000
for s in m.segments:
    if s.name not in m.mem:
        continue
    base = s.vmaddr & ~(PAGE - 1)
    size = (s.vmaddr + s.vmsize - base + PAGE - 1) & ~(PAGE - 1)
    uc.mem_map(base, size, UC_PROT_ALL)
    uc.mem_write(s.vmaddr, bytes(m.mem[s.name]))
from mvgdeob.macho import IMPORT_BASE, IMPORT_STRIDE
uc.mem_map(IMPORT_BASE, (len(m.imports) * IMPORT_STRIDE + 2 * PAGE) & ~(PAGE - 1), UC_PROT_ALL)
uc.mem_write(IMPORT_BASE, struct.pack('<I', 0xD65F03C0) * ((len(m.imports) * IMPORT_STRIDE + PAGE) // 4))  # ret everywhere
STK = 0x7E0000000000; uc.mem_map(STK, 0x200000, UC_PROT_ALL)
HEAP = 0x7D0000000000; uc.mem_map(HEAP, 0x400000, UC_PROT_ALL)
RET = 0x6F0000000000; uc.mem_map(RET, PAGE, UC_PROT_ALL); uc.mem_write(RET, struct.pack('<I', 0xD4200000))
uc.reg_write(UC_ARM64_REG_SP, STK + 0x100000); uc.reg_write(UC_ARM64_REG_LR, RET)
uc.reg_write(UC_ARM64_REG_X29, STK + 0x100000)
heap = [HEAP]
FAKE = 0x6E0000000000; uc.mem_map(FAKE, 0x10000, UC_PROT_ALL)
uc.mem_write(FAKE, struct.pack('<I', 0xD65F03C0) * (0x10000 // 4))
fake_names = []
FAKE_RET = {}
def cstr(a, n=200):
    try:
        b = bytes(uc.mem_read(a, n)); return b.split(b'\0')[0].decode('latin1')
    except Exception:
        return None
log = []
def on_intr(uc, intno, _):
    pc = uc.reg_read(UC_ARM64_REG_PC)
    w = struct.unpack('<I', bytes(uc.mem_read(pc - 4, 4)))[0]
    if w & 0xFFE0001F == 0xD4000001:      # svc
        n = uc.reg_read(UC_ARM64_REG_X16)
        a = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(4)]
        log.append({"pc": hex(pc - 4), "svc": n, "name": syscall_name(n), "args": [hex(x) for x in a],
                    "s0": cstr(a[0]) if a[0] > 0x1000 else None})
        extra = ''
        if n == 202:
            try: extra = 'mib=' + str(struct.unpack('<%di' % a[1], bytes(uc.mem_read(a[0], 4 * a[1])))) + ' new=' + repr(cstr(uc.reg_read(UC_ARM64_REG_X4)))
            except Exception: pass
        print("SVC", hex(pc - 4), n, syscall_name(n), [hex(x) for x in a], repr(cstr(a[0]) if a[0] > 0x1000 else None), extra)
        nz = uc.reg_read(UC_ARM64_REG_NZCV)
        if n == 202 and '--sysok' in sys.argv:
            mib = struct.unpack('<%di' % a[1], bytes(uc.mem_read(a[0], 4 * a[1])))
            olp = a[3]
            if mib[:2] == (0, 3):
                uc.mem_write(a[2], struct.pack('<ii', 100, 200)); uc.mem_write(olp, struct.pack('<Q', 8))
            elif a[2]:
                ln = struct.unpack('<Q', bytes(uc.mem_read(olp, 8)))[0]
                uc.mem_write(a[2], bytes(min(ln, 4096)))
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_NZCV, nz & ~(1 << 29)); return
        if OK:
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_NZCV, nz & ~(1 << 29))
        else:
            uc.reg_write(UC_ARM64_REG_X0, 2); uc.reg_write(UC_ARM64_REG_NZCV, nz | (1 << 29))
    else:
        print("BRK/other at", hex(pc - 4), hex(w)); uc.emu_stop()
def on_code(uc, addr, size, _):
    if IMPORT_BASE <= addr < IMPORT_BASE + len(m.imports) * IMPORT_STRIDE:
        nm = m.imports[(addr - IMPORT_BASE) // IMPORT_STRIDE]
        a = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(3)]
        s0 = cstr(a[0]) if a[0] > 0x10000 else None
        print("CALL", nm, [hex(x) for x in a], repr(s0)[:120] if s0 else '')
        log.append({"call": nm, "args": [hex(x) for x in a], "s0": s0})
        if nm == '_dlsym':
            sym = cstr(a[1])
            print("   dlsym ->", sym)
            fake_names.append(sym); uc.reg_write(UC_ARM64_REG_X0, FAKE + 4 * (len(fake_names) - 1)); return
        if nm == '_fopen' and FOPEN_OK:
            uc.reg_write(UC_ARM64_REG_X0, heap[0]); heap[0] += 0x1000; return
        if nm in ('_malloc', '_calloc'):
            uc.reg_write(UC_ARM64_REG_X0, heap[0]); heap[0] += 0x1000
        else:
            uc.reg_write(UC_ARM64_REG_X0, 0)
def on_fake(uc, addr, size, _):
    nm = fake_names[(addr - FAKE) // 4]
    a = [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(4)]
    s0 = cstr(a[0]) if a[0] > 0x10000 else None
    print("DYN", nm, [hex(x) for x in a], repr(s0)[:120] if s0 else '')
    log.append({"dyn": nm, "args": [hex(x) for x in a], "s0": s0})
    if nm == '__error':
        uc.reg_write(UC_ARM64_REG_X0, HEAP + 0x3FF000); return
    uc.reg_write(UC_ARM64_REG_X0, FAKE_RET.get(nm, 0))
uc.hook_add(UC_HOOK_CODE, on_fake, begin=FAKE, end=FAKE + 0x10000)
uc.hook_add(UC_HOOK_INTR, on_intr)
uc.hook_add(UC_HOOK_CODE, on_code, begin=IMPORT_BASE, end=IMPORT_BASE + len(m.imports) * IMPORT_STRIDE)
# stubs in __stubs jump via GOT to IMPORT sentinels: fine.
try:
    uc.emu_start(start, RET, count=maxi)
except UcError as e:
    print("STOP", e, hex(uc.reg_read(UC_ARM64_REG_PC)))
print("END pc", hex(uc.reg_read(UC_ARM64_REG_PC)))
import re as _re
if '--diff' in sys.argv:
    for s in m.segments:
        if s.name not in m.mem or not s.writable: continue
        new = bytes(uc.mem_read(s.vmaddr, s.vmsize)); old = bytes(m.mem[s.name])
        i = 0
        while i < len(new):
            if new[i] != old[i]:
                j = i
                while j < len(new) and (new[j] != old[j] or (j + 1 < len(new) and new[j + 1] != old[j + 1])): j += 1
                chunk = new[i:j]
                for mm in _re.finditer(rb'[\x20-\x7e]{4,}', chunk):
                    print("DEC", hex(s.vmaddr + i + mm.start()), mm.group().decode())
                i = j
            i += 1

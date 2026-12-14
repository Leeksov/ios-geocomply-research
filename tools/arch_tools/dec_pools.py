"""Emulate the 5 iXGuard string-pool decryptors for each distinct pool and dump plaintext strings.
Output: {pool_addr: {"len":..,"dec":..,"data":hex}} and a flat addr->string map (NUL-separated)."""
import sys, json, collections
sys.path.insert(0, "/Users/leeksov/Desktop/mvg")
from mvgdeob.macho import MachO
from unicorn import *
from unicorn.arm64_const import *
m = MachO(sys.argv[1]); sites = json.load(open(sys.argv[2]))
PAGE = 0x4000; STACK = 0x7f0000000000; RET = 0x7e0000000000
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for s in m.segments:
    if s.name not in m.mem: continue
    base = s.vmaddr & ~(PAGE - 1); size = (s.vmaddr + s.vmsize - base + PAGE - 1) & ~(PAGE - 1)
    uc.mem_map(base, size); uc.mem_write(s.vmaddr, bytes(m.mem[s.name]))
uc.mem_map(STACK - 0x100000, 0x200000); uc.mem_map(RET, PAGE)
uc.mem_write(RET, b"\x00\x00\x20\xd4")  # brk
pools = {}
for s in sites:
    k = (s["dec"], s["args"][0], s["args"][1])
    if None in k: continue
    pools.setdefault(k, s)
out = {}
bad = 0
for (dec, buf, ln), s in sorted(pools.items(), key=lambda x: x[0][1]):
    orig = bytes(uc.mem_read(buf, ln))
    for i, v in enumerate(s["args"]):
        uc.reg_write(UC_ARM64_REG_X0 + i, v or 0)
    uc.reg_write(UC_ARM64_REG_SP, STACK); uc.reg_write(UC_ARM64_REG_LR, RET)
    try:
        uc.emu_start(dec, RET, count=200_000_000)
        dat = bytes(uc.mem_read(buf, ln))
        out[hex(buf)] = {"len": ln, "dec": hex(dec), "site": hex(s["pc"]), "data": dat.hex()}
    except UcError as e:
        bad += 1; print("fail", hex(dec), hex(buf), ln, e)
    # keep decrypted contents in memory? no: restore so later pools see original state
    uc.mem_write(buf, orig)
json.dump(out, open(sys.argv[3], "w"))
# flat strings
strs = {}
for b, p in out.items():
    d = bytes.fromhex(p["data"]); base = int(b, 16); st = 0
    for i, ch in enumerate(d + b"\0"):
        if ch == 0:
            if i > st:
                strs[hex(base + st)] = d[st:i].decode("utf-8", "replace")
            st = i + 1
json.dump(strs, open(sys.argv[4], "w"), indent=0)
pr = sum(1 for v in strs.values() if all(32 <= ord(c) < 127 for c in v))
print(len(out), "pools ok;", bad, "failed;", len(strs), "strings;", pr, "printable")

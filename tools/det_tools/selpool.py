"""Decrypt GeoComplySDK one-shot string pools (selector names etc.) by emulating the
pool decryptors (sub_2EC048/sub_4854AC/sub_5EA23C: (buf,size,u32key); sub_4643AC/sub_40A6FC:
(buf,size,keyptr,keylen)) with Unicorn over the original Mach-O.  Output: JSON {addr: string}.
usage: .venv/bin/python -I selpool.py <macho> <out.json>"""
import sys, os, json, struct
sys.path.insert(0, os.path.expanduser('~/Desktop/mvg'))
from mvgdeob.macho import MachO
from unicorn import *
from unicorn.arm64_const import *
m = MachO(sys.argv[1])
uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for s in m.segments:
    if s.vmsize == 0 or s.name not in m.mem: continue
    base = s.vmaddr & ~0x3fff; end = (s.vmaddr + s.vmsize + 0x3fff) & ~0x3fff
    uc.mem_map(base, end - base)
    uc.mem_write(s.vmaddr, bytes(m.mem[s.name]))
STACK = 0x70000000; uc.mem_map(STACK, 0x100000); RET = 0x5f000000; uc.mem_map(RET, 0x1000)
KEYS = {  # pool -> (decryptor, size, key, keyptr?)
}
def call(fn, args):
    for i, a in enumerate(args): uc.reg_write(UC_ARM64_REG_X0 + i, a)
    uc.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000); uc.reg_write(UC_ARM64_REG_X30, RET)
    uc.emu_start(fn, RET, count=50_000_000)
pools = json.load(open(sys.argv[2]))
out = {}
for p in pools:
    fn, buf, size, key = int(p['fn'], 16), int(p['buf'], 16), p['size'], p['key']
    if isinstance(key, str):  # pointer + len
        args = [buf, size, int(key, 16), p['klen']]
    else:
        args = [buf, size, key]
    for sg in m.segments:
        if sg.name in m.mem and sg.vmaddr <= buf < sg.vmaddr + sg.vmsize:
            uc.mem_write(sg.vmaddr, bytes(m.mem[sg.name]))
    try:
        call(fn, args)
    except UcError as e:
        print('fail', p, e); continue
    data = uc.mem_read(buf, size)
    i = 0
    while i < size:
        j = data.find(b'\0', i)
        if j < 0: j = size
        if j > i:
            try:
                t = data[i:j].decode()
                if hex(buf + i) not in out or t.isprintable(): out[hex(buf + i)] = t
            except UnicodeDecodeError: out.setdefault(hex(buf + i), data[i:j].hex())
        i = j + 1
json.dump(out, open(sys.argv[3], 'w'), indent=0)
print(len(out))

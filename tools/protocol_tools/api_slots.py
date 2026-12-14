"""Resolve iXGuard call-hiding table sites: target = *(T + 1088*(c1-(int)key) + 8*(c2-(int)key)) + K,
T = off_8AA888() (table init emulated). usage: python -I api_slots.py"""
import sys, struct
sys.path.insert(0, '/Users/leeksov/Desktop/mvg/re/geo/protocol_tools')
from objc_emu import Emu
e = Emu(); e.lenient = True
T = e.call_raw(e.m.u64(0x8AA888))
def s32(x): x &= 0xffffffff; return x - (1 << 32) if x >> 31 else x
def rd(a): return int.from_bytes(e.uc.mem_read(a, 8), 'little')
SITES = {
 '-[S3Yq9Q0omE tsvLmTWFjyd8] (bootstrap license decrypt)': (0x8B1688, -1407329283, -1407329208, 1304662320),
 '-[S3Yq9Q0omE PgvtYyyS]': (0x8C2110, -1362916981, -1362916870, 1079391400),
 '-[jvgwQf4WZgyT hzJAVEQh2t] (RSA encrypt)': (0x8B87A0, -143203319, -143203204, 1319383680),
 '-[jvgwQf4WZgyT wNi2PvuX]': (0x8C9890, 700393815, 700393943, 1090526704),
 '+[IkQvF3oLK CMQhG_bXgelF]': (0x8A6048, 2110756744, 2110756857, 128274240),
 '+[IkQvF3oLK wyxFrY5o]': (0x8C47B0, 1120622527, 1120622602, 1304662320),
}
meth = {v: k for k, v in e.methods.items()}
out = {}
for name, (kg, c1, c2, K) in SITES.items():
    k = s32(rd(kg))
    slot = T + 1088 * (c1 - k) + 8 * (c2 - k)
    v = rd(slot); tgt = (v + K) & 0xffffffffffffffff
    sym = e.dlsyms.get(v) or meth.get(tgt) or ''
    out[name] = (hex(slot), hex(v), hex(tgt), sym)
    print(name, 'key', hex(k & 0xffffffff), 'slot', (slot - T) // 8, hex(v), '->', hex(tgt), sym)
print('gEcmVismka -> off_8AA6F8 =', hex(e.m.u64(0x8AA6F8)), meth.get(e.m.u64(0x8AA6F8), ''))
print('dlsyms', sorted(set(e.dlsyms.values())))

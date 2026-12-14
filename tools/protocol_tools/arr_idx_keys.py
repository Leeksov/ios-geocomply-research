#!/usr/bin/env python3
"""Rebuild the 'arr/idx' split keys (static AES key / IV material) from Hex-Rays output.
Pattern: dict{@"arr": <constant NSArray of NSString>, @"idx": <constant NSNumber>} collected
into an NSArray; key = concat(arr[idx] for each element).
usage: python -I arr_idx_keys.py GeoComplySDK file.c [...]"""
import re, sys, struct
sys.path.insert(0, '/Users/leeksov/Desktop/mvg')
from mvgdeob.macho import MachO
m = MachO(sys.argv[1])
def u64(a): return m.u64(a)
def cfstr(a):
    p, n = u64(a + 16), u64(a + 24)
    return m.read(p, n).decode('latin1')
def nsnum(a):
    # __NSConstantIntegerNumber: isa, encoding*, value
    enc = m.read(u64(a + 8), 1)
    return struct.unpack('<q', m.read(a + 16, 8))[0]
def nsarr(a):
    cnt, objs = u64(a + 8), u64(a + 16)
    return [cfstr(u64(objs + 8 * i)) for i in range(cnt)]
for f in sys.argv[2:]:
    src = open(f).read()
    pairs = []
    lines = src.split('\n'); last = {}; pend = {}
    i = 0
    while i < len(lines):
        l = lines[i]
        mm = re.match(r'\s*(v\d+)\[([01])\] = &off_([0-9A-F]+);', l)
        if mm: last.setdefault(mm.group(1), {})[mm.group(2)] = mm.group(3)
        mm = re.match(r'\s*(\w+) = objc_retainAutoreleasedReturnValue\(', l)
        if mm:
            blk = '\n'.join(lines[i:i + 8])
            if 'dictionaryWithObjects_forKeys_count_' in blk:
                ov = re.search(r'dictionaryWithObjects_forKeys_count_\),\s*(v\d+),', blk)
                if ov and ov.group(1) in last and len(last[ov.group(1)]) == 2:
                    pend[mm.group(1)] = (last[ov.group(1)]['0'], last[ov.group(1)]['1'])
        mm = re.match(r'\s*(\w+)\[(\d+)\] = (\w+);', l)
        if mm and mm.group(3) in pend:
            a_, x_ = pend.pop(mm.group(3))
            pairs.append((None, a_, x_, mm.group(1), mm.group(2)))
        i += 1
    groups = {}
    for _, arr, idx, tgt, i in pairs:
        groups.setdefault(tgt, []).append((int(i), int(arr, 16), int(idx, 16)))
    print('==', f, src.split('\n')[0])
    for tgt, items in groups.items():
        s = ''
        for i, a, ix in sorted(items):
            s += nsarr(a)[nsnum(ix)]
        print(' ', tgt, len(items), 'parts ->', repr(s))
    arrs = sorted({(a) for _, a, _x, _t, _i in [(0, int(p[1], 16), 0, 0, 0) for p in pairs]})
    for a in arrs: print('   arr %x = %s' % (a, nsarr(a)))

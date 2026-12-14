"""Recover GPB (protobuf-objc 4.x, runtime 40311) message schemas from the IDA .asm listing.
usage: python3 gpb_from_asm.py GeoComplySDK_deflat.asm out.json"""
import re, sys, json
asm = open(sys.argv[1], errors='replace').read().split('\n')
# index labels
lab = {}
for i, l in enumerate(asm):
    m = re.match(r'^([A-Za-z_$][\w$]*)\s', l)
    if m: lab[m.group(1)] = i
DT = ['bool','fixed32','sfixed32','float','fixed64','sfixed64','double','int32','int64','sint32','sint64',
      'uint32','uint64','bytes','string','message','group','enum']
def parse_int(s):
    s = s.strip().rstrip(',')
    return int(s, 16) if s.lower().startswith('0x') else int(s)
def fields_at(name, count):
    i = lab[name]; vals = []
    while len(vals) < count * 4:
        l = asm[i]; i += 1
        ma = re.search(r'^\s+ALIGN\s+(0x[0-9A-F]+|\d+)', l)
        if ma:
            al = parse_int(ma.group(1)); base = int(name.split('_')[-1], 16)
            while (base + len(vals) * 8) % al: vals.append(('0', ''))
            continue
        m = re.search(r'DCQ\s+(.*?)(\s*;\s*(.*))?$', l)
        if not m: continue
        cmt = (m.group(3) or '')
        for tok in m.group(1).split(','):
            tok = tok.strip()
            if not tok: continue
            vals.append((tok, cmt))
    out = []
    for k in range(count):
        (nm, nc), (spec, _), (q1, _), (q2, _) = vals[k*4:k*4+4]
        if '"' in nc: fname = re.search(r'"(.*)"', nc).group(1)
        else:
            mm = re.search(r'DCB "(.*?)",0', asm[lab[nm]]) if nm in lab else None
            fname = mm.group(1) if mm else nm
        q1 = parse_int(q1); q2 = parse_int(q2)
        number = q1 & 0xffffffff; hasidx = q1 >> 32
        if hasidx >= 0x80000000: hasidx -= 1 << 32
        offset = q2 & 0xffffffff; flags = (q2 >> 32) & 0xffff; dt = (q2 >> 48) & 0xff
        cls = None
        if spec != '0':
            cls = spec.replace('_OBJC_CLASS_$_', '')
        out.append(dict(name=fname, number=number, hasIndex=hasidx, offset=offset, flags=flags,
                        type=DT[dt] if dt < len(DT) else dt, cls=cls))
    return out
msgs = {}
for i, l in enumerate(asm):
    m = re.match(r'^\+\[(\w+) descriptor\]\s*(;.*)?$', l)
    if not m: continue
    cls = m.group(1)
    j = i; body = []
    while not asm[j].startswith('; End of function'):
        body.append(asm[j]); j += 1
    b = '\n'.join(body)
    if 'classRef_GPBDescriptor' not in b: continue
    name = re.search(r'ADRL\s+X3, \w+ ; "(.*?)"', b)
    flds = re.search(r'ADRL\s+X6, (\w+)', b)
    cnt = re.search(r'MOV\s+W7, #(0x[0-9A-F]+|\d+)', b)
    stor = re.search(r'MOV\s+W8, #(0x[0-9A-F]+|\d+)\s*\n\s*STR\s+X8, \[SP', b)
    parent = re.findall(r'ADRL\s+X2, _OBJC_CLASS_\$_(\w+)', b)
    d = dict(cls=cls, name=name.group(1) if name else None,
             parent=[p for p in parent if p != cls], fields=[])
    if flds and cnt:
        d['fields'] = fields_at(flds.group(1), parse_int(cnt.group(1)))
    elif flds is None:
        d['fields'] = []
    d['storage'] = parse_int(stor.group(1)) if stor else None
    # other ADRL refs (oneof names etc.)
    d['other_strings'] = re.findall(r'ADRL\s+X\d+, \w+ ; "(.*?)"', b)
    msgs[cls] = d
json.dump(msgs, open(sys.argv[2], 'w'), indent=1)
print(len(msgs), 'messages')

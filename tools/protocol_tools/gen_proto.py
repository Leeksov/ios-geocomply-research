"""gpb.json (gpb_from_asm.py) -> RiskSentry .proto (proto3)."""
import json, re, sys
d = json.load(open(sys.argv[1]))
CUSTOM = {'configURL': 'config_url', 'URL': 'url', 'HTTPVersion': 'http_version', 'HTTPMetrics': 'http_metrics',
          'isProxy_p': 'is_proxy', 'is80211McResponder': 'is_80211mc_responder'}
def snake(n):
    if n in CUSTOM: return CUSTOM[n]
    if n.endswith('Array'): n = n[:-5]                     # GPB adds 'Array' to repeated fields
    return re.sub(r'(?<=[a-z0-9])([A-Z])', r'_\1', n).lower()
def short(cls): return cls.split('_')[-1]
msgs = {k: v for k, v in d.items() if k.startswith('RiskSentryInner')}
children = {}
for k, v in msgs.items():
    for p in v['parent']: children.setdefault(p, []).append(k)
def ftype(f):
    if f['type'] == 'message': return f['cls'].replace('RiskSentryInnerRequest_', 'RiskSentryInnerRequest.').replace('_', '.')
    return f['type']
def emit(cls, ind):
    v = msgs[cls]; pad = '  ' * ind
    out = [f'{pad}message {v["name"]} {{  // ObjC class {cls}']
    for c in sorted(children.get(cls, [])): out += emit(c, ind + 1)
    for f in v['fields']:
        rep = 'repeated ' if f['flags'] & 2 else ''
        t = ftype(f)
        note = ' // textformat-custom' if f['flags'] & 0x40 else ''
        out.append(f'{pad}  {rep}{t} {snake(f["name"])} = {f["number"]};{note}')
    out.append(f'{pad}}}')
    return out
lines = ['// Recovered from GeoComplySDK (iOS) protobuf-objc 4.x descriptors (runtime 40311).',
         '// Field numbers/types/names are exact from GPBMessageFieldDescription tables [S];',
         '// proto field names are snake_case of the ObjC camelCase names (GPB convention) [S/G].',
         '// No enums are used by these messages (enum-like values are int32/string).',
         'syntax = "proto3";', '', 'package risksentry;  // [G] package name not stored in descriptors', '']
roots = [k for k, v in msgs.items() if not v['parent']]
for r in sorted(roots): lines += emit(r, 0) + ['']
open(sys.argv[2], 'w').write('\n'.join(lines))
print('\n'.join(lines)[:1500])
